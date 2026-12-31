//! `frida.attach` / `frida.spawn` / `frida.script.load` / `frida.script.unload`
//! / `frida.detach`, plus the `event.frida.message` / `event.frida.detached`
//! pushes they produce.
//!
//! The Frida session itself lives in a bundled Python driver
//! (`resources/frida-driver.py`) that the Bridge spawns one-per-session and
//! drives over stdin/stdout with newline-delimited JSON. The Bridge therefore
//! reuses the host Frida client operators already install (`pip install
//! frida-tools`, per `frida.rs`) rather than linking frida-core into the
//! binary. See the driver for the wire shape.
//!
//! Each session runs a single task ([`run_session`]) that owns the child: it
//! writes commands, reads the driver's event stream, routes command
//! acknowledgements back to the waiting handler (FIFO — commands are
//! serialized through one channel) and forwards async `message` / `detached`
//! events to the connected client. One task per session means no shared
//! mutable session state and no ambiguity about which line answers which
//! command.
//!
//! Honest-fail invariants:
//! - `ConsentGate::authorize` runs BEFORE the driver is spawned (attach/spawn)
//!   or a script is loaded — record/authorize-before-exec, never fail-open.
//! - python3 / frida missing → `tool_missing` with the install hint; a driver
//!   `error` event becomes a real `ErrorBody`. A session is never fabricated.
//! - An unknown `session_id` is `device_not_found`, never a silent no-op.
//! - The child has `kill_on_drop`; the session task is aborted on detach and
//!   on client disconnect, so no Frida session outlives its connection.

use crate::proto::v1::{
    ConsentAsk, ErrorBody, ErrorCode, FridaAttach, FridaDetach, FridaDetachResult, FridaDetached,
    FridaMessage, FridaScriptLoad, FridaScriptLoadResult, FridaScriptRef, FridaSession, Level,
    Message, Scope, Target,
};
use crate::ws::Server;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{mpsc, oneshot};

/// The bundled driver, embedded at compile time (written to a temp file at
/// spawn, unless a test overrides the driver command).
const DRIVER_SRC: &str = include_str!("../../../resources/frida-driver.py");

/// How long attach/spawn may take before we give up on the first event.
const ATTACH_TIMEOUT: Duration = Duration::from_secs(20);

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

/// A command for a session's driver, paired with where to deliver its result.
pub struct SessionCommand {
    cmd: DriverCmd,
    ack: oneshot::Sender<Result<(), ErrorBody>>,
}

enum DriverCmd {
    Load { script_id: String, source: String },
    Unload { script_id: String },
    Detach,
}

/// The Server-held handle to a live session: a cloneable command sender plus
/// the task that must be aborted when the session or connection ends.
pub struct SessionHandle {
    cmd_tx: mpsc::Sender<SessionCommand>,
    #[allow(dead_code)]
    pub pid: u32,
    task: tokio::task::JoinHandle<()>,
}

impl SessionHandle {
    pub fn cmd_tx(&self) -> mpsc::Sender<SessionCommand> {
        self.cmd_tx.clone()
    }
    pub fn abort(&self) {
        self.task.abort();
    }
}

fn not_authorized(reason: String) -> ErrorBody {
    ErrorBody::new(ErrorCode::NotAuthorized, "consent not granted").with(json!({ "reason": reason }))
}

fn no_session(id: &str) -> ErrorBody {
    ErrorBody::new(ErrorCode::DeviceNotFound, "no such frida session").with(json!({ "session_id": id }))
}

async fn authorize(
    server: &Server,
    capability: &str,
    udid: Option<String>,
    summary: String,
) -> Result<(), ErrorBody> {
    server
        .gate
        .authorize(ConsentAsk {
            capability: capability.into(),
            udid,
            summary,
            details: Default::default(),
            scope: Scope::Scan,
        })
        .await
        .map_err(not_authorized)
}

/// The driver command prefix: a test override, else `python3 <bundled driver>`.
fn driver_prefix(server: &Server) -> Result<Vec<String>, ErrorBody> {
    if let Some(ov) = server.app.frida_driver_override() {
        return Ok(ov.to_vec());
    }
    let path = std::env::temp_dir().join("apf-bridge-frida-driver.py");
    std::fs::write(&path, DRIVER_SRC)
        .map_err(|e| ErrorBody::new(ErrorCode::Internal, format!("cannot write frida driver: {e}")))?;
    Ok(vec!["python3".into(), path.to_string_lossy().into_owned()])
}

pub async fn attach(server: &Arc<Server>, r: FridaAttach, spawn: bool) -> Result<FridaSession, ErrorBody> {
    let (tkind, tval) = match &r.target {
        Target::Pid(p) => ("pid".to_string(), p.to_string()),
        Target::Package(pkg) => ("package".to_string(), pkg.clone()),
    };
    let cap = if spawn { "frida.spawn" } else { "frida.attach" };
    let mode = if spawn { "spawn" } else { "attach" };
    authorize(server, cap, Some(r.udid.clone()), format!("Frida {mode} {tval}")).await?;

    let mut argv = driver_prefix(server)?;
    argv.extend([r.udid.clone(), mode.into(), tkind, tval]);
    let (program, args) = argv.split_first().expect("driver prefix is non-empty");

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| {
            ErrorBody::new(ErrorCode::ToolMissing, format!("cannot start frida driver ({program}): {e}"))
                .with(json!({ "tool": "frida", "hint": "pip install frida-tools" }))
        })?;

    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut lines = BufReader::new(stdout).lines();

    // First event decides success: `session` or `error`. A driver that never
    // answers (hung spawn) times out rather than hanging the request.
    let first = match tokio::time::timeout(ATTACH_TIMEOUT, lines.next_line()).await {
        Ok(Ok(Some(line))) => line,
        Ok(_) => return Err(ErrorBody::new(ErrorCode::Internal, "frida driver produced no output")),
        Err(_) => {
            return Err(ErrorBody::new(ErrorCode::Timeout, "frida attach timed out")
                .with(json!({ "elapsed_ms": ATTACH_TIMEOUT.as_millis() as u64 })))
        }
    };
    let v: Value = serde_json::from_str(&first)
        .map_err(|e| ErrorBody::new(ErrorCode::Internal, format!("frida driver spoke non-JSON: {e}")))?;
    match v.get("ev").and_then(Value::as_str) {
        Some("session") => {}
        Some("error") => return Err(driver_error(&v)),
        other => {
            return Err(ErrorBody::new(
                ErrorCode::Internal,
                format!("frida driver first event was {other:?}, expected session/error"),
            ))
        }
    }
    let pid = v.get("pid").and_then(Value::as_u64).unwrap_or(0) as u32;
    let process_name = v.get("name").and_then(Value::as_str).map(str::to_string);

    let session_id = format!("sess-{}", SESSION_SEQ.fetch_add(1, Ordering::SeqCst));
    let (cmd_tx, cmd_rx) = mpsc::channel::<SessionCommand>(16);
    let events = server.event_sender();
    let task = tokio::spawn(run_session(child, stdin, lines, cmd_rx, session_id.clone(), events));
    server.frida_insert(
        session_id.clone(),
        SessionHandle { cmd_tx, pid, task },
    );

    Ok(FridaSession {
        session_id,
        pid,
        process_name,
    })
}

pub async fn script_load(server: &Server, r: FridaScriptLoad) -> Result<FridaScriptLoadResult, ErrorBody> {
    let tx = server.frida_cmd_tx(&r.session_id).ok_or_else(|| no_session(&r.session_id))?;
    authorize(
        server,
        "frida.script.load",
        None,
        format!("Load a Frida script into session {}", r.session_id),
    )
    .await?;
    let script_id = r.script_id.clone();
    send_command(&tx, DriverCmd::Load { script_id: r.script_id, source: r.source }).await?;
    Ok(FridaScriptLoadResult { script_id, loaded: true })
}

pub async fn script_unload(server: &Server, r: FridaScriptRef) -> Result<(), ErrorBody> {
    let tx = server.frida_cmd_tx(&r.session_id).ok_or_else(|| no_session(&r.session_id))?;
    send_command(&tx, DriverCmd::Unload { script_id: r.script_id }).await
}

pub async fn detach(server: &Server, r: FridaDetach) -> Result<FridaDetachResult, ErrorBody> {
    let tx = server.frida_cmd_tx(&r.session_id).ok_or_else(|| no_session(&r.session_id))?;
    let result = send_command(&tx, DriverCmd::Detach).await;
    // The session task ends on its own when the driver reports `detached`;
    // drop/abort its handle regardless so the registry never leaks.
    server.frida_remove(&r.session_id);
    result.map(|()| FridaDetachResult { detached: true })
}

async fn send_command(tx: &mpsc::Sender<SessionCommand>, cmd: DriverCmd) -> Result<(), ErrorBody> {
    let (ack_tx, ack_rx) = oneshot::channel();
    tx.send(SessionCommand { cmd, ack: ack_tx })
        .await
        .map_err(|_| ErrorBody::new(ErrorCode::Internal, "frida session ended"))?;
    ack_rx
        .await
        .map_err(|_| ErrorBody::new(ErrorCode::Internal, "frida session ended"))?
}

fn driver_error(v: &Value) -> ErrorBody {
    let message = v.get("message").and_then(Value::as_str).unwrap_or("frida driver error");
    let code = match v.get("code").and_then(Value::as_str) {
        Some("tool_missing") => ErrorCode::ToolMissing,
        Some("device_not_found") => ErrorCode::DeviceNotFound,
        Some("bad_request") => ErrorCode::BadRequest,
        Some("timeout") => ErrorCode::Timeout,
        _ => ErrorCode::Internal,
    };
    ErrorBody::new(code, message.to_string())
}

fn command_line(cmd: &DriverCmd) -> String {
    let v = match cmd {
        DriverCmd::Load { script_id, source } => {
            json!({ "op": "load", "script_id": script_id, "source": source })
        }
        DriverCmd::Unload { script_id } => json!({ "op": "unload", "script_id": script_id }),
        DriverCmd::Detach => json!({ "op": "detach" }),
    };
    format!("{v}\n")
}

/// Owns one session's child process for its whole life.
async fn run_session(
    _child: Child,
    mut stdin: ChildStdin,
    mut lines: Lines<BufReader<ChildStdout>>,
    mut cmd_rx: mpsc::Receiver<SessionCommand>,
    session_id: String,
    events: Option<mpsc::UnboundedSender<Message>>,
) {
    // Acks come back in command order: FIFO.
    let mut pending: VecDeque<oneshot::Sender<Result<(), ErrorBody>>> = VecDeque::new();
    let mut detached_sent = false;
    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(SessionCommand { cmd, ack }) = maybe_cmd else {
                    // Every sender dropped without a detach — tear down.
                    let _ = stdin.write_all(b"{\"op\":\"detach\"}\n").await;
                    break;
                };
                if stdin.write_all(command_line(&cmd).as_bytes()).await.is_err() {
                    let _ = ack.send(Err(ErrorBody::new(ErrorCode::Internal, "frida driver stdin closed")));
                } else {
                    pending.push_back(ack);
                }
            }
            line = lines.next_line() => {
                match line {
                    Ok(Some(text)) => {
                        if route_line(&text, &mut pending, &events, &session_id, &mut detached_sent) {
                            break; // terminal `detached`
                        }
                    }
                    _ => break, // EOF or read error
                }
            }
        }
    }
    // Fail any still-waiting command; the session is gone.
    while let Some(ack) = pending.pop_front() {
        let _ = ack.send(Err(ErrorBody::new(ErrorCode::Internal, "frida session ended")));
    }
    if !detached_sent {
        if let Some(tx) = &events {
            let _ = tx.send(Message::EventFridaDetached(FridaDetached {
                session_id,
                reason: Some("driver_exited".into()),
            }));
        }
    }
}

/// Route one driver event line. Returns true when it was the terminal
/// `detached` event (the session task should then stop).
fn route_line(
    text: &str,
    pending: &mut VecDeque<oneshot::Sender<Result<(), ErrorBody>>>,
    events: &Option<mpsc::UnboundedSender<Message>>,
    session_id: &str,
    detached_sent: &mut bool,
) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return false; // ignore an unparseable line rather than kill the session
    };
    match v.get("ev").and_then(Value::as_str) {
        Some("ok") => {
            if let Some(ack) = pending.pop_front() {
                let _ = ack.send(Ok(()));
            }
            false
        }
        Some("error") => {
            // An error answering a command fails that command; a stray error
            // (no pending command) is informational and dropped.
            if let Some(ack) = pending.pop_front() {
                let _ = ack.send(Err(driver_error(&v)));
            }
            false
        }
        Some("message") => {
            if let Some(tx) = events {
                let level = match v.get("level").and_then(Value::as_str) {
                    Some("error") => Level::Error,
                    Some("warning") => Level::Warning,
                    Some("log") => Level::Log,
                    _ => Level::Send,
                };
                let _ = tx.send(Message::EventFridaMessage(FridaMessage {
                    session_id: session_id.to_string(),
                    script_id: v.get("script_id").and_then(Value::as_str).unwrap_or_default().to_string(),
                    level,
                    payload: v.get("payload").cloned().unwrap_or(Value::Null),
                    data: v.get("data").and_then(Value::as_str).map(str::to_string),
                }));
            }
            false
        }
        Some("detached") => {
            if let Some(tx) = events {
                let _ = tx.send(Message::EventFridaDetached(FridaDetached {
                    session_id: session_id.to_string(),
                    reason: v.get("reason").and_then(Value::as_str).map(str::to_string),
                }));
            }
            *detached_sent = true;
            true
        }
        _ => false, // `session` (already consumed) or anything unknown
    }
}
