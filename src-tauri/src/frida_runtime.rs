//! Host-side Frida runtime for protocol v1 (`frida.attach`, `frida.spawn`,
//! `frida.script.load`, `frida.script.unload`, `frida.detach`) — #3029.
//!
//! The host already carries the `frida` Python module: R3 requires `frida-ps`
//! from frida-tools, which imports the same package. We therefore run ONE
//! long-lived Python sidecar (`frida_sidecar.py`, embedded below) over
//! stdin/stdout NDJSON: commands go in, results and `event.frida.*` frames
//! come out. The sidecar is internal to the Bridge — no protocol message
//! carries a host path, and sidecar internals are never echoed into it.
//!
//! Honest-fail: an absent Python/frida install is `tool_missing`
//! (details `{"tool": "frida"}`); a crashed/exited sidecar is replaced and the
//! request retried ONCE, then reported. A failure is never an empty success.
//!
//! Test seam: the [`FridaRuntime`] trait can be replaced on `AppState`
//! (`with_frida_runtime`) so handler/ws tests need neither a device nor Python.

use crate::consent_gate::BoxFuture;
use crate::proto::v1::{
    ErrorBody, ErrorCode, FridaDetached, FridaMessage, FridaScriptLoadResult, FridaSession,
    Level, Message, Target, FridaDetachResult,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStderr, ChildStdout, Command};
use tokio::sync::{oneshot, Mutex as AsyncMutex};

/// The embedded Python sidecar source (compiled into the binary).
pub const SIDECAR_PY: &str = include_str!("frida_sidecar.py");

/// One sidecar round-trip budget (mirrors APF's 30 s request timeout).
pub const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Where the sidecar's `event.frida.*` frames go (the live WS client).
pub type EventSink = Arc<dyn Fn(Message) + Send + Sync>;

pub trait FridaRuntime: Send + Sync {
    fn attach(&self, udid: &str, target: &Target) -> BoxFuture<'_, Result<FridaSession, ErrorBody>>;

    fn spawn(&self, udid: &str, target: &Target) -> BoxFuture<'_, Result<FridaSession, ErrorBody>>;

    fn script_load(
        &self,
        session_id: &str,
        script_id: &str,
        source: &str,
    ) -> BoxFuture<'_, Result<FridaScriptLoadResult, ErrorBody>>;

    fn script_unload(&self, session_id: &str, script_id: &str)
        -> BoxFuture<'_, Result<(), ErrorBody>>;

    fn detach(&self, session_id: &str) -> BoxFuture<'_, Result<FridaDetachResult, ErrorBody>>;

    /// Bind the live connection's event sink (`None` on disconnect).
    fn set_sink(&self, _sink: Option<EventSink>) {}
}

#[derive(Debug)]
struct SidecarErr {
    error: ErrorBody,
    dead: bool,
}

type Pending = Arc<Mutex<HashMap<String, oneshot::Sender<Result<Value, SidecarErr>>>>>;

struct Sidecar {
    /// Kept so `kill_on_drop` reaps the interpreter when the Bridge drops us.
    _child: Child,
    stdin: ChildStdin,
    pending: Pending,
    next: u64,
}

impl Sidecar {
    async fn call(&mut self, mut op: Value) -> Result<Value, SidecarErr> {
        let id = format!("r-{}", self.next);
        self.next += 1;
        let (tx, rx) = oneshot::channel();
        self.pending
            .lock()
            .expect("pending lock")
            .insert(id.clone(), tx);
        op["id"] = json!(id);
        let line = format!("{op}\n");
        if let Err(e) = self.stdin.write_all(line.as_bytes()).await {
            self.pending.lock().expect("pending lock").remove(&id);
            return Err(SidecarErr {
                error: ErrorBody::new(ErrorCode::Internal, format!("frida sidecar write failed: {e}")),
                dead: true,
            });
        }
        match tokio::time::timeout(CALL_TIMEOUT, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(SidecarErr {
                error: ErrorBody::new(ErrorCode::Internal, "frida sidecar dropped the request"),
                dead: true,
            }),
            Err(_) => {
                self.pending.lock().expect("pending lock").remove(&id);
                Err(SidecarErr {
                    error: ErrorBody::new(ErrorCode::Timeout, "frida sidecar did not answer in time"),
                    dead: false,
                })
            }
        }
    }
}

/// The real runtime: one Python sidecar process, spawned lazily on first use.
pub struct PythonFrida {
    python: Option<std::ffi::OsString>,
    script: String,
    sidecar: AsyncMutex<Option<Sidecar>>,
    sink: Arc<Mutex<Option<EventSink>>>,
}

impl Default for PythonFrida {
    fn default() -> Self {
        Self::new()
    }
}

impl PythonFrida {
    pub fn new() -> Self {
        Self {
            python: std::env::var_os("APF_BRIDGE_PYTHON"),
            script: SIDECAR_PY.to_string(),
            sidecar: AsyncMutex::new(None),
            sink: Arc::new(Mutex::new(None)),
        }
    }

    /// Test seam: pin the Python interpreter (production resolves from PATH
    /// and verifies `import frida` before using it).
    pub fn with_python(mut self, python: impl Into<std::ffi::OsString>) -> Self {
        self.python = Some(python.into());
        self
    }

    /// Test seam: replace the embedded sidecar script with a fake one.
    pub fn with_script(mut self, script: String) -> Self {
        self.script = script;
        self
    }

    fn candidates(&self) -> Vec<std::ffi::OsString> {
        if let Some(p) = &self.python {
            return vec![p.clone()];
        }
        let names: &[&str] = if cfg!(windows) {
            &["python", "python3"]
        } else {
            &["python3", "python"]
        };
        names.iter().map(std::ffi::OsString::from).collect()
    }

    async fn spawn_sidecar(&self) -> Result<Sidecar, ErrorBody> {
        let mut last_err = String::new();
        for python in self.candidates() {
            // An explicit interpreter (APF_BRIDGE_PYTHON / test seam) is used as
            // given; PATH candidates must exist AND import frida (frida-tools).
            if self.python.is_none() {
                match Command::new(&python).args(["-c", "import frida"]).output().await {
                    Ok(out) if out.status.success() => {}
                    Ok(out) => {
                        last_err = format!(
                            "{}: import frida failed: {}",
                            python.to_string_lossy(),
                            String::from_utf8_lossy(&out.stderr).trim()
                        );
                        continue;
                    }
                    Err(e) => {
                        last_err = format!("{}: {e}", python.to_string_lossy());
                        continue;
                    }
                }
            }
            let mut child = match Command::new(&python)
                .args(["-u", "-c", &self.script])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .kill_on_drop(true)
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("{}: {e}", python.to_string_lossy());
                    continue;
                }
            };
            let stdin = child.stdin.take().expect("piped stdin");
            let stdout = child.stdout.take().expect("piped stdout");
            let stderr = child.stderr.take().expect("piped stderr");
            let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
            let sink = self.sink.clone();
            tokio::spawn(read_sidecar(stdout, pending.clone(), sink));
            tokio::spawn(drain_stderr(stderr));
            return Ok(Sidecar {
                _child: child,
                stdin,
                pending,
                next: 0,
            });
        }
        Err(ErrorBody::new(
            ErrorCode::ToolMissing,
            format!("no Python interpreter with the frida module (frida-tools) — {last_err}"),
        )
        .with(json!({ "tool": "frida" })))
    }

    async fn request(&self, op: Value) -> Result<Value, ErrorBody> {
        for attempt in 0..2 {
            let mut guard = self.sidecar.lock().await;
            if guard.is_none() {
                match self.spawn_sidecar().await {
                    Ok(s) => *guard = Some(s),
                    Err(e) => return Err(e),
                }
            }
            let Some(sidecar) = guard.as_mut() else {
                return Err(ErrorBody::new(ErrorCode::Internal, "frida sidecar unavailable"));
            };
            match sidecar.call(op.clone()).await {
                Ok(v) => return Ok(v),
                Err(e) if e.dead && attempt == 0 => {
                    // A crashed/exited sidecar is dropped and replaced; the
                    // request is retried exactly once on the fresh process.
                    *guard = None;
                }
                Err(e) => return Err(e.error),
            }
        }
        Err(ErrorBody::new(ErrorCode::Internal, "frida sidecar failed twice"))
    }
}

fn target_value(target: &Target) -> Value {
    match target {
        Target::Pid(pid) => json!({ "pid": pid }),
        Target::Package(pkg) => json!({ "package": pkg }),
    }
}

fn parse_result<T: serde::de::DeserializeOwned>(out: Value) -> Result<T, ErrorBody> {
    serde_json::from_value::<T>(out).map_err(|e| {
        ErrorBody::new(ErrorCode::Internal, format!("frida sidecar returned an invalid result: {e}"))
    })
}

impl FridaRuntime for PythonFrida {
    fn attach(&self, udid: &str, target: &Target) -> BoxFuture<'_, Result<FridaSession, ErrorBody>> {
        let op = json!({ "op": "attach", "udid": udid, "target": target_value(target) });
        Box::pin(async move { parse_result(self.request(op).await?) })
    }

    fn spawn(&self, udid: &str, target: &Target) -> BoxFuture<'_, Result<FridaSession, ErrorBody>> {
        let op = json!({ "op": "spawn", "udid": udid, "target": target_value(target) });
        Box::pin(async move { parse_result(self.request(op).await?) })
    }

    fn script_load(
        &self,
        session_id: &str,
        script_id: &str,
        source: &str,
    ) -> BoxFuture<'_, Result<FridaScriptLoadResult, ErrorBody>> {
        let op = json!({
            "op": "script.load",
            "session_id": session_id,
            "script_id": script_id,
            "source": source,
        });
        Box::pin(async move { parse_result(self.request(op).await?) })
    }

    fn script_unload(
        &self,
        session_id: &str,
        script_id: &str,
    ) -> BoxFuture<'_, Result<(), ErrorBody>> {
        let op = json!({ "op": "script.unload", "session_id": session_id, "script_id": script_id });
        Box::pin(async move {
            self.request(op).await?;
            Ok(())
        })
    }

    fn detach(&self, session_id: &str) -> BoxFuture<'_, Result<FridaDetachResult, ErrorBody>> {
        let op = json!({ "op": "detach", "session_id": session_id });
        Box::pin(async move { parse_result(self.request(op).await?) })
    }

    fn set_sink(&self, sink: Option<EventSink>) {
        *self.sink.lock().expect("sink lock") = sink;
    }
}

async fn drain_stderr(stderr: ChildStderr) {
    // Keep the pipe drained so a chatty interpreter can never block the child.
    let mut lines = BufReader::new(stderr).lines();
    while let Ok(Some(_)) = lines.next_line().await {}
}

async fn read_sidecar(stdout: ChildStdout, pending: Pending, sink: Arc<Mutex<Option<EventSink>>>) {
    let mut lines = BufReader::new(stdout).lines();
    loop {
        let line = match lines.next_line().await {
            Ok(Some(l)) => l,
            Ok(None) | Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let frame: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            // A stray non-JSON line is not a protocol frame; never fatal.
            Err(_) => continue,
        };
        if let Some(id) = frame.get("id").and_then(Value::as_str) {
            let tx = pending.lock().expect("pending lock").remove(id);
            if let Some(tx) = tx {
                let _ = tx.send(parse_frame(&frame));
            }
            continue;
        }
        if frame.get("event").and_then(Value::as_str) == Some("fatal") {
            let message = frame
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("frida sidecar failed to start")
                .to_string();
            fail_pending(&pending, message, true);
            continue;
        }
        if let Some(msg) = event_from_frame(&frame) {
            if let Some(f) = sink.lock().expect("sink lock").as_ref() {
                f(msg);
            }
        }
    }
    // The sidecar is gone: every in-flight call fails honestly (dead → the
    // caller replaces the process and retries once; nothing hangs to timeout).
    fail_pending(&pending, "frida sidecar exited unexpectedly".to_string(), true);
}

fn fail_pending(pending: &Pending, message: String, tool_missing: bool) {
    let mut guard = pending.lock().expect("pending lock");
    if guard.is_empty() {
        return;
    }
    let error = if tool_missing {
        ErrorBody::new(ErrorCode::ToolMissing, message).with(json!({ "tool": "frida" }))
    } else {
        ErrorBody::new(ErrorCode::Internal, message)
    };
    for (_, tx) in guard.drain() {
        let _ = tx.send(Err(SidecarErr {
            error: error.clone(),
            dead: true,
        }));
    }
}

fn parse_frame(frame: &Value) -> Result<Value, SidecarErr> {
    if frame.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        return Ok(frame
            .get("result")
            .cloned()
            .unwrap_or_else(|| json!({})));
    }
    Err(SidecarErr {
        error: error_from_frame(frame),
        dead: false,
    })
}

fn error_from_frame(frame: &Value) -> ErrorBody {
    let err = frame.get("error").unwrap_or(frame);
    let code_str = err.get("code").and_then(Value::as_str).unwrap_or("internal");
    let code: ErrorCode =
        serde_json::from_value(Value::String(code_str.to_string())).unwrap_or(ErrorCode::Internal);
    let message = err
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("frida operation failed")
        .to_string();
    let mut body = ErrorBody::new(code, message);
    if let Some(details) = err.get("details") {
        if !details.is_null() {
            body = body.with(details.clone());
        }
    }
    body
}

fn event_from_frame(frame: &Value) -> Option<Message> {
    match frame.get("event").and_then(Value::as_str)? {
        "frida.message" => {
            let session_id = frame.get("session_id").and_then(Value::as_str)?.to_string();
            let script_id = frame
                .get("script_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let level = match frame.get("level").and_then(Value::as_str).unwrap_or("send") {
                "error" => Level::Error,
                "warning" => Level::Warning,
                "log" => Level::Log,
                _ => Level::Send,
            };
            let payload = frame.get("payload").cloned().unwrap_or(Value::Null);
            let data = frame.get("data").and_then(Value::as_str).map(str::to_string);
            Some(Message::EventFridaMessage(FridaMessage {
                session_id,
                script_id,
                level,
                payload,
                data,
            }))
        }
        "frida.detached" => {
            let session_id = frame.get("session_id").and_then(Value::as_str)?.to_string();
            let reason = frame.get("reason").and_then(Value::as_str).map(str::to_string);
            Some(Message::EventFridaDetached(FridaDetached {
                session_id,
                reason,
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_response_ok_returns_result() {
        let frame = json!({"id": "r-1", "ok": true, "result": {"session_id": "s-1", "pid": 7}});
        let out = parse_frame(&frame).expect("ok frame");
        assert_eq!(out["session_id"], "s-1");
    }

    #[test]
    fn sidecar_error_maps_frozen_code_and_details() {
        let frame = json!({
            "id": "r-1",
            "ok": false,
            "error": {"code": "not_authorized", "message": "denied", "details": {"reason": "operator_denied"}},
        });
        let e = parse_frame(&frame).err().expect("error frame");
        assert!(!e.dead);
        let text = serde_json::to_value(&e.error).unwrap();
        assert_eq!(text["code"], "not_authorized");
        assert_eq!(text["details"]["reason"], "operator_denied");
    }

    #[test]
    fn sidecar_unknown_error_code_is_internal_not_panicked() {
        let frame = json!({"id": "r-1", "ok": false, "error": {"code": "mystery", "message": "x"}});
        let e = parse_frame(&frame).err().expect("error frame");
        let text = serde_json::to_value(&e.error).unwrap();
        assert_eq!(text["code"], "internal");
        assert_eq!(text["message"], "x");
    }

    #[test]
    fn sidecar_event_frames_map_to_protocol_events() {
        let msg = json!({
            "event": "frida.message",
            "session_id": "s-1",
            "script_id": "apf-1",
            "level": "error",
            "payload": {"description": "boom"},
        });
        match event_from_frame(&msg) {
            Some(Message::EventFridaMessage(m)) => {
                assert_eq!(m.session_id, "s-1");
                assert_eq!(m.script_id, "apf-1");
                assert_eq!(m.level, Level::Error);
                assert_eq!(m.payload["description"], "boom");
                assert!(m.data.is_none());
            }
            other => panic!("expected EventFridaMessage, got {other:?}"),
        }

        let detached = json!({"event": "frida.detached", "session_id": "s-1", "reason": "process-terminated"});
        match event_from_frame(&detached) {
            Some(Message::EventFridaDetached(d)) => {
                assert_eq!(d.session_id, "s-1");
                assert_eq!(d.reason.as_deref(), Some("process-terminated"));
            }
            other => panic!("expected EventFridaDetached, got {other:?}"),
        }

        assert!(event_from_frame(&json!({"event": "nope"})).is_none());
    }

    #[test]
    fn sidecar_data_is_base64_passed_through() {
        let msg = json!({
            "event": "frida.message", "session_id": "s", "script_id": "x",
            "level": "send", "payload": "hi", "data": "AQID",
        });
        match event_from_frame(&msg) {
            Some(Message::EventFridaMessage(m)) => assert_eq!(m.data.as_deref(), Some("AQID")),
            other => panic!("expected EventFridaMessage, got {other:?}"),
        }
    }
}
