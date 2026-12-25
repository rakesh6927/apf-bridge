//! #3029 — the PythonFrida sidecar wiring, end-to-end across a REAL Python
//! interpreter running a fake sidecar script (no device, no `frida` module).
//!
//! Skipped gracefully when this machine has no Python on PATH (CI runners may
//! not ship one); on a host with Python the full round-trip — request/response
//! correlation, event frames, protocol error mapping, and the fatal-import
//! path — is exercised over real pipes.

use apf_bridge::frida_runtime::{FridaRuntime, PythonFrida};
use apf_bridge::proto::v1::{ErrorCode, Level, Message, Target};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FAKE_SIDECAR: &str = r#"
import json, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    cmd = json.loads(line)
    op = cmd.get("op")
    rid = cmd.get("id")
    if op == "attach":
        send({"id": rid, "ok": True, "result": {"session_id": "sess-1", "pid": 4242, "process_name": None}})
    elif op == "spawn":
        send({"id": rid, "ok": False, "error": {"code": "device_not_found", "message": "no such app", "details": {"target": cmd.get("target")}}})
    elif op == "script.load":
        send({"id": rid, "ok": True, "result": {"script_id": cmd["script_id"], "loaded": True}})
        send({"event": "frida.message", "session_id": cmd["session_id"], "script_id": cmd["script_id"], "level": "send", "payload": {"hello": "world"}})
        send({"event": "frida.detached", "session_id": cmd["session_id"], "reason": "process-terminated"})
    elif op == "detach":
        send({"id": rid, "ok": True, "result": {"detached": True}})
    elif op == "script.unload":
        send({"id": rid, "ok": False, "error": {"code": "bad_request", "message": "unknown frida script"}})
    else:
        send({"id": rid, "ok": False, "error": {"code": "bad_request", "message": "unknown op"}})
"#;

const FAKE_FATAL: &str = r#"
import json, sys, time
sys.stdout.write(json.dumps({"event": "fatal", "error": "frida_import_failed: No module named 'frida'"}) + "\n")
sys.stdout.flush()
time.sleep(0.05)
sys.exit(1)
"#;

fn python() -> Option<&'static str> {
    for cand in ["python3", "python"] {
        if std::process::Command::new(cand)
            .args(["-c", "print(1)"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return Some(cand);
        }
    }
    None
}

fn no_python() -> bool {
    match python() {
        Some(_) => false,
        None => {
            eprintln!("skipping: no python3/python on PATH for the sidecar test");
            true
        }
    }
}

#[tokio::test]
async fn sidecar_round_trips_requests_events_and_errors() {
    if no_python() {
        return;
    }
    let py = python().expect("python present");
    let rt = PythonFrida::new()
        .with_python(py)
        .with_script(FAKE_SIDECAR.to_string());
    let events: Arc<Mutex<Vec<Message>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_events = events.clone();
    rt.set_sink(Some(Arc::new(move |m: Message| {
        sink_events.lock().expect("events lock").push(m);
    })));

    let attach = rt
        .attach("emulator-5554", &Target::Pid(42))
        .await
        .expect("attach result");
    assert_eq!(attach.session_id, "sess-1");
    assert_eq!(attach.pid, 4242);
    assert!(attach.process_name.is_none());

    // A protocol error frame maps onto the frozen v1 shape with details.
    let err = rt
        .spawn("emulator-5554", &Target::Package("com.example.app".into()))
        .await
        .expect_err("spawn must fail");
    let v = serde_json::to_value(&err).expect("error serializes");
    assert_eq!(v["code"], "device_not_found");
    assert_eq!(v["message"], "no such app");
    assert_eq!(v["details"]["target"]["package"], "com.example.app");

    let loaded = rt
        .script_load("sess-1", "script-1", "console.log(1)")
        .await
        .expect("script.load");
    assert!(loaded.loaded);
    assert_eq!(loaded.script_id, "script-1");

    // Event frames flow through the reader task; wait briefly for both.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while events.lock().expect("events lock").len() < 2
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let seen = events.lock().expect("events lock").clone();
    assert!(
        seen.iter().any(|m| matches!(
            m,
            Message::EventFridaMessage(f)
                if f.session_id == "sess-1"
                    && f.script_id == "script-1"
                    && f.level == Level::Send
                    && f.payload["hello"] == "world"
        )),
        "frida.message event missing: {seen:?}"
    );
    assert!(
        seen.iter().any(|m| matches!(
            m,
            Message::EventFridaDetached(d)
                if d.session_id == "sess-1"
                    && d.reason.as_deref() == Some("process-terminated")
        )),
        "frida.detached event missing: {seen:?}"
    );

    // detach → result; script.unload → typed error frame.
    let detached = rt.detach("sess-1").await.expect("detach");
    assert!(detached.detached);
    let unload_err = rt
        .script_unload("sess-1", "nope")
        .await
        .expect_err("unknown script must fail");
    assert_eq!(unload_err.code, ErrorCode::BadRequest);
}

#[tokio::test]
async fn a_frida_import_failure_is_tool_missing_not_a_hang() {
    if no_python() {
        return;
    }
    let py = python().expect("python present");
    let rt = PythonFrida::new()
        .with_python(py)
        .with_script(FAKE_FATAL.to_string());
    let err = rt
        .attach("emulator-5554", &Target::Pid(1))
        .await
        .expect_err("fatal import must fail the call");
    let v = serde_json::to_value(&err).expect("error serializes");
    assert_eq!(v["code"], "tool_missing", "error: {v}");
    assert_eq!(v["details"]["tool"], "frida");
}
