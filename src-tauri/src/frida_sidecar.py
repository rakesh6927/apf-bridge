# apf-bridge Frida sidecar — protocol v1 frida.* operations (#3029).
#
# Spawned by the Bridge's PythonFrida runtime (frida_runtime.rs) with the
# `frida` Python module that the host already carries from frida-tools — the
# same install that provides frida-ps, which R3 requires.
#
# Wire: one JSON object per line on stdin (commands) and stdout (responses and
# events). Every command carries an "id"; every response echoes it:
#   {"id": "r-1", "ok": true, "result": {...}}
#   {"id": "r-1", "ok": false, "error": {"code": "...", "message": "...", "details": {...}}}
# Events (no id):
#   {"event": "frida.message", "session_id": "...", "script_id": "...", "level": "send|error|warning|log", "payload": ..., "data": "<b64>"?}
#   {"event": "frida.detached", "session_id": "...", "reason": "..."}
#   {"event": "fatal", "error": "..."}   # frida could not be imported; exits 1
#
# Security invariants (mirrored from the Bridge):
# - No host path is read or written from a command (the Bridge owns paths).
# - Errors map onto the frozen protocol v1 codes; an unknown failure is
#   `internal` with the real message, never a fabricated success.
# - A spawn stays paused until the first script loads (frida CLI semantics),
#   then resumes. Detach resumes a still-paused spawn before detaching, so a
#   script-less spawn never leaves the app frozen.

import base64
import json
import sys
import threading


def _write(obj):
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


try:
    import frida
except Exception as exc:  # noqa: BLE001 — surfaced as a fatal frame, never a silent exit
    _write({"event": "fatal", "error": "frida_import_failed: %s" % exc})
    sys.exit(1)


_out_lock = threading.Lock()


def send(obj):
    with _out_lock:
        _write(obj)


class BridgeError(Exception):
    def __init__(self, code, message, details=None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details


class SessionMissing(BridgeError):
    def __init__(self, session_id):
        super().__init__("bad_request", "unknown frida session", {"session_id": session_id})


_sessions = {}
_seq = [0]
_seq_lock = threading.Lock()


def _next_id(prefix):
    with _seq_lock:
        _seq[0] += 1
        return "%s-%d" % (prefix, _seq[0])


def _device(udid):
    for dev in frida.get_device_manager().enumerate_devices():
        if getattr(dev, "id", None) == udid:
            return dev
    raise BridgeError("device_not_found", "no frida device with that serial", {"udid": udid})


def _pid_for(dev, target):
    if not isinstance(target, dict):
        raise BridgeError("bad_request", "target must be an object")
    if "pid" in target:
        pid = int(target["pid"])
        if pid <= 0:
            raise BridgeError("bad_request", "target.pid must be positive")
        return pid, None
    pkg = target.get("package")
    if not isinstance(pkg, str) or not pkg:
        raise BridgeError("bad_request", "target needs pid or package")
    try:
        proc = dev.get_process(pkg)
    except frida.ProcessNotFoundError as exc:
        raise BridgeError("device_not_found", str(exc), {"target": {"package": pkg}})
    return int(getattr(proc, "pid", proc)), pkg


def _on_message(session_id, script_id):
    def callback(message, data):
        kind = message.get("type")
        if kind == "error":
            level = "error"
            payload = {
                "description": message.get("description"),
                "stack": message.get("stack"),
                "fileName": message.get("fileName"),
                "lineNumber": message.get("lineNumber"),
                "columnNumber": message.get("columnNumber"),
            }
        elif kind == "log":
            lvl = message.get("level")
            level = lvl if lvl in ("error", "warning") else "log"
            payload = message.get("payload")
        elif kind == "warning":
            level = "warning"
            payload = message.get("payload")
        else:
            level = "send"
            payload = message.get("payload")
        frame = {
            "event": "frida.message",
            "session_id": session_id,
            "script_id": script_id,
            "level": level,
            "payload": payload,
        }
        if data is not None:
            try:
                frame["data"] = base64.b64encode(bytes(data)).decode("ascii")
            except Exception:  # noqa: BLE001 — a non-bytes data payload is dropped, never fatal
                pass
        send(frame)

    return callback


def _on_detached(session_id):
    def callback(reason, _crash):
        _sessions.pop(session_id, None)
        send(
            {
                "event": "frida.detached",
                "session_id": session_id,
                "reason": str(reason),
            }
        )

    return callback


def _new_session(dev, sess, pid, process_name, pending_resume):
    session_id = _next_id("sess")
    _sessions[session_id] = {
        "dev": dev,
        "session": sess,
        "pid": pid,
        "scripts": {},
        "resume": pending_resume,
    }
    sess.on("detached", _on_detached(session_id))
    return session_id


def _op_attach(cmd):
    dev = _device(cmd["udid"])
    pid, package = _pid_for(dev, cmd["target"])
    sess = dev.attach(pid)
    session_id = _new_session(dev, sess, pid, package, None)
    return {"session_id": session_id, "pid": pid, "process_name": package}


def _op_spawn(cmd):
    target = cmd["target"]
    package = target.get("package") if isinstance(target, dict) else None
    if not isinstance(package, str) or not package:
        raise BridgeError("bad_request", "frida.spawn needs target.package")
    dev = _device(cmd["udid"])
    try:
        pid = int(dev.spawn([package]))
    except frida.ExecutableNotFoundError as exc:
        raise BridgeError("device_not_found", str(exc), {"target": {"package": package}})
    except frida.InvalidArgumentError as exc:
        raise BridgeError("bad_request", str(exc), {"target": {"package": package}})
    sess = dev.attach(pid)
    # Spawned process is PAUSED until the first script loads (frida CLI order:
    # spawn -> attach -> load script -> resume), so early hooks see startup.
    session_id = _new_session(dev, sess, pid, package, pid)
    return {"session_id": session_id, "pid": pid, "process_name": package}


def _session(cmd):
    sid = cmd.get("session_id")
    state = _sessions.get(sid) if isinstance(sid, str) else None
    if state is None:
        raise SessionMissing(sid)
    return sid, state


def _op_script_load(cmd):
    sid, state = _session(cmd)
    script_id = cmd.get("script_id")
    source = cmd.get("source")
    if not isinstance(script_id, str) or not script_id or not isinstance(source, str) or not source:
        raise BridgeError("bad_request", "frida.script.load needs session_id, script_id and source")
    script = state["session"].create_script(source, name=script_id)
    script.on("message", _on_message(sid, script_id))
    script.load()
    state["scripts"][script_id] = script
    if state["resume"] is not None:
        pid = state["resume"]
        state["resume"] = None
        try:
            state["dev"].resume(pid)
        except Exception as exc:  # noqa: BLE001 — surfaced, never swallowed
            raise BridgeError("internal", "frida_resume_failed: %s" % exc)
    return {"script_id": script_id, "loaded": True}


def _op_script_unload(cmd):
    sid, state = _session(cmd)
    script_id = cmd.get("script_id")
    script = state["scripts"].pop(script_id, None) if isinstance(script_id, str) else None
    if script is None:
        raise BridgeError(
            "bad_request",
            "unknown frida script",
            {"session_id": sid, "script_id": script_id},
        )
    script.unload()
    return {}


def _op_detach(cmd):
    sid = cmd.get("session_id")
    state = _sessions.pop(sid, None) if isinstance(sid, str) else None
    if state is None:
        raise SessionMissing(sid)
    try:
        state["session"].detach()
    finally:
        # Leave no paused spawn behind: a session that never loaded a script
        # still gets its process resumed before the Bridge lets go.
        if state["resume"] is not None:
            try:
                state["dev"].resume(state["resume"])
            except Exception:  # noqa: BLE001 — best-effort on teardown
                pass
    return {"detached": True}


_OPS = {
    "attach": _op_attach,
    "spawn": _op_spawn,
    "script.load": _op_script_load,
    "script.unload": _op_script_unload,
    "detach": _op_detach,
}


def _classify(exc):
    if isinstance(exc, BridgeError):
        return exc.code, exc.message, exc.details
    if isinstance(exc, frida.ServerNotRunningError):
        return "tool_missing", str(exc), {"tool": "frida-server"}
    if isinstance(exc, frida.ProcessNotFoundError):
        return "device_not_found", str(exc), None
    if isinstance(exc, frida.ExecutableNotFoundError):
        return "device_not_found", str(exc), None
    if isinstance(exc, frida.TimedOutError):
        return "timeout", str(exc), None
    if isinstance(exc, frida.PermissionDeniedError):
        return "not_authorized", str(exc), None
    if isinstance(exc, frida.InvalidArgumentError):
        return "bad_request", str(exc), None
    return "internal", "%s: %s" % (type(exc).__name__, exc), None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
        except Exception:  # noqa: BLE001 — malformed frame: the Bridge always pairs ids
            continue
        rid = cmd.get("id")
        op = cmd.get("op")
        fn = _OPS.get(op)
        if fn is None:
            err = {"code": "bad_request", "message": "unknown sidecar op: %r" % (op,)}
            send({"id": rid, "ok": False, "error": err})
            continue
        try:
            result = fn(cmd)
            send({"id": rid, "ok": True, "result": result})
        except Exception as exc:  # noqa: BLE001 — every failure is a typed error frame
            code, message, details = _classify(exc)
            err = {"code": code, "message": message}
            if details is not None:
                err["details"] = details
            send({"id": rid, "ok": False, "error": err})


if __name__ == "__main__":
    main()
