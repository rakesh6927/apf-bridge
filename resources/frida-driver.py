#!/usr/bin/env python3
"""APF Bridge Frida session driver.

One process per Frida session. The Bridge (src-tauri/src/handlers/frida.rs)
spawns `python3 frida-driver.py <device> <attach|spawn> <pid|package> <value>`,
reads newline-delimited JSON *events* from stdout, and writes newline-delimited
JSON *commands* to stdin. Keeping the Frida session in Python means the Bridge
reuses the same host client operators already install (`pip install
frida-tools`, per frida.rs) instead of linking frida-core into the binary.

Honest-fail contract (mirrors the rest of the Bridge — never fabricate):
- Frida/python missing or any Frida call failing emits an `error` event with a
  real code + message; it never pretends a session or a script succeeded.
- stdout is the ONLY channel; every write is flushed and serialized under a
  lock so a message callback on Frida's thread never interleaves mid-line.

Events (stdout, one JSON object per line):
  {"ev":"session","pid":<int>,"name":<str|null>}         attach/spawn succeeded
  {"ev":"ok","for":"load"|"unload"|"detach",...}         a command completed
  {"ev":"error","for":<op|null>,"code":<str>,"message":<str>}
  {"ev":"message","script_id":<str>,"level":"send"|"error","payload":<any>,"data":<b64|null>}
  {"ev":"detached","reason":<str>}                         session ended

Commands (stdin, one JSON object per line):
  {"op":"load","script_id":<str>,"source":<str>}
  {"op":"unload","script_id":<str>}
  {"op":"detach"}
"""

import base64
import json
import os
import sys
import threading

_LOCK = threading.Lock()


def emit(obj):
    with _LOCK:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def main():
    try:
        import frida
    except Exception as e:  # noqa: BLE001 - report any import failure verbatim
        emit({"ev": "error", "for": None, "code": "tool_missing",
              "message": "frida python module not installed (pip install frida-tools): %s" % e})
        return

    if len(sys.argv) < 5:
        emit({"ev": "error", "for": None, "code": "bad_request",
              "message": "usage: frida-driver <device> <attach|spawn> <pid|package> <value>"})
        return
    device_id, mode, tkind, tval = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]

    try:
        device = frida.get_device(device_id, timeout=10)
    except Exception as e:  # noqa: BLE001
        emit({"ev": "error", "for": None, "code": "device_not_found", "message": str(e)})
        return

    # A detach can come from an explicit command or from the target dying; emit
    # the terminal `detached` exactly once, then exit so the Bridge sees EOF.
    done = threading.Event()

    def finish(reason):
        if not done.is_set():
            done.set()
            emit({"ev": "detached", "reason": str(reason)})
        os._exit(0)

    try:
        if mode == "spawn":
            if tkind != "package":
                emit({"ev": "error", "for": None, "code": "bad_request",
                      "message": "spawn needs a package target"})
                return
            pid = device.spawn([tval])
            session = device.attach(pid)
        elif mode == "attach":
            if tkind == "pid":
                pid = int(tval)
                session = device.attach(pid)
            else:
                session = device.attach(tval)
                pid = getattr(session, "pid", 0) or 0
        else:
            emit({"ev": "error", "for": None, "code": "bad_request",
                  "message": "mode must be attach or spawn"})
            return
    except ValueError:
        emit({"ev": "error", "for": None, "code": "bad_request", "message": "pid must be an integer"})
        return
    except Exception as e:  # noqa: BLE001
        emit({"ev": "error", "for": None, "code": "internal", "message": str(e)})
        return

    session.on("detached", lambda reason, *a: finish(reason))

    name = tval if tkind == "package" else None
    emit({"ev": "session", "pid": pid, "name": name})

    if mode == "spawn":
        try:
            device.resume(pid)
        except Exception as e:  # noqa: BLE001
            emit({"ev": "error", "for": None, "code": "internal", "message": "resume failed: %s" % e})

    scripts = {}

    def make_cb(script_id):
        def cb(message, data):
            mtype = message.get("type", "send")
            level = "error" if mtype == "error" else "send"
            payload = message.get("payload") if mtype == "send" else message
            obj = {"ev": "message", "script_id": script_id, "level": level, "payload": payload}
            obj["data"] = base64.b64encode(data).decode() if data is not None else None
            emit(obj)
        return cb

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
        except Exception:  # noqa: BLE001
            emit({"ev": "error", "for": None, "code": "bad_request", "message": "command is not JSON"})
            continue
        op = cmd.get("op")
        if op == "load":
            sid = cmd.get("script_id")
            try:
                sc = session.create_script(cmd.get("source", ""))
                sc.on("message", make_cb(sid))
                sc.load()
                scripts[sid] = sc
                emit({"ev": "ok", "for": "load", "script_id": sid})
            except Exception as e:  # noqa: BLE001
                emit({"ev": "error", "for": "load", "code": "internal", "message": str(e)})
        elif op == "unload":
            sid = cmd.get("script_id")
            sc = scripts.pop(sid, None)
            try:
                if sc is not None:
                    sc.unload()
                emit({"ev": "ok", "for": "unload", "script_id": sid})
            except Exception as e:  # noqa: BLE001
                emit({"ev": "error", "for": "unload", "code": "internal", "message": str(e)})
        elif op == "detach":
            try:
                session.detach()
            except Exception:  # noqa: BLE001
                pass
            emit({"ev": "ok", "for": "detach"})
            finish("requested")
        else:
            emit({"ev": "error", "for": None, "code": "bad_request", "message": "unknown op: %s" % op})

    # stdin closed without an explicit detach — tear the session down cleanly.
    try:
        session.detach()
    except Exception:  # noqa: BLE001
        pass
    finish("stdin_closed")


if __name__ == "__main__":
    main()
