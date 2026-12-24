# APF <-> Bridge protocol v1 (frozen)

APF is the WebSocket **client**; the Bridge is the **server**. JSON text frames,
request/response correlation by `id`, plus server-pushed events.
Rust types: `src-tauri/src/proto/v1.rs`. Example frames, one per file:
`src-tauri/tests/fixtures/proto-v1/`.

## Transport

- URL `ws://127.0.0.1:<port>/v1`. The path must include `/v1`; a future `/v2` is a parallel endpoint.
- The server binds `127.0.0.1` only, never `0.0.0.0`.
- Port 47821 by default; `APF_BRIDGE_PORT` overrides it on the Bridge, `APF_BRIDGE_URL` on APF.
- Subprotocol `Sec-WebSocket-Protocol: apf-bridge-v1`.
- Maximum message size 16 MiB.
- The client pings every 15 s; the server drops a connection silent for 45 s.
- One client at a time. A second connection is closed with code `4409` (`busy`).

## Authentication

The client sends `Authorization: Bearer <token>` on the upgrade request. The
token is 32 random bytes as 64 hex characters, generated on each Bridge start,
shown in the Bridge window and pasted into APF (`APF_BRIDGE_TOKEN`).

| Condition | Result |
|---|---|
| Token missing | close `4401` `missing_bearer` |
| Token wrong | close `4401` `unauthorized`, then 5 s cooldown for that source address |
| Attempt during cooldown | close `4401` `rate_limited` |

Comparison is constant-time. No protocol message is accepted before authentication.

## Framing

```json
{ "id": "req-<uuid>", "type": "device.list", "payload": {} }
```

- Requests carry a client-generated `id`; responses echo it and append `.result` to the type.
- Errors use `type: "error"` with the request's `id`.
- Events use `type: "event.<name>"` and `id: null`.

## Errors

```json
{ "id": "req-1", "type": "error",
  "payload": { "code": "device_not_found", "message": "...", "details": {} } }
```

Codes (frozen; a new code requires `/v2`): `device_not_found`, `not_authorized`,
`tool_missing`, `timeout`, `internal`, `bad_request`, `unsupported`.

| Server condition | Response |
|---|---|
| Unknown message type | `unsupported`, `unknown type: <type>` |
| Known type the Bridge build does not implement yet | `unsupported` |
| Missing required field | `bad_request`, `details.missing: [...]` |
| Device not found | `device_not_found`, `details.udid` |
| A required host or device tool is absent | `tool_missing`, `details.tool` |
| Operation timed out | `timeout`, `details.op` and `details.elapsed_ms` |
| Consent denied or unavailable | `not_authorized`, `details.reason` |

Nothing is silently dropped, and an empty success is never used to mean failure.

## Catalog

| Request | Response | Purpose |
|---|---|---|
| `device.list` | `device.list.result` | Connected Android and iOS devices |
| `device.subscribe` | `device.subscribe.result`, then `event.device.changed` | Hotplug |
| `device.unsubscribe` | `device.unsubscribe.result` | Stop hotplug events |
| `device.shell` | `device.shell.result` | Run a shell command on an Android device (consent-gated) |
| `ios.info` | `ios.info.result` | Name, model, OS version and raw keys of one iOS device |
| `ios.trust` | `ios.trust.result` | Pairing state of one iOS device |
| `ios.apps` | `ios.apps.result` | Installed apps (consent-gated, `device.read`) |
| `frida.attach` | `frida.attach.result` | Attach to a running process |
| `frida.spawn` | `frida.spawn.result` | Spawn and attach |
| `frida.script.load` | `frida.script.load.result`, then `event.frida.message` | Load a script |
| `frida.script.unload` | `frida.script.unload.result` | Unload a script |
| `frida.detach` | `frida.detach.result` | End a session |
| `consent.ask` | `consent.ask.result` | Ask the operator for permission |
| `transport.http` | `transport.http.result` | HTTP request to the device via port forward |

Events: `event.device.changed`, `event.frida.message`, `event.frida.detached`,
`event.consent.result`.

### device.list

Request payload `{}`. The result's `sources` block says why a platform
contributed nothing (`{"libimobile": {"available": false, "reason": "tool_missing"}}`),
so an empty `devices` array is never ambiguous.

`trust_state`: `trusted` | `untrusted` | `pending` | `unknown`.
`connection`: `usb` | `network` | `unknown`.

### device.shell

`{ "udid": "...", "argv": ["getprop", "ro.product.model"] }` returns
`{ "stdout", "stderr", "exitCode" }`. `exitCode` is camelCase (the only such
field in v1) because the APF client already reads it.

`adb shell` joins `argv` with spaces and the **device** shell interprets the
result, so `argv` is not an injection boundary on the device. The operator
consents to the joined command string. Every call is consent-gated.

### ios.*

Request `{ "udid": "..." }`. A UDID is `8hex-16hex`, 40 hex or 25 hex characters;
anything else is `bad_request` with the value echoed in `details.udid`.

- `ios.info.result`: `{ "name", "model", "os_version", "raw": {} }`
- `ios.trust.result`: `{ "trust_state" }`
- `ios.apps.result`: `{ "apps": [{ "bundle_id", "version", "name" }] }`

In `device.list`, `sources.libimobile.reason` is `tool_missing`,
`windows_driver_missing`, `timeout` or the failing tool's message.

### frida.*

`target` is `{"pid": 1234}` or `{"package": "com.example.app"}`.
`event.frida.message` carries `level` (`send` | `error` | `warning` | `log`),
any JSON `payload`, and optional base64 `data`.

### consent.ask

`{ "capability", "udid" | null, "summary", "details": {}, "scope": "once" | "scan" | "always" }`
returns `{ "decision": "allow" | "deny" | "operator_away", "scope_granted", "reason" }`.
`scan` lasts for the current connection.

### transport.http

`{ "udid", "method", "url", "headers", "body_b64", "timeout_ms" }` returns
`{ "status", "headers", "body_b64", "elapsed_ms" }`.

## Versioning

- `/v1` is immutable. Adding a field is allowed and peers ignore unknown fields.
- Removing or renaming a field or message, or adding an error code, requires `/v2`.

## Security invariants

1. Loopback only.
2. Constant-time token comparison.
3. No `eval`-style payloads except `frida.script.load.source` (Frida JavaScript by design) and `device.shell.argv`; both require consent with capability `frida.script.load` / `device.shell`.
4. No message carries a host filesystem path.
5. Cooldown after a failed authentication.

## Not in v1

Binary framing, streaming file transfer, several concurrent clients, discovery, compression.
