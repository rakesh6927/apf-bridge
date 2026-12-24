# apf-bridge

Local companion bridge for [APF](https://github.com/rakesh6927/APF) (Track 2):
a Tauri 2.x desktop app that exposes a **localhost-only** HTTP bridge the APF
scanner uses to reach attached devices (adb / frida — R2/R3) without the
scanner itself needing host access.

Part of APF issue [#2978](https://github.com/rakesh6927/APF/issues/2978).

## Security model

Mirrors APF's invariants: **honest-fail LOUD, never fail open.**

- **Binds `127.0.0.1` ONLY**, on the fixed port `17654`. A bind to `0.0.0.0`
  anywhere is a review blocker. If the port is taken, the app exits non-zero
  with `port_in_use` on stderr — it never auto-rebinds to another port
  (APF expects a fixed endpoint).
- **Per-start bearer token**: on every start, 32 cryptographically random
  bytes (`rand::rngs::OsRng`) are hex-encoded (64 chars) and shown in the
  window UI. The operator copies it into APF once.
- **Constant-time auth**: every token comparison uses `subtle::ConstantTimeEq`.
  Every route except `GET /health` and `POST /auth` requires
  `Authorization: Bearer <token>`; missing/wrong/malformed token →
  `401 {"error":"auth_required"}`. Auth runs before routing, so a tokenless
  probe cannot enumerate routes.

## APF connection (protocol v1)

APF connects to `ws://127.0.0.1:47821/v1` (`APF_BRIDGE_PORT` to change it) with
the token from the window as `APF_BRIDGE_TOKEN`. The messages are specified in
[`docs/protocol-v1.md`](docs/protocol-v1.md). The HTTP API on `17654` below is
separate.

## Consent

Device operations need your approval in the Bridge window: Deny, Allow once,
Allow this scan, or Allow always. Destructive capabilities (the list is in
[`destructive.rs`](src-tauri/src/consent/destructive.rs)) cannot be saved as
"always" and autonomy never covers them. No answer within 60 s means no.

| Setting | Effect |
|---|---|
| `BRIDGE_AUTONOMY` | `off` (default), `*`, or `capabilities: a, b` |
| `BRIDGE_CONSENT_TIMEOUT_MS` | Prompt timeout |
| `BRIDGE_DATA_DIR` | Where `consent.db` and `autonomy.json` live |

## HTTP API (v1)

| Route | Auth | Body / response |
|---|---|---|
| `GET /health` | none | `{"ok":true,"version":"<pkg version>","protocol":"v1"}` |
| `POST /auth` | none | `{"token":"<hex>"}` → `{"ok":true,"token":"<hex>"}` (401 on mismatch) |
| `GET /v1/info` | Bearer | bridge name/version/protocol |
| `GET /device/list` | Bearer | `{"devices":[{serial,transport,state,model}]}` |
| `POST /device/pair` | Bearer | `{"host","code"}` → `{"ok","host_port","error?"}` |
| `POST /device/connect` | Bearer | `{"host"}` → `{"ok","serial?","error?"}` (verified via a follow-up `adb devices`) |
| `POST /device/disconnect` | Bearer | `{"serial"}` → `{"ok":true}` |
| `POST /frida/provision` | Bearer | `{"serial","version?"}` → NDJSON step stream, ends with `done` or `error` |
| `GET /frida/status` | Bearer | `?serial=` (or `{"serial"}` body) → `{"running","pid?","version?"}` |

The adb routes shell out to `adb` on PATH (never a shell string). If `adb`
is missing, every route returns
`{"error":"adb_not_found","install_hint":"<platform-specific>"}` — never a
silent empty result. A nonzero adb exit surfaces the process stderr
**verbatim**. Zero devices → `{"devices":[]}`. Successful connects are
remembered (sticky serials) for the app's lifetime.

Frida provisioning (`POST /frida/provision`) runs the full pipeline —
ABI detect (`getprop ro.product.cpu.abi`), pinned-manifest lookup
(`resources/frida-versions.json`, embedded at compile time), download with
**SHA-256 verified while streaming** (partial file deleted on any failure,
`frida_checksum_mismatch` carries expected/actual), xz extract, `adb push`
to `/data/local/tmp/frida-server-<version>`, `chmod 755`, detached
`nohup` launch, and an RPC handshake check (`frida-ps -D <serial>`, 5s
timeout → `frida_rpc_timeout` with the device log tail attached).
Unsupported ABIs and unpinned versions are honest errors — no guess, no
fallback. Each log line is newline-delimited JSON.

## Development

```sh
npm install            # frontend deps (Svelte + Vite, ~30 LOC placeholder UI)
npm run build          # required before cargo: assets are embedded at compile time
cargo test             # unit + integration tests (src-tauri/)
npx tauri dev          # run the app in dev mode
npx tauri build --no-bundle   # release binary (installers/signing: R7)
```

Python 3 to regenerate the placeholder icons: `python scripts/gen-icons.py`.

CI (`.github/workflows/build.yml`) builds on ubuntu / windows / macos and
uploads the release binary per OS.

## License

MIT — see [LICENSE](LICENSE).
