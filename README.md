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

## API (v1)

| Route | Auth | Body / response |
|---|---|---|
| `GET /health` | none | `{"ok":true,"version":"<pkg version>","protocol":"v1"}` |
| `POST /auth` | none | `{"token":"<hex>"}` → `{"ok":true,"token":"<hex>"}` (401 on mismatch) |
| `GET /v1/info` | Bearer | bridge name/version/protocol |

Device routes (`/device/*`, `/frida/*`) land in R2/R3 — see the APF issues.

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
