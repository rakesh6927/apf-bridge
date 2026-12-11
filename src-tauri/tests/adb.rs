//! Integration tests for the R2 adb routes (issue #2982 acceptance test):
//! a fake `adb` shim on PATH backs the whole surface — discovery parsing,
//! wireless pair/connect, sticky serial, and the honest `adb_not_found` /
//! verbatim-stderr paths. No real device or real adb needed.

use apf_bridge::http::{self, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode, header::AUTHORIZATION};
use http_body_util::BodyExt;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tower::ServiceExt;

const TOKEN: &str = "ab01";

static SHIM_SEQ: AtomicU64 = AtomicU64::new(0);

/// A temp dir holding a fake `adb` executable. Removed on drop. Unique per
/// instance so parallel tests never share (or delete) each other's shim.
struct Shim {
    dir: PathBuf,
}

impl Shim {
    /// `ok`: happy-path adb (devices -l / devices / getprop / pair / connect).
    /// `empty`: adb present but zero devices attached.
    /// `pair_fail`: `adb pair` exits 1 with stderr.
    /// `connect_fail`: `adb connect` exits 1 with stderr; devices empty.
    fn new(kind: &str) -> Shim {
        let n = SHIM_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "apf-bridge-adb-shim-{}-{n}-{kind}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let body = shim_script(kind);
        if cfg!(windows) {
            std::fs::write(dir.join("adb.cmd"), body).unwrap();
        } else {
            let path = dir.join("adb");
            std::fs::write(&path, body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        Shim { dir }
    }

    fn path_env(&self) -> std::ffi::OsString {
        std::env::join_paths(std::iter::once(&self.dir)).unwrap()
    }
}

impl Drop for Shim {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn shim_script(kind: &str) -> String {
    let list = "List of devices attached\n\
                R3CNB0XYZ device usb:1-1 product:shiba model:Pixel_8 device:shiba transport_id:1\n\
                192.168.1.5:5555 device product:raven model:Pixel_6_Pro transport_id:2\n\
                BADET2 unauthorized\n";
    let verify = "List of devices attached\n\
                  192.168.1.5:5555 device product:raven transport_id:2\n";
    if cfg!(windows) {
        match kind {
            "ok" => format!(
                "@echo off\r\n\
                 if \"%1\"==\"devices\" if \"%2\"==\"-l\" (\r\n\
                 echo List of devices attached\r\n\
                 echo R3CNB0XYZ device usb:1-1 product:shiba model:Pixel_8 device:shiba transport_id:1\r\n\
                 echo 192.168.1.5:5555 device product:raven model:Pixel_6_Pro transport_id:2\r\n\
                 echo BADET2 unauthorized\r\n\
                 exit /b 0\r\n)\r\n\
                 if \"%1\"==\"devices\" if \"%2\"==\"\" (\r\n\
                 echo List of devices attached\r\n\
                 echo 192.168.1.5:5555 device product:raven transport_id:2\r\n\
                 exit /b 0\r\n)\r\n\
                 if \"%1\"==\"-s\" (\r\n\
                 if \"%2\"==\"R3CNB0XYZ\" (echo Pixel 8) else (echo Pixel 6 Pro)\r\n\
                 exit /b 0\r\n)\r\n\
                 if \"%1\"==\"pair\" (\r\n\
                 echo Successfully paired to 127.0.0.1:5555\r\n\
                 exit /b 0\r\n)\r\n\
                 if \"%1\"==\"connect\" (\r\n\
                 echo connected to 192.168.1.5:5555\r\n\
                 exit /b 0\r\n)\r\n\
                 if \"%1\"==\"disconnect\" (\r\n\
                 exit /b 0\r\n)\r\n\
                 echo unexpected adb args 1>&2\r\n\
                 exit /b 9\r\n"
            ),
            "empty" => "@echo off\r\n\
                 if \"%1\"==\"devices\" (\r\n\
                 echo List of devices attached\r\n\
                 exit /b 0\r\n)\r\n\
                 if \"%1\"==\"-s\" (\r\n\
                 exit /b 0\r\n)\r\n\
                 echo unexpected adb args 1>&2\r\n\
                 exit /b 9\r\n"
                .to_string(),
            "pair_fail" => "@echo off\r\n\
                 if \"%1\"==\"pair\" (\r\n\
                 echo error: invalid pairing code 1>&2\r\n\
                 exit /b 1\r\n)\r\n\
                 echo unexpected adb args 1>&2\r\n\
                 exit /b 9\r\n"
                .to_string(),
            "connect_fail" => "@echo off\r\n\
                 if \"%1\"==\"devices\" (\r\n\
                 echo List of devices attached\r\n\
                 exit /b 0\r\n)\r\n\
                 if \"%1\"==\"connect\" (\r\n\
                 echo error: cannot connect to 192.168.1.5:5555: connection refused 1>&2\r\n\
                 exit /b 1\r\n)\r\n\
                 echo unexpected adb args 1>&2\r\n\
                 exit /b 9\r\n"
                .to_string(),
            _ => panic!("unknown shim kind {kind}"),
        }
    } else {
        match kind {
            "ok" => format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"devices\" ] && [ \"$2\" = \"-l\" ]; then\n\
                 printf '{list}'\n\
                 elif [ \"$1\" = \"devices\" ]; then\n\
                 printf '{verify}'\n\
                 elif [ \"$1\" = \"-s\" ]; then\n\
                 if [ \"$2\" = \"R3CNB0XYZ\" ]; then echo \"Pixel 8\"; else echo \"Pixel 6 Pro\"; fi\n\
                 elif [ \"$1\" = \"pair\" ]; then\n\
                 echo \"Successfully paired to 127.0.0.1:5555\"\n\
                 elif [ \"$1\" = \"connect\" ]; then\n\
                 echo \"connected to 192.168.1.5:5555\"\n\
                 elif [ \"$1\" = \"disconnect\" ]; then\n\
                 exit 0\n\
                 else\n\
                 echo \"unexpected adb args\" >&2\n\
                 exit 9\n\
                 fi\n"
            ),
            "empty" => "#!/bin/sh\n\
                 if [ \"$1\" = \"devices\" ]; then\n\
                 printf 'List of devices attached\\n'\n\
                 elif [ \"$1\" = \"-s\" ]; then\n\
                 exit 0\n\
                 else\n\
                 echo \"unexpected adb args\" >&2\n\
                 exit 9\n\
                 fi\n"
                .to_string(),
            "pair_fail" => "#!/bin/sh\n\
                 if [ \"$1\" = \"pair\" ]; then\n\
                 echo \"error: invalid pairing code\" >&2\n\
                 exit 1\n\
                 fi\n\
                 echo \"unexpected adb args\" >&2\n\
                 exit 9\n"
                .to_string(),
            "connect_fail" => "#!/bin/sh\n\
                 if [ \"$1\" = \"devices\" ]; then\n\
                 printf 'List of devices attached\\n'\n\
                 exit 0\n\
                 elif [ \"$1\" = \"connect\" ]; then\n\
                 echo \"error: cannot connect to 192.168.1.5:5555: connection refused\" >&2\n\
                 exit 1\n\
                 else\n\
                 echo \"unexpected adb args\" >&2\n\
                 exit 9\n\
                 fi\n"
                .to_string(),
            _ => panic!("unknown shim kind {kind}"),
        }
    }
}

async fn body_json(body: Body) -> Value {
    let bytes = body.collect().await.expect("body collect").to_bytes();
    serde_json::from_slice(&bytes).expect("response body must be JSON")
}

async fn run(state: Arc<AppState>, req: Request<Body>) -> (StatusCode, Value) {
    let res = http::build_router(state).oneshot(req).await.unwrap();
    let status = res.status();
    (status, body_json(res.into_body()).await)
}

fn get(uri: &str) -> Request<Body> {
    Request::builder()
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap()
}

fn post(uri: &str, json: &str) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(AUTHORIZATION, format!("Bearer {TOKEN}"))
        .header("content-type", "application/json")
        .body(Body::from(json.to_string()))
        .unwrap()
}

#[tokio::test]
async fn device_list_via_shim_parses_discovery() {
    let shim = Shim::new("ok");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let (status, v) = run(state, get("/device/list")).await;
    assert_eq!(status, StatusCode::OK);
    let devices = v["devices"].as_array().expect("devices array");
    assert_eq!(devices.len(), 3, "canned output has 3 rows, none fabricated");

    let usb = &devices[0];
    assert_eq!(usb["serial"], "R3CNB0XYZ");
    assert_eq!(usb["transport"], "usb");
    assert_eq!(usb["state"], "device");
    assert_eq!(usb["model"], "Pixel 8", "model comes from getprop via -s");

    let tcp = &devices[1];
    assert_eq!(tcp["serial"], "192.168.1.5:5555");
    assert_eq!(tcp["transport"], "tcp", "ip:port serial classifies as tcp");
    assert_eq!(tcp["model"], "Pixel 6 Pro");

    let unauthorized = &devices[2];
    assert_eq!(unauthorized["serial"], "BADET2");
    assert_eq!(unauthorized["state"], "unauthorized");
    assert_eq!(unauthorized["model"], "", "no model for unauthorized");
}

#[tokio::test]
async fn device_list_without_adb_is_adb_not_found_with_hint() {
    // Pinned PATH with nothing on it → the honest error, never a stub list.
    let empty = std::ffi::OsString::new();
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(empty));
    let (status, v) = run(state, get("/device/list")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["error"], "adb_not_found");
    assert!(
        v["install_hint"].as_str().is_some_and(|s| !s.is_empty()),
        "install_hint must be populated"
    );
}

#[tokio::test]
async fn device_list_empty_is_ok_not_fabricated() {
    let shim = Shim::new("empty");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let (status, v) = run(state, get("/device/list")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["devices"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn device_pair_via_shim_ok() {
    let shim = Shim::new("ok");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let (status, v) = run(
        state,
        post("/device/pair", r#"{"host":"127.0.0.1:5555","code":"123456"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], true);
    assert_eq!(v["host_port"], "127.0.0.1:5555");
    assert!(v.get("error").is_none());
}

#[tokio::test]
async fn device_pair_failure_surfaces_stderr_verbatim() {
    let shim = Shim::new("pair_fail");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let (status, v) = run(
        state,
        post("/device/pair", r#"{"host":"127.0.0.1:5555","code":"000000"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], false);
    assert_eq!(
        v["error"],
        "error: invalid pairing code\n",
        "adb stderr must be carried verbatim, not reinterpreted"
    );
}

#[tokio::test]
async fn device_connect_via_shim_ok_and_sticky() {
    let shim = Shim::new("ok");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let (status, v) = run(
        state.clone(),
        post("/device/connect", r#"{"host":"192.168.1.5:5555"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], true);
    assert_eq!(v["serial"], "192.168.1.5:5555");
    assert!(
        state.paired().contains("192.168.1.5:5555"),
        "successful connect stores the sticky serial"
    );
}

#[tokio::test]
async fn device_connect_defaults_port_5555() {
    let shim = Shim::new("ok");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let (_, v) = run(
        state,
        post("/device/connect", r#"{"host":"192.168.1.5"}"#),
    )
    .await;
    assert_eq!(v["serial"], "192.168.1.5:5555", "port 5555 defaulted");
}

#[tokio::test]
async fn device_connect_failure_is_not_ok_and_reports_stderr() {
    let shim = Shim::new("connect_fail");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));
    let (status, v) = run(
        state.clone(),
        post("/device/connect", r#"{"host":"192.168.1.5:5555"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], false);
    assert!(
        v.get("serial").is_none(),
        "a failed connect must not invent a serial"
    );
    assert_eq!(
        v["error"],
        "error: cannot connect to 192.168.1.5:5555: connection refused\n",
        "stderr verbatim"
    );
    assert!(
        !state.paired().contains("192.168.1.5:5555"),
        "a failed connect must not store a sticky serial"
    );
}

#[tokio::test]
async fn connect_then_disconnect_round_trip_through_sticky_state() {
    let shim = Shim::new("ok");
    let state = Arc::new(AppState::new(TOKEN.into()).with_adb_path_env(shim.path_env()));

    let (status, v) = run(
        state.clone(),
        post("/device/connect", r#"{"host":"192.168.1.5:5555"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], true);
    assert!(
        state.paired().contains("192.168.1.5:5555"),
        "sticky serial stored on connect"
    );

    let (status, v) = run(
        state.clone(),
        post("/device/disconnect", r#"{"serial":"192.168.1.5:5555"}"#),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], true);
    assert!(
        !state.paired().contains("192.168.1.5:5555"),
        "sticky serial dropped on disconnect"
    );
}
