//! Real-socket smoke test: exercises `bind_on` + `serve` + the auth layer over
//! an actual TCP connection (the oneshot tests in auth.rs never touch a socket).
use apf_bridge::http::{bind_on, generate_token, serve, AppState};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

fn get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    write!(s, "GET {path} HTTP/1.1
Host: x
Connection: close

").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn serve_answers_over_a_real_socket_and_enforces_auth() {
    let listener = bind_on(0).expect("ephemeral loopback bind");
    let addr = listener.local_addr().unwrap();
    assert!(addr.ip().is_loopback());
    let state = Arc::new(AppState::new(generate_token()));
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        rt.block_on(async { serve(listener, state).await.unwrap() });
    });
    let health = get(addr, "/health");
    assert!(health.starts_with("HTTP/1.1 200"), "health: {health}");
    let info = get(addr, "/v1/info");
    assert!(info.starts_with("HTTP/1.1 401"), "unauthenticated must be 401: {info}");
    assert!(info.contains("auth_required"));
}
