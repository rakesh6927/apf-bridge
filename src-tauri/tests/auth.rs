//! Integration tests for the auth middleware (R1 acceptance test):
//! 401 without token, 200 with token, on a protected route. /health stays
//! public. A wrong token denies. The middleware never fails open.

use apf_bridge::http::{self, AppState};
use axum::body::Body;
use axum::http::{Request, StatusCode, header::AUTHORIZATION};
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;

fn app(token: impl Into<String>) -> axum::Router {
    http::build_router(Arc::new(AppState::new(token.into())))
}

async fn body_json(body: Body) -> serde_json::Value {
    let bytes = body
        .collect()
        .await
        .expect("body collect")
        .to_bytes();
    serde_json::from_slice(&bytes).expect("response body must be JSON")
}

#[tokio::test]
async fn protected_route_is_401_without_token() {
    let res = app("cafe".repeat(32))
        .oneshot(
            Request::builder()
                .uri("/v1/info")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let v = body_json(res.into_body()).await;
    assert_eq!(v["error"], "auth_required");
}

#[tokio::test]
async fn protected_route_is_401_with_wrong_token() {
    let res = app("a".repeat(64))
        .oneshot(
            Request::builder()
                .uri("/v1/info")
                .header(AUTHORIZATION, format!("Bearer {}", "f".repeat(64)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let v = body_json(res.into_body()).await;
    assert_eq!(v["error"], "auth_required");
}

#[tokio::test]
async fn protected_route_is_401_with_malformed_header() {
    let res = app("b".repeat(32))
        .oneshot(
            Request::builder()
                .uri("/v1/info")
                .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn protected_route_is_200_with_valid_token() {
    let token = http::generate_token();
    let res = app(token.clone())
        .oneshot(
            Request::builder()
                .uri("/v1/info")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v = body_json(res.into_body()).await;
    assert_eq!(v["protocol"], "v1");
    // The token is exchanged via /auth only; an authed route must not
    // echo it back.
    assert_eq!(v["token_configured"], true);
    assert!(v.get("token").is_none(), "must not leak the token");
}

#[tokio::test]
async fn auth_endpoint_exchanges_valid_token() {
    let token = http::generate_token();
    let res = app(token.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth")
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"token":"{token}"}}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v = body_json(res.into_body()).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["token"], token);
}

#[tokio::test]
async fn auth_endpoint_rejects_wrong_token() {
    let res = app("c".repeat(32))
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/auth")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"token":"deadbeef"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let v = body_json(res.into_body()).await;
    assert_eq!(v["error"], "auth_required");
}

#[tokio::test]
async fn health_is_public() {
    let res = app("d".repeat(32))
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let v = body_json(res.into_body()).await;
    assert_eq!(v["ok"], true);
    assert_eq!(v["protocol"], "v1");
    assert!(v["version"].as_str().is_some());
}

#[tokio::test]
async fn unknown_route_without_token_is_401_not_404() {
    // Auth runs BEFORE routing on protected routes: a tokenless probe must
    // never even reveal which routes exist.
    let res = app("e".repeat(32))
        .oneshot(
            Request::builder()
                .uri("/device/list")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let v = body_json(res.into_body()).await;
    assert_eq!(v["error"], "auth_required");
}
