//! Protocol v1 contract (rakesh6927/APF#2991).

use apf_bridge::proto::v1::*;
use serde_json::Value;

fn fixtures() -> Vec<(String, String)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/proto-v1");
    let mut out: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(p).unwrap())
        })
        .collect();
    out.sort();
    out
}

#[test]
fn every_fixture_round_trips_without_losing_or_adding_fields() {
    let all = fixtures();
    assert!(all.len() >= 22, "fixtures went missing: {}", all.len());
    for (name, text) in all {
        let parsed: Envelope =
            serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        let back: Value = serde_json::to_value(&parsed).unwrap();
        let original: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back, original, "{name}");
    }
}

#[test]
fn every_request_fixture_is_accepted_by_the_server_parser() {
    for (name, text) in fixtures()
        .into_iter()
        .filter(|(n, _)| n.contains("request"))
    {
        parse_request(&text).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }
}

#[test]
fn every_error_code_round_trips_with_its_frozen_name() {
    let names = [
        (ErrorCode::DeviceNotFound, "device_not_found"),
        (ErrorCode::NotAuthorized, "not_authorized"),
        (ErrorCode::ToolMissing, "tool_missing"),
        (ErrorCode::Timeout, "timeout"),
        (ErrorCode::Internal, "internal"),
        (ErrorCode::BadRequest, "bad_request"),
        (ErrorCode::Unsupported, "unsupported"),
    ];
    for (code, name) in names {
        assert_eq!(serde_json::to_value(code).unwrap(), name);
        let back: ErrorCode = serde_json::from_value(name.into()).unwrap();
        assert_eq!(back, code);
    }
}

#[test]
fn unknown_type_is_unsupported_and_echoes_the_id() {
    let (id, err) =
        parse_request(r#"{"id":"x","type":"future.feature","payload":{}}"#).unwrap_err();
    assert_eq!(id.as_deref(), Some("x"));
    assert_eq!(err.code, ErrorCode::Unsupported);
}

#[test]
fn missing_fields_are_named() {
    let (_, err) =
        parse_request(r#"{"id":"x","type":"device.shell","payload":{"udid":"a"}}"#).unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert_eq!(err.details.unwrap()["missing"], serde_json::json!(["argv"]));
}

#[test]
fn malformed_frames_are_bad_requests() {
    for frame in [
        "not json",
        "[]",
        r#"{"id":"x"}"#,
        r#"{"type":"device.list"}"#,
    ] {
        assert_eq!(
            parse_request(frame).unwrap_err().1.code,
            ErrorCode::BadRequest,
            "{frame}"
        );
    }
}

#[test]
fn unknown_payload_fields_are_ignored() {
    let frame = r#"{"id":"x","type":"device.list","payload":{"added_in_v1_1":true}}"#;
    assert!(parse_request(frame).is_ok());
}

#[test]
fn empty_sources_deserialize() {
    let m: Envelope = serde_json::from_str(
        r#"{"id":"x","type":"device.list.result","payload":{"devices":[],"sources":{}}}"#,
    )
    .unwrap();
    let Message::DeviceListResult(r) = m.message else {
        panic!("wrong variant")
    };
    assert!(r.sources.is_empty());
}
