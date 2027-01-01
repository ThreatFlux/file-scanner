//! Error codes must be integral on the wire, even after JSON-RPC dispatch.
use rmcp::model::{ErrorCode, JsonRpcMessage, ServerJsonRpcMessage};

fn wire(code: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":1,"error":{{"code":{code},"message":"example"}}}}"#)
}

#[test]
fn accepts_exact_integer_error_codes() {
    for (token, expected) in [
        ("-32601", ErrorCode::METHOD_NOT_FOUND),
        ("-32601.0", ErrorCode::METHOD_NOT_FOUND),
        ("-326010e-1", ErrorCode::METHOD_NOT_FOUND),
        ("-3.2601E+4", ErrorCode::METHOD_NOT_FOUND),
        ("0.001e3", ErrorCode(1)),
        ("-0.0", ErrorCode(0)),
        ("-2147483648.0", ErrorCode(i32::MIN)),
        ("2147483647.0", ErrorCode(i32::MAX)),
    ] {
        assert_eq!(serde_json::from_str::<ErrorCode>(token).unwrap(), expected);
        let message: ServerJsonRpcMessage = serde_json::from_str(&wire(token)).unwrap();
        assert!(matches!(message, JsonRpcMessage::Error(e) if e.error.code == expected));
    }
}

#[test]
fn rejects_fractional_and_out_of_range_error_codes_before_rounding() {
    for token in [
        "-32601.5",
        "-32601.0000000000001",
        "-326010000000000001e-13",
        "1e-1000",
        "1e1000",
        "-2147483649",
        "2147483648",
        r#""-32601""#,
        "null",
        r#"{"$serde_json::private::Number":"-32601"}"#,
        r#"{"$serde_json::private::RawValue":"-32601"}"#,
        "[-32601]",
        "true",
    ] {
        assert!(serde_json::from_str::<ErrorCode>(token).is_err(), "{token}");
        assert!(
            serde_json::from_str::<ServerJsonRpcMessage>(&wire(token)).is_err(),
            "{token}"
        );
    }
}

#[test]
fn checks_error_presence_independently_of_key_order() {
    let error = r#""error":{"code":-32601.0,"message":"example"}"#;
    let first = format!(r#"{{{error},"jsonrpc":"2.0"}}"#);
    let message: ServerJsonRpcMessage = serde_json::from_str(&first).unwrap();
    assert!(
        matches!(message, JsonRpcMessage::Error(e) if e.id.is_none() && e.error.code == ErrorCode::METHOD_NOT_FOUND)
    );

    for extra in [r#""result":{}"#, r#""method":"ping""#, error] {
        let mixed = format!(r#"{{{error},"jsonrpc":"2.0","id":1,{extra}}}"#);
        assert!(
            serde_json::from_str::<ServerJsonRpcMessage>(&mixed).is_err(),
            "{mixed}"
        );
    }
    for invalid in [
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{},"error":null}"#,
        r#"{"error":{"code":{"$serde_json::private::Number":"-32601"},"message":"example"},"jsonrpc":"2.0"}"#,
    ] {
        assert!(
            serde_json::from_str::<ServerJsonRpcMessage>(invalid).is_err(),
            "{invalid}"
        );
    }
}

#[test]
fn accepts_only_lossless_integer_codes_inside_an_outer_untagged_wrapper() {
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Wrapper {
        One(ServerJsonRpcMessage),
    }

    let Wrapper::One(message) = serde_json::from_str(&wire("-32601")).unwrap();
    assert!(
        matches!(message, JsonRpcMessage::Error(e) if e.error.code == ErrorCode::METHOD_NOT_FOUND)
    );
    for token in [
        "-32601.0000000000001",
        r#"{"$serde_json::private::Number":"-32601"}"#,
        r#"{"$serde_json::private::RawValue":"-32601"}"#,
    ] {
        assert!(
            serde_json::from_str::<Wrapper>(&wire(token)).is_err(),
            "{token}"
        );
    }
}
