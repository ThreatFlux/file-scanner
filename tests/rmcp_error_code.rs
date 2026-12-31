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
    ] {
        assert!(serde_json::from_str::<ErrorCode>(token).is_err(), "{token}");
        assert!(
            serde_json::from_str::<ServerJsonRpcMessage>(&wire(token)).is_err(),
            "{token}"
        );
    }
}
