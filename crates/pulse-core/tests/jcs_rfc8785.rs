//! RFC 8785 sample vectors, byte for byte (testvectors/jcs.json plus the
//! IEEE-754 number table of RFC 8785 Appendix B).

use pulse_core::jcs::{canonicalize, canonicalize_str, parse_strict};
use serde_json::{Number, Value};

#[derive(serde::Deserialize)]
struct JcsVector {
    name: String,
    input: String,
    output: String,
}

#[derive(serde::Deserialize)]
struct NumberVector {
    ieee_hex: String,
    output: String,
}

#[derive(serde::Deserialize)]
struct JcsFile {
    vectors: Vec<JcsVector>,
    numbers: Vec<NumberVector>,
}

fn load() -> JcsFile {
    let text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/testvectors/jcs.json"))
            .unwrap();
    serde_json::from_str(&text).unwrap()
}

#[test]
fn rfc8785_object_vectors() {
    let f = load();
    assert!(f.vectors.len() >= 4);
    for v in f.vectors {
        let got = canonicalize_str(&v.input).unwrap_or_else(|e| panic!("{}: {e}", v.name));
        assert_eq!(
            String::from_utf8(got).unwrap(),
            v.output,
            "vector {}",
            v.name
        );
    }
}

#[test]
fn rfc8785_number_vectors() {
    let f = load();
    assert!(f.numbers.len() >= 20);
    for n in f.numbers {
        let bits = u64::from_str_radix(&n.ieee_hex, 16).unwrap();
        let x = f64::from_bits(bits);
        let got = canonicalize(&Value::Number(Number::from_f64(x).unwrap())).unwrap();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            n.output,
            "ieee {}",
            n.ieee_hex
        );
        // And through the text parser: the canonical output must re-parse to
        // the same double and re-canonicalize identically (idempotence).
        let again = canonicalize_str(&n.output).unwrap();
        assert_eq!(
            String::from_utf8(again).unwrap(),
            n.output,
            "idempotent {}",
            n.ieee_hex
        );
    }
}

#[test]
fn strict_parser_rejects_duplicates_and_garbage() {
    assert!(parse_strict(r#"{"a":1,"a":2}"#).is_err());
    assert!(parse_strict(r#"{"x":{"a":1,"a":1}}"#).is_err());
    assert!(parse_strict(r#"[{"a":1,"a":2}]"#).is_err());
    assert!(parse_strict(r#"{"a":1} trailing"#).is_err());
    assert!(parse_strict(r#""\ud800""#).is_err(), "lone surrogate");
    assert!(parse_strict("NaN").is_err());
    assert!(parse_strict(r#"{"a":1}"#).is_ok());
}

#[test]
fn integers_and_controls() {
    let v = parse_strict(r#"{"z":-0,"big":9007199254740993,"neg":-42,"c":"\u0001\u001f\u007f"}"#)
        .unwrap();
    let out = String::from_utf8(canonicalize(&v).unwrap()).unwrap();
    // 2^53+1 is not representable as a double and rounds to 2^53.
    assert_eq!(
        out,
        "{\"big\":9007199254740992,\"c\":\"\\u0001\\u001f\u{7f}\",\"neg\":-42,\"z\":0}"
    );
}
