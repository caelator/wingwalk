#![forbid(unsafe_code)]

use serde_json::Value;
use wingwalk_core::crypto::random_hex;

/// Strips ASCII control characters (preserving `\n` and `\t`) and truncates cleanly on char bounds
/// in strict `O(N)` time.
#[must_use]
pub fn sanitize_text(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut count = 0_usize;
    for ch in input.chars() {
        if count >= max_chars {
            break;
        }
        if ch == '\n' || ch == '\t' || !ch.is_control() {
            out.push(ch);
            count += 1;
        }
    }
    out
}

fn escape_xml_attr(raw: &str, max_chars: usize) -> String {
    let cleaned = sanitize_text(raw, max_chars);
    let mut out = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        match ch {
            '"' | '\'' | '<' | '>' | '&' | '\n' | '\t' => out.push('_'),
            other => out.push(other),
        }
    }
    out
}

/// Cryptographically nonce-fenced untrusted telemetry envelope resistant to static tag breakout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonceFencedEnvelope {
    pub nonce: String,
    pub label: String,
    pub rendered: String,
}

fn neutralize_closing_tag_case_insensitive(input: &str) -> String {
    const NEEDLE: &[u8] = b"</untrusted_telemetry";
    let bytes = input.as_bytes();
    let n = NEEDLE.len();
    if bytes.len() < n {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len() + 16);
    let mut last = 0_usize;
    let mut i = 0_usize;
    while i + n <= bytes.len() {
        if bytes[i] == b'<' && bytes[i..i + n].eq_ignore_ascii_case(NEEDLE) {
            out.push_str(&input[last..i]);
            out.push_str("<\\/UNTRUSTED_TELEMETRY");
            i += n;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&input[last..]);
    out
}

/// Wraps arbitrary untrusted text inside `<UNTRUSTED_TELEMETRY label="..." nonce="...">...</UNTRUSTED_TELEMETRY>`
/// using a fresh 128-bit cryptographic nonce per call.
#[must_use]
pub fn wrap_untrusted_telemetry(label: &str, body: &str, max_chars: usize) -> NonceFencedEnvelope {
    let nonce = random_hex(16);
    let safe_label = escape_xml_attr(label, 64);
    let sanitized = sanitize_text(body, max_chars);
    let cleaned =
        neutralize_closing_tag_case_insensitive(&sanitized).replace(&nonce, "[redacted-nonce]");
    let rendered = format!(
        "<UNTRUSTED_TELEMETRY label=\"{safe_label}\" nonce=\"{nonce}\">\n\
         {cleaned}\n\
         </UNTRUSTED_TELEMETRY nonce=\"{nonce}\">"
    );
    NonceFencedEnvelope {
        nonce,
        label: safe_label,
        rendered,
    }
}

/// Serializes and wraps untrusted JSON telemetry inside a fresh per-prompt nonce-fenced envelope.
#[must_use]
pub fn wrap_untrusted_json(label: &str, value: &Value) -> NonceFencedEnvelope {
    let raw = serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned());
    wrap_untrusted_telemetry(label, &raw, 48_000)
}
