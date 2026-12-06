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

/// Wraps arbitrary untrusted text inside `<UNTRUSTED_TELEMETRY label="..." nonce="...">...</UNTRUSTED_TELEMETRY>`
/// using a fresh 128-bit cryptographic nonce per call.
#[must_use]
pub fn wrap_untrusted_telemetry(label: &str, body: &str, max_chars: usize) -> NonceFencedEnvelope {
    let nonce = random_hex(16);
    let safe_label = escape_xml_attr(label, 64);
    let closing_tag = "</UNTRUSTED_TELEMETRY";
    let cleaned = sanitize_text(body, max_chars)
        .replace(closing_tag, "<\\/UNTRUSTED_TELEMETRY")
        .replace(&nonce, "[redacted-nonce]");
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
