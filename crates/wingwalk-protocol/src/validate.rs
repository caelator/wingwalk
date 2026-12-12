#![forbid(unsafe_code)]

use crate::council::CanonicalProblemId;
use crate::error::{ProtocolError, Result};

/// Maximum byte length of a validated session/canonical problem ID.
pub const MAX_SESSION_ID_LEN: usize = 128;

/// Maximum byte length of a validated relative repository path.
pub const MAX_REL_REPO_PATH_LEN: usize = 1024;

/// Maximum byte length of a validated SSH host/alias (RFC 1035 hostname cap).
pub const MAX_SSH_HOST_LEN: usize = 253;

/// Maximum byte length of a validated SSH username.
pub const MAX_SSH_USER_LEN: usize = 64;

/// Validates an HTTP(S) loopback origin (`http://localhost[:port]`, `http://127.0.0.1[:port]`,
/// `http://[::1][:port]`, or `https://...`), returning the canonical lowercase origin without
/// trailing slash.
///
/// Rejects userinfo (`@`), control bytes, whitespace, path/query/fragment suffixes, port `0`,
/// and any non-loopback hostname.
pub fn validate_loopback_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::InvalidOrigin(
            "origin must be non-empty".into(),
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(ProtocolError::InvalidOrigin(
            "origin contains whitespace or control characters".into(),
        ));
    }
    let trimmed = trimmed.trim_end_matches('/');
    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if let Some(r) = lower.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = lower.strip_prefix("https://") {
        ("https", r)
    } else {
        return Err(ProtocolError::InvalidOrigin(
            "origin must use http:// or https:// scheme".into(),
        ));
    };

    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\']) {
        return Err(ProtocolError::InvalidOrigin(
            "origin must contain only scheme, loopback host, and optional port".into(),
        ));
    }

    if let Some(after_v6) = rest.strip_prefix("[::1]") {
        if after_v6.is_empty() {
            return Ok(format!("{scheme}://[::1]"));
        }
        let Some(port_str) = after_v6.strip_prefix(':') else {
            return Err(ProtocolError::InvalidOrigin(
                "malformed IPv6 loopback authority".into(),
            ));
        };
        let port = parse_valid_port(port_str)?;
        return Ok(format!("{scheme}://[::1]:{port}"));
    }

    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if host != "localhost" && host != "127.0.0.1" {
        return Err(ProtocolError::InvalidOrigin(format!(
            "host `{host}` is not a loopback address"
        )));
    }
    match port_opt {
        Some(p) => {
            let port = parse_valid_port(p)?;
            Ok(format!("{scheme}://{host}:{port}"))
        }
        None => Ok(format!("{scheme}://{host}")),
    }
}

fn is_valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validates an arbitrary HTTP(S) web origin (`scheme://host[:port]`) for remote site targets,
/// returning the canonical lowercase origin without trailing slash.
///
/// Accepts DNS hostnames (LDH labels `<= 63`, total `<= 253`), dotted IPv4, and bracketed IPv6
/// hosts with an optional non-zero port. Rejects userinfo (`@`), path/query/fragment, `\`,
/// whitespace/control bytes, and empty input.
pub fn validate_web_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ProtocolError::InvalidOrigin(
            "origin must be non-empty".into(),
        ));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') || !trimmed.is_ascii() {
        return Err(ProtocolError::InvalidOrigin(
            "origin contains whitespace, control, or non-ASCII characters".into(),
        ));
    }
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if let Some(r) = lower.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = lower.strip_prefix("https://") {
        ("https", r)
    } else {
        return Err(ProtocolError::InvalidOrigin(
            "origin must use http:// or https:// scheme".into(),
        ));
    };
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', '\\']) {
        return Err(ProtocolError::InvalidOrigin(
            "origin must contain only scheme, host, and optional port".into(),
        ));
    }

    let (host, port_opt) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((v6, after_close)) = after_open.split_once(']') else {
            return Err(ProtocolError::InvalidOrigin(
                "malformed IPv6 origin host".into(),
            ));
        };
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(ProtocolError::InvalidOrigin(format!(
                "invalid IPv6 origin host `{v6}`"
            )));
        }
        let port = if after_close.is_empty() {
            None
        } else if let Some(p) = after_close.strip_prefix(':') {
            Some(p)
        } else {
            return Err(ProtocolError::InvalidOrigin(
                "malformed IPv6 origin authority".into(),
            ));
        };
        (format!("[{v6}]"), port)
    } else {
        let (h, p) = match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        let all_numeric = h.bytes().all(|b| b.is_ascii_digit() || b == b'.');
        let valid = if all_numeric {
            h.parse::<std::net::Ipv4Addr>().is_ok()
        } else {
            is_valid_dns_host(h)
        };
        if !valid {
            return Err(ProtocolError::InvalidOrigin(format!(
                "invalid origin host `{h}`"
            )));
        }
        (h.to_owned(), p)
    };

    match port_opt {
        Some(p) => {
            let port = parse_valid_port(p)?;
            Ok(format!("{scheme}://{host}:{port}"))
        }
        None => Ok(format!("{scheme}://{host}")),
    }
}

/// Validates a Chrome extension origin of the exact form `chrome-extension://<32 chars a-p>`.
pub fn validate_chrome_extension_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim().strip_suffix('/').unwrap_or(raw.trim());
    let Some(id) = trimmed.strip_prefix("chrome-extension://") else {
        return Err(ProtocolError::InvalidOrigin(
            "origin must use chrome-extension:// scheme".into(),
        ));
    };
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(ProtocolError::InvalidOrigin(
            "chrome extension ID must be exactly 32 chars in [a-p]".into(),
        ));
    }
    Ok(format!("chrome-extension://{id}"))
}

fn parse_valid_port(raw: &str) -> Result<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidOrigin(format!(
            "invalid port `{raw}`"
        )));
    }
    let port = raw
        .parse::<u16>()
        .map_err(|_| ProtocolError::InvalidOrigin(format!("port out of range: `{raw}`")))?;
    if port == 0 {
        return Err(ProtocolError::InvalidOrigin(
            "port 0 is not a valid origin port".into(),
        ));
    }
    Ok(port)
}

/// Validates a relative repository path strictly confined beneath a workspace root.
///
/// Rejects empty paths, leading/trailing slashes, backslashes, NUL/control bytes,
/// `.` / `..` traversal segments, Windows drive prefixes (`C:...`), and oversized paths.
/// Returns the normalized `/`-separated relative path.
pub fn validate_rel_repo_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.len() > MAX_REL_REPO_PATH_LEN {
        return Err(ProtocolError::InvalidRepoPath(
            "path must be between 1 and 1024 bytes".into(),
        ));
    }
    if raw.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(ProtocolError::InvalidRepoPath(
            "path contains NUL or control characters".into(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.contains('\\') {
        return Err(ProtocolError::InvalidRepoPath(
            "path must be a POSIX-style relative path".into(),
        ));
    }
    if raw.len() >= 2 && raw.as_bytes()[0].is_ascii_alphabetic() && raw.as_bytes()[1] == b':' {
        return Err(ProtocolError::InvalidRepoPath(
            "Windows drive-letter prefix is disallowed".into(),
        ));
    }

    let mut normalized = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ProtocolError::InvalidRepoPath(format!(
                "disallowed path segment in `{raw}`"
            )));
        }
        normalized.push(seg);
    }

    if normalized.is_empty() {
        return Err(ProtocolError::InvalidRepoPath(
            "path contains no segments".into(),
        ));
    }
    Ok(normalized.join("/"))
}

/// Validates a canonical session or problem identifier (`1..=128` ASCII `[A-Za-z0-9:._-]`).
pub fn validate_session_id(raw: &str) -> Result<CanonicalProblemId> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(ProtocolError::InvalidSessionId(
            "session ID must be non-empty without surrounding whitespace".into(),
        ));
    }
    if trimmed.len() > MAX_SESSION_ID_LEN {
        return Err(ProtocolError::InvalidSessionId(format!(
            "session ID exceeds {MAX_SESSION_ID_LEN} bytes"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-' | b'_' | b'.'))
    {
        return Err(ProtocolError::InvalidSessionId(format!(
            "session ID contains disallowed characters: `{trimmed}`"
        )));
    }
    if trimmed == "." || trimmed.contains("..") {
        return Err(ProtocolError::InvalidSessionId(
            "session ID must not be `.` or contain `..`".into(),
        ));
    }
    Ok(CanonicalProblemId::new_unchecked(trimmed.to_owned()))
}

/// Validates an SSH host/alias string, rejecting option smuggling (`-o...`) and shell metacharacters.
pub fn validate_ssh_host(host: &str) -> Result<()> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed != host {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.host",
            reason: "must be non-empty without surrounding whitespace".into(),
        });
    }
    if trimmed.len() > MAX_SSH_HOST_LEN {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.host",
            reason: format!("exceeds {MAX_SSH_HOST_LEN} bytes"),
        });
    }
    if trimmed.starts_with('-') {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.host",
            reason: "cannot start with `-` (option injection blocked)".into(),
        });
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.host",
            reason: "cannot be `.`, `..`, or contain `..`".into(),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
        || !trimmed.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.host",
            reason: format!("contains disallowed characters: `{trimmed}`"),
        });
    }
    Ok(())
}

/// Validates an SSH username string, rejecting option smuggling and whitespace/shell metacharacters.
pub fn validate_ssh_user(user: &str) -> Result<()> {
    let trimmed = user.trim();
    if trimmed.is_empty() || trimmed != user {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.user",
            reason: "must be non-empty without surrounding whitespace".into(),
        });
    }
    if trimmed.len() > MAX_SSH_USER_LEN {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.user",
            reason: format!("exceeds {MAX_SSH_USER_LEN} bytes"),
        });
    }
    if trimmed.starts_with('-') {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.user",
            reason: "cannot start with `-` (option injection blocked)".into(),
        });
    }
    if trimmed == "." || trimmed == ".." {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.user",
            reason: "cannot be `.` or `..`".into(),
        });
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProtocolError::InvalidSshParam {
            field: "ssh.user",
            reason: format!("contains disallowed characters: `{trimmed}`"),
        });
    }
    Ok(())
}

/// Validates a user-supplied CLI model override slug, rejecting empty strings, leading `-`
/// flags, whitespace, and non-slug characters.
#[must_use]
pub fn sanitize_model_override(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.starts_with('-') {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

/// Validates a user-supplied reasoning effort override.
#[must_use]
pub fn sanitize_effort_override(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "none" | "minimal" | "low" | "medium" | "high" | "xhigh" | "max" | "ultra" => Some(lower),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_origin_validation_accepts_loopback_and_rejects_external_or_smuggled() {
        assert_eq!(
            validate_loopback_origin("http://localhost:8080/").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            validate_loopback_origin("HTTP://127.0.0.1:3000").unwrap(),
            "http://127.0.0.1:3000"
        );
        assert_eq!(
            validate_loopback_origin("https://[::1]:8443").unwrap(),
            "https://[::1]:8443"
        );
        assert_eq!(
            validate_loopback_origin("http://localhost").unwrap(),
            "http://localhost"
        );

        assert!(validate_loopback_origin("http://example.com:8080").is_err());
        assert!(validate_loopback_origin("http://localhost.evil.test:8080").is_err());
        assert!(validate_loopback_origin("http://localhost:0").is_err());
        assert!(validate_loopback_origin("http://user@localhost:8080").is_err());
        assert!(validate_loopback_origin("http://localhost:8080/path").is_err());
        assert!(validate_loopback_origin("javascript:alert(1)").is_err());
        assert!(validate_loopback_origin("http://localhost:8080\r\nX-Inject: 1").is_err());
    }

    #[test]
    fn rel_repo_path_validation_rejects_traversal_and_absolute_paths() {
        assert_eq!(
            validate_rel_repo_path("src/main.rs").unwrap(),
            "src/main.rs"
        );
        assert_eq!(
            validate_rel_repo_path("crates/wingwalk-core/Cargo.toml").unwrap(),
            "crates/wingwalk-core/Cargo.toml"
        );

        assert!(validate_rel_repo_path("").is_err());
        assert!(validate_rel_repo_path("/etc/passwd").is_err());
        assert!(validate_rel_repo_path("../secret").is_err());
        assert!(validate_rel_repo_path("src/../../etc/passwd").is_err());
        assert!(validate_rel_repo_path("./src/lib.rs").is_err());
        assert!(validate_rel_repo_path("src//lib.rs").is_err());
        assert!(validate_rel_repo_path("src\\lib.rs").is_err());
        assert!(validate_rel_repo_path("C:src/lib.rs").is_err());
        assert!(validate_rel_repo_path("src/lib.rs\0").is_err());
    }

    #[test]
    fn session_id_validation_rejects_control_spaces_and_traversal() {
        let id = validate_session_id("web:visual:1700000000_a-1.2").unwrap();
        assert_eq!(id.as_str(), "web:visual:1700000000_a-1.2");

        assert!(validate_session_id("").is_err());
        assert!(validate_session_id(".").is_err());
        assert!(validate_session_id(" leading").is_err());
        assert!(validate_session_id("bad/slash").is_err());
        assert!(validate_session_id("bad..dots").is_err());
        assert!(validate_session_id(&"a".repeat(MAX_SESSION_ID_LEN + 1)).is_err());

        // Serde deserialization must NEVER bypass validate_session_id.
        assert!(serde_json::from_str::<CanonicalProblemId>("\"../../etc/passwd\"").is_err());
        assert!(serde_json::from_str::<CanonicalProblemId>("\".\"").is_err());
        assert!(serde_json::from_str::<CanonicalProblemId>("\"valid:session-1\"").is_ok());
    }

    #[test]
    fn web_origin_and_chrome_extension_origin_validation() {
        assert_eq!(
            validate_web_origin("https://Staging.Example.com/").unwrap(),
            "https://staging.example.com"
        );
        assert_eq!(
            validate_web_origin("http://10.0.0.5:8080").unwrap(),
            "http://10.0.0.5:8080"
        );
        assert_eq!(
            validate_web_origin("https://[2001:db8::1]:8443").unwrap(),
            "https://[2001:db8::1]:8443"
        );
        assert!(validate_web_origin("").is_err());
        assert!(validate_web_origin("ftp://example.com").is_err());
        assert!(validate_web_origin("https://user@example.com").is_err());
        assert!(validate_web_origin("https://example.com/path").is_err());
        assert!(validate_web_origin("https://example.com?q=1").is_err());
        assert!(validate_web_origin("https://example.com#f").is_err());
        assert!(validate_web_origin("https://example.com:0").is_err());
        assert!(validate_web_origin("https://-bad.example.com").is_err());
        assert!(validate_web_origin("https://exa mple.com").is_err());
        assert!(validate_web_origin("https://999.1.1.1").is_err());
        assert!(validate_web_origin(&format!("https://{}.com", "a".repeat(64))).is_err());

        let id = "abcdefghijklmnopabcdefghijklmnop";
        assert_eq!(
            validate_chrome_extension_origin(&format!("chrome-extension://{id}")).unwrap(),
            format!("chrome-extension://{id}")
        );
        assert!(validate_chrome_extension_origin("chrome-extension://short").is_err());
        assert!(
            validate_chrome_extension_origin(&format!("chrome-extension://{id}/popup.html"))
                .is_err()
        );
        assert!(
            validate_chrome_extension_origin("chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")
                .is_err()
        );
    }

    #[test]
    fn ssh_host_and_user_enforce_length_and_dot_guards() {
        assert!(validate_ssh_host("dev-box.local").is_ok());
        assert!(validate_ssh_host("::1").is_ok());
        assert!(validate_ssh_host(".").is_err());
        assert!(validate_ssh_host("..").is_err());
        assert!(validate_ssh_host("::::").is_err());
        assert!(validate_ssh_host(&"a".repeat(MAX_SSH_HOST_LEN + 1)).is_err());

        assert!(validate_ssh_user("alice_01").is_ok());
        assert!(validate_ssh_user(".").is_err());
        assert!(validate_ssh_user("..").is_err());
        assert!(validate_ssh_user("-oProxyCommand=id").is_err());
        assert!(validate_ssh_user(&"u".repeat(MAX_SSH_USER_LEN + 1)).is_err());
    }
}
