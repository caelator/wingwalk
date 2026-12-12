#![forbid(unsafe_code)]

//! Thin `wingwalk-nmh` binary invoked by Chromium browsers for Native Messaging stdio RPC, or
//! invoked with `--print-manifest <extension_id>` to print a pinned host manifest JSON.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use wingwalk_nmh::{NmhBridgeTarget, generate_nmh_manifest, run_nmh_loop, validate_extension_id};

const USAGE: &str =
    "usage: wingwalk-nmh [--print-manifest <32-char-extension-id>] [chrome-extension://<id>/]";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    if matches!(args.get(1).map(String::as_str), Some("--help" | "-h")) {
        println!("{USAGE}");
        return;
    }

    if args.get(1).map(String::as_str) == Some("--print-manifest") {
        let Some(ext_id) = args.get(2) else {
            eprintln!("usage: wingwalk-nmh --print-manifest <32-char-extension-id>");
            std::process::exit(2);
        };
        let exe = std::env::current_exe()
            .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/wingwalk-nmh"));
        match generate_nmh_manifest(ext_id, &exe) {
            Ok(m) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&m).expect("manifest serializes")
                );
                return;
            }
            Err(e) => {
                eprintln!("wingwalk-nmh: {e}");
                std::process::exit(2);
            }
        }
    }

    let extension_origin = match parse_extension_origin_arg(&args[1..]) {
        Ok(origin) => origin,
        Err(e) => {
            eprintln!("wingwalk-nmh: {e}");
            std::process::exit(2);
        }
    };

    let target = match resolve_bridge_target() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("wingwalk-nmh: {e}");
            std::process::exit(2);
        }
    };
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();

    if let Err(e) = run_nmh_loop(
        &mut stdin,
        &mut stdout,
        &target,
        extension_origin.as_deref(),
    )
    .await
    {
        eprintln!("wingwalk-nmh: {e}");
        std::process::exit(1);
    }
}

fn parse_extension_origin_arg(args: &[String]) -> std::result::Result<Option<String>, String> {
    let Some(raw) = args.iter().find(|a| a.starts_with("chrome-extension://")) else {
        return Ok(None);
    };
    let after_scheme = raw
        .strip_prefix("chrome-extension://")
        .ok_or_else(|| format!("invalid chrome-extension origin `{raw}`"))?;
    let ext_id = after_scheme.strip_suffix('/').unwrap_or(after_scheme);
    validate_extension_id(ext_id)
        .map_err(|e| format!("invalid argv extension origin `{raw}`: {e}"))?;
    Ok(Some(format!("chrome-extension://{ext_id}")))
}

fn parse_bridge_addr_str(raw: &str) -> std::result::Result<NmhBridgeTarget, String> {
    let trimmed = raw.trim();
    let addr = trimmed.parse::<SocketAddr>().map_err(|e| {
        format!("invalid WINGWALK_BRIDGE_ADDR `{trimmed}` (expected loopback ip:port): {e}")
    })?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "refusing non-loopback WINGWALK_BRIDGE_ADDR `{addr}`"
        ));
    }
    Ok(NmhBridgeTarget::LoopbackTcp(addr))
}

fn resolve_bridge_target() -> std::result::Result<NmhBridgeTarget, String> {
    #[cfg(unix)]
    if let Ok(uds) = std::env::var("WINGWALK_BRIDGE_UDS") {
        let trimmed = uds.trim();
        if !trimmed.is_empty() {
            return Ok(NmhBridgeTarget::UnixSocket(PathBuf::from(trimmed)));
        }
    }

    if let Ok(addr_str) = std::env::var("WINGWALK_BRIDGE_ADDR") {
        if addr_str.trim().is_empty() {
            return Err("WINGWALK_BRIDGE_ADDR is set but empty".into());
        }
        return parse_bridge_addr_str(&addr_str);
    }

    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or("missing absolute HOME for native discovery")?;
        Ok(NmhBridgeTarget::Discovery(
            home.join(".config/wingwalk/native-bridge.json"),
        ))
    }
    #[cfg(not(unix))]
    Err("configure WINGWALK_BRIDGE_ADDR explicitly on this platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_extension_origin_and_bridge_addr_fail_closed() {
        let valid = "abcdefghijklmnopabcdefghijklmnop";
        assert_eq!(
            parse_extension_origin_arg(&[format!("chrome-extension://{valid}/")]).unwrap(),
            Some(format!("chrome-extension://{valid}"))
        );
        assert!(parse_extension_origin_arg(&["chrome-extension://bad-id/".into()]).is_err());
        assert!(
            parse_extension_origin_arg(&[format!("chrome-extension://{valid}/extra")]).is_err()
        );
        assert!(parse_extension_origin_arg(&[]).unwrap().is_none());

        assert!(parse_bridge_addr_str("127.0.0.1:49152").is_ok());
        assert!(parse_bridge_addr_str("[::1]:49152").is_ok());
        assert!(parse_bridge_addr_str("not-a-socket-addr").is_err());
        assert!(parse_bridge_addr_str("192.0.2.10:49152").is_err());
    }
}
