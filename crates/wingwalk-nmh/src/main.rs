#![forbid(unsafe_code)]

//! Thin `wingwalk-nmh` binary invoked by Chromium browsers for Native Messaging stdio RPC, or
//! invoked with `--print-manifest <extension_id>` to print a pinned host manifest JSON.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use wingwalk_nmh::{NmhBridgeTarget, generate_nmh_manifest, run_nmh_loop};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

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

    let extension_origin = args
        .iter()
        .skip(1)
        .find(|a| a.starts_with("chrome-extension://"))
        .map(|s| s.trim_end_matches('/').to_owned());

    let target = resolve_bridge_target();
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

fn resolve_bridge_target() -> NmhBridgeTarget {
    #[cfg(unix)]
    if let Ok(uds) = std::env::var("WINGWALK_BRIDGE_UDS")
        && !uds.trim().is_empty()
    {
        return NmhBridgeTarget::UnixSocket(PathBuf::from(uds.trim()));
    }

    if let Ok(addr_str) = std::env::var("WINGWALK_BRIDGE_ADDR")
        && let Ok(addr) = addr_str.trim().parse::<SocketAddr>()
    {
        return NmhBridgeTarget::LoopbackTcp(addr);
    }

    NmhBridgeTarget::LoopbackTcp(SocketAddr::from(([127, 0, 0, 1], 49152)))
}
