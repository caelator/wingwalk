#![forbid(unsafe_code)]

//! Chrome Native Messaging Host library (`L3` crate).
//!
//! Provides:
//! - Standard 4-byte native-endian length-prefixed JSON framing capped strictly at Chrome's `1 MiB`
//!   limit ([`framing`]).
//! - Browser Native Messaging Host manifest generation pinned to `chrome-extension://<id>/` for
//!   Chrome, Chromium, Arc, and Brave on macOS and Linux ([`manifest`]).
//! - Hardened RPC forwarder over `0o600` Unix Domain Socket or loopback TCP bridge ([`forwarder`]).

pub mod error;
pub mod forwarder;
pub mod framing;
pub mod manifest;

pub use error::{NmhError, Result};
pub use forwarder::{NmhBridgeTarget, forward_nmh_request, run_nmh_loop};
pub use framing::{
    NMH_MAX_MESSAGE_BYTES, NativeMessagingRequest, NativeMessagingResponse, read_nmh_frame,
    read_nmh_request, write_nmh_frame, write_nmh_response,
};
pub use manifest::{
    NMH_HOST_DESCRIPTION, NMH_HOST_NAME, NmhBrowser, NmhManifest, generate_nmh_manifest,
    manifest_install_path, manifest_install_path_linux, manifest_install_path_macos,
    validate_extension_id,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use std::io::Cursor;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use wingwalk_core::crypto::random_hex;

    const VALID_EXT_ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    #[test]
    fn framing_roundtrip_oversized_rejection_and_truncated_eof() {
        // 1. Valid request/response round-trip.
        let req = NativeMessagingRequest {
            id: "nm_1".into(),
            protocol_version: 2,
            method: "/api/health".into(),
            params: json!({ "httpMethod": "GET" }),
        };
        let mut wire = Vec::new();
        let req_bytes = serde_json::to_vec(&req).unwrap();
        write_nmh_frame(&mut wire, &req_bytes).unwrap();

        let mut cursor = Cursor::new(wire);
        let decoded = read_nmh_request(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, req);
        // Clean EOF at frame boundary -> Ok(None).
        assert!(read_nmh_request(&mut cursor).unwrap().is_none());

        // 2. Oversized (> 1 MiB) rejected on BOTH write and read!
        let oversized = vec![b'x'; NMH_MAX_MESSAGE_BYTES + 1];
        assert!(matches!(
            write_nmh_frame(&mut Vec::new(), &oversized),
            Err(NmhError::Framing(_))
        ));

        let bad_len_hdr = ((NMH_MAX_MESSAGE_BYTES + 1) as u32).to_ne_bytes();
        let mut bad_cursor = Cursor::new(bad_len_hdr.to_vec());
        assert!(matches!(
            read_nmh_frame(&mut bad_cursor),
            Err(NmhError::Framing(_))
        ));

        // 3. Zero-length frame rejected.
        let mut zero_cursor = Cursor::new(0_u32.to_ne_bytes().to_vec());
        assert!(matches!(
            read_nmh_frame(&mut zero_cursor),
            Err(NmhError::Framing(_))
        ));

        // 4. Truncated 4-byte header rejected.
        let mut trunc_hdr = Cursor::new(vec![0x01, 0x02]);
        assert!(matches!(
            read_nmh_frame(&mut trunc_hdr),
            Err(NmhError::Framing(_))
        ));

        // 5. Truncated payload rejected.
        let mut trunc_body = 20_u32.to_ne_bytes().to_vec();
        trunc_body.extend_from_slice(b"short");
        let mut trunc_cursor = Cursor::new(trunc_body);
        assert!(matches!(
            read_nmh_frame(&mut trunc_cursor),
            Err(NmhError::Framing(_))
        ));
    }

    #[test]
    fn manifest_pins_extension_origin_and_supports_all_browsers() {
        let bin = Path::new("/usr/local/bin/wingwalk-nmh");
        let manifest = generate_nmh_manifest(VALID_EXT_ID, bin).unwrap();
        assert_eq!(manifest.name, NMH_HOST_NAME);
        assert_eq!(manifest.kind, "stdio");
        assert_eq!(manifest.path, "/usr/local/bin/wingwalk-nmh");
        assert_eq!(
            manifest.allowed_origins,
            vec![format!("chrome-extension://{VALID_EXT_ID}/")]
        );

        let json_str = serde_json::to_string_pretty(&manifest).unwrap();
        assert!(json_str.contains("\"type\": \"stdio\""));
        assert!(json_str.contains(&format!("chrome-extension://{VALID_EXT_ID}/")));

        // Invalid extension IDs (wildcard, uppercase, wrong length, out-of-range 'z') rejected.
        assert!(generate_nmh_manifest("*", bin).is_err());
        assert!(generate_nmh_manifest("short", bin).is_err());
        assert!(generate_nmh_manifest("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", bin).is_err());
        assert!(generate_nmh_manifest("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOP", bin).is_err());
        // Relative binary path rejected.
        assert!(generate_nmh_manifest(VALID_EXT_ID, Path::new("relative/wingwalk-nmh")).is_err());

        let home = Path::new("/Users/tester");
        for browser in NmhBrowser::ALL {
            let mac = manifest_install_path_macos(*browser, home);
            let lin = manifest_install_path_linux(*browser, home);
            assert!(mac.ends_with(format!("{NMH_HOST_NAME}.json")));
            assert!(lin.ends_with(format!("{NMH_HOST_NAME}.json")));
        }
    }

    #[tokio::test]
    async fn stdio_loop_forwards_over_loopback_and_private_uds_and_rejects_unsafe_targets() {
        // Non-loopback TCP target MUST be refused.
        let remote = NmhBridgeTarget::LoopbackTcp(SocketAddr::from(([192, 0, 2, 10], 49152)));
        assert!(remote.validate().is_err());

        // Start a minimal loopback HTTP mock bridge.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0_u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]);
            assert!(req_text.contains("POST /api/health HTTP/1.1"));
            assert!(req_text.contains("X-Wingwalk-Protocol: 2"));
            assert!(req_text.contains("Authorization: Bearer nmh-test-token"));
            let body = r#"{"ok":true,"protocolVersion":2}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let req = NativeMessagingRequest {
            id: "nm_42".into(),
            protocol_version: 2,
            method: "/api/health".into(),
            params: json!({ "authToken": "nmh-test-token" }),
        };
        let mut stdin_bytes = Vec::new();
        write_nmh_frame(&mut stdin_bytes, &serde_json::to_vec(&req).unwrap()).unwrap();

        let mut reader = Cursor::new(stdin_bytes);
        let mut stdout_bytes = Vec::new();
        let count = run_nmh_loop(
            &mut reader,
            &mut stdout_bytes,
            &NmhBridgeTarget::LoopbackTcp(addr),
            Some(&format!("chrome-extension://{VALID_EXT_ID}")),
        )
        .await
        .unwrap();
        assert_eq!(count, 1);
        server_task.await.unwrap();

        let mut out_cursor = Cursor::new(stdout_bytes);
        let frame = read_nmh_frame(&mut out_cursor).unwrap().unwrap();
        let resp: NativeMessagingResponse = serde_json::from_slice(&frame).unwrap();
        assert_eq!(resp.id, "nm_42");
        assert!(resp.ok);
        assert_eq!(resp.status, 200);
        assert_eq!(resp.result.unwrap()["ok"], true);

        // Unix 0o600 UDS forwarding + rejection of 0o666 socket!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = PathBuf::from(format!("/tmp/ww-nmh-{}", random_hex(6)));
            fs::create_dir_all(&dir).unwrap();
            let sock_path = dir.join("bridge.sock");
            let uds_listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

            // Permissive 0o666 socket MUST be rejected before connecting!
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666)).unwrap();
            assert!(
                NmhBridgeTarget::UnixSocket(sock_path.clone())
                    .validate()
                    .is_err()
            );

            // Tight 0o600 socket succeeds!
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).unwrap();
            let uds_task = tokio::spawn(async move {
                let (mut s, _) = uds_listener.accept().await.unwrap();
                let mut buf = vec![0_u8; 4096];
                let _ = s.read(&mut buf).await.unwrap();
                let body = r#"{"ok":true,"via":"uds"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            });

            let resp_uds =
                forward_nmh_request(&NmhBridgeTarget::UnixSocket(sock_path.clone()), &req, None)
                    .await
                    .unwrap();
            assert!(resp_uds.ok);
            assert_eq!(resp_uds.result.unwrap()["via"], "uds");
            uds_task.await.unwrap();
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
