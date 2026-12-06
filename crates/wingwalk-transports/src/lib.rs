#![forbid(unsafe_code)]

//! Hardened SSH, VT/PTY, and clean-room device stream transports (`L2`) for Wingwalk.

pub mod device;
pub mod error;
pub mod pty;
pub mod ssh;

pub use device::{
    DeviceMediaAdapter, DeviceSurface, NoopDeviceMediaAdapter, PlaybackMirrorSpec,
    validate_device_http_url,
};
pub use error::{Result, TransportError};
pub use pty::{
    MAX_TERMINAL_LINE_BYTES, MAX_TERMINAL_LINES, MAX_TERMINAL_SCROLLBACK_BYTES, VtLine, VtSpan,
    VtTerminalBuffer,
};
pub use ssh::{
    HostKeyPin, HostKeyPolicy, ReconnectPolicy, SshMuxConfig, SshMuxTransport, shell_single_quote,
    validate_tmux_target,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;
    use wingwalk_media::{AlphaMode, CaptureSource, FrameHandle};

    fn sample_ssh_transport() -> SshMuxTransport {
        SshMuxTransport::new(SshMuxConfig {
            host: "192.0.2.10".into(),
            user: Some("deploy".into()),
            port: Some(2222),
            identity_file: None,
            control_dir: PathBuf::from("/tmp/wingwalk-ssh-test"),
            control_persist_secs: 60,
            host_key_policy: HostKeyPolicy::StrictKnownHosts,
            reconnect: ReconnectPolicy::default(),
        })
        .expect("valid ssh config")
    }

    #[test]
    fn ssh_mux_enforces_strict_host_key_checking_and_control_master() {
        let tr = sample_ssh_transport();
        let args = tr.build_base_args().unwrap();
        assert!(args.iter().any(|a| a == "StrictHostKeyChecking=yes"));
        assert!(!args.iter().any(|a| a.contains("accept-new")));
        assert!(args.iter().any(|a| a == "ControlMaster=auto"));
        assert!(args.iter().any(|a| a == "ControlPersist=60s"));
        assert!(args.iter().any(|a| a.starts_with("ControlPath=")));
    }

    #[test]
    fn ssh_exec_quotes_every_remote_arg_blocking_shell_injection() {
        let tr = sample_ssh_transport();
        let hostile = "foo; $(id) `whoami` 'bar'\nrm -rf /";
        let args = tr.build_exec_args(&["echo", hostile]).unwrap();
        let remote_cmd = args.last().unwrap();
        assert_eq!(
            remote_cmd,
            "'echo' 'foo; $(id) `whoami` '\\''bar'\\''\nrm -rf /'"
        );

        // NUL byte rejected
        assert!(tr.build_exec_args(&["echo", "a\0b"]).is_err());

        // Hostile tmux pane target rejected
        assert!(tr.build_tmux_stdin_paste_args("-t;id").is_err());
        assert!(tr.build_tmux_stdin_paste_args("sess:0.0;id").is_err());

        // Safe stdin paste never embeds user input in argv
        let paste_args = tr.build_tmux_stdin_paste_args("dev:0.1").unwrap();
        let paste_cmd = paste_args.last().unwrap();
        assert!(paste_cmd.contains("load-buffer -"));
        assert!(paste_cmd.contains("paste-buffer -p -d -t"));
        assert!(!paste_cmd.contains("send-keys"));
    }

    #[test]
    fn tofu_and_pinned_host_key_policy_reject_mismatch_fail_closed() {
        let good_fp = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
        let evil_fp = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        // First-use TOFU records observed fingerprint
        let tofu_first = HostKeyPolicy::TofuPinned { expected: None };
        let recorded = tofu_first
            .verify_or_record("192.0.2.10", 22, good_fp)
            .unwrap();
        assert_eq!(recorded.sha256_fingerprint, good_fp);

        // Subsequent mismatch MUST fail closed
        let tofu_pinned = HostKeyPolicy::TofuPinned {
            expected: Some(recorded.clone()),
        };
        assert!(matches!(
            tofu_pinned.verify_or_record("192.0.2.10", 22, evil_fp),
            Err(TransportError::HostKeyPinMismatch { .. })
        ));
        assert!(
            tofu_pinned
                .verify_or_record("192.0.2.10", 22, good_fp)
                .is_ok()
        );

        // Pinned policy rejects mismatch
        let pinned = HostKeyPolicy::Pinned { pin: recorded };
        assert!(matches!(
            pinned.verify_or_record("192.0.2.10", 22, evil_fp),
            Err(TransportError::HostKeyPinMismatch { .. })
        ));
    }

    #[test]
    fn vt_terminal_renders_unterminated_prompts_and_caps_memory_under_16mib() {
        let mut vt = VtTerminalBuffer::new();
        // Interactive prompt without trailing newline must be visible immediately
        vt.push_bytes(b"\x1b[1;32muser@host\x1b[0m$ ", false);
        assert_eq!(vt.active_line_plain(), "user@host$ ");
        assert_eq!(vt.tail_plain(5), "user@host$ ");

        // Massive burst without newlines is strictly truncated at MAX_TERMINAL_LINE_BYTES
        let huge = vec![b'A'; 100_000];
        vt.push_bytes(&huge, false);
        assert!(vt.active_line_plain().len() <= MAX_TERMINAL_LINE_BYTES);

        // Push 5,000 full lines and assert bounded scrollback <= 4,000 lines and <= 16 MiB
        let line = format!("{}\n", "X".repeat(2048));
        for _ in 0..5_000 {
            vt.push_bytes(line.as_bytes(), false);
        }
        assert!(vt.finalized_line_count() <= MAX_TERMINAL_LINES);
        assert!(vt.total_bytes() <= MAX_TERMINAL_SCROLLBACK_BYTES);
    }

    #[test]
    fn device_surface_rejects_crlf_and_reads_stats_with_zero_frame_clones() {
        assert!(validate_device_http_url("http://192.0.2.10/frame\r\nX-Injected: 1").is_err());
        assert!(validate_device_http_url("file:///etc/passwd").is_err());

        let surface = DeviceSurface::new(
            "RFC5737 Test Device",
            "http://192.0.2.10:8080/frame",
            Arc::new(NoopDeviceMediaAdapter),
        )
        .unwrap();

        let frame = Arc::new(
            FrameHandle::new_rgba(
                1,
                100,
                1920,
                1080,
                AlphaMode::Opaque,
                vec![7u8; 1920 * 1080 * 4],
            )
            .unwrap(),
        );
        let strong_before = Arc::strong_count(&frame);
        surface.publish_frame(Arc::clone(&frame));

        // Calling stats() 1,000 times must NOT clone the 8.3 MB frame or alter Arc refcount
        for _ in 0..1000 {
            let st = surface.stats();
            assert_eq!((st.width, st.height), (1920, 1080));
            assert_eq!(st.frames_received, 1);
            assert!(st.connected);
        }
        assert_eq!(Arc::strong_count(&frame), strong_before + 1);
        assert_eq!(surface.kind(), wingwalk_protocol::SurfaceKind::DeviceStream);
        assert!(surface.adapter().parse_playback("{}").is_none());
    }
}
