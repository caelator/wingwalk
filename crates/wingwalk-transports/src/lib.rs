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
        assert!(args.iter().any(|a| a == "IdentitiesOnly=yes"));
        assert!(args.iter().any(|a| a == "ForwardAgent=no"));
        assert!(args.iter().any(|a| a == "ClearAllForwardings=yes"));
        assert!(args.iter().any(|a| a == "ControlMaster=auto"));
        assert!(args.iter().any(|a| a == "ControlPersist=60s"));
        assert!(args.iter().any(|a| a.starts_with("ControlPath=")));
        assert_eq!(args[args.len() - 2], "--");

        // Control exit keeps `--` separator before destination
        let exit_args = tr.build_control_exit_args().unwrap();
        assert!(exit_args.windows(2).any(|w| w == ["-O", "exit"]));
        assert_eq!(exit_args[exit_args.len() - 2], "--");

        // Overlong control_dir exceeding macOS 104B sun_path limit is rejected
        let long_tr = SshMuxTransport::new(SshMuxConfig {
            host: "192.0.2.10".into(),
            user: None,
            port: None,
            identity_file: None,
            control_dir: PathBuf::from(format!("/tmp/{}", "a".repeat(80))),
            control_persist_secs: 60,
            host_key_policy: HostKeyPolicy::StrictKnownHosts,
            reconnect: ReconnectPolicy::default(),
        })
        .unwrap();
        assert!(long_tr.build_base_args().is_err());

        // Leading `-` identity_file and `%` in control_dir rejected
        assert!(
            SshMuxTransport::new(SshMuxConfig {
                host: "192.0.2.10".into(),
                user: None,
                port: None,
                identity_file: Some(PathBuf::from("-oProxyCommand=evil")),
                control_dir: PathBuf::from("/tmp/ww-ssh"),
                control_persist_secs: 60,
                host_key_policy: HostKeyPolicy::StrictKnownHosts,
                reconnect: ReconnectPolicy::default(),
            })
            .is_err()
        );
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

        // Backslash + quote payload is safe in BOTH POSIX sh and fish (no unescaped `\'` inside quotes)
        let fish_attack = "foo\\';id;#";
        let quoted_fish = shell_single_quote(fish_attack);
        assert!(quoted_fish.starts_with('\'') && quoted_fish.ends_with('\''));
        assert_eq!(quoted_fish, r#"'foo'\\''\'';id;#'"#);

        // Safe stdin paste never embeds user input in argv and uses an isolated named buffer
        let paste_args = tr.build_tmux_stdin_paste_args("dev:0.1").unwrap();
        let paste_cmd = paste_args.last().unwrap();
        assert!(paste_cmd.contains("load-buffer -b "));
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

        // Pinned policy rejects mismatch on fingerprint, host, OR port!
        let pinned = HostKeyPolicy::Pinned { pin: recorded };
        assert!(matches!(
            pinned.verify_or_record("192.0.2.10", 22, evil_fp),
            Err(TransportError::HostKeyPinMismatch { .. })
        ));
        assert!(matches!(
            pinned.verify_or_record("192.0.2.99", 22, good_fp),
            Err(TransportError::HostKeyPinMismatch { .. })
        ));
        assert!(matches!(
            pinned.verify_or_record("192.0.2.10", 2222, good_fp),
            Err(TransportError::HostKeyPinMismatch { .. })
        ));
        assert!(matches!(
            tofu_pinned.verify_or_record("192.0.2.99", 22, good_fp),
            Err(TransportError::HostKeyPinMismatch { .. })
        ));
    }

    #[test]
    fn vt_terminal_preserves_crlf_lines_handles_cr_overwrite_and_extended_sgr() {
        let mut vt = VtTerminalBuffer::new();
        // Standard PTY/SSH CRLF (`\r\n`) MUST preserve the line instead of wiping it!
        vt.push_bytes(b"hello world\r\nsecond line\r\n", false);
        assert_eq!(vt.finalized_line_count(), 2);
        assert_eq!(vt.tail_plain(2), "hello world\nsecond line");

        // Inline progress overwrite (`10%\r100%\r\n`) still replaces active line cleanly.
        vt.push_bytes(b"loading 10%\rloading 100%\r\n", false);
        assert_eq!(vt.tail_plain(1), "loading 100%");

        // 256-color and background RGB SGR must consume sub-parameters cleanly without corrupting text.
        vt.push_bytes(b"\x1b[38;5;196;48;2;1;2;30mclean\x1b[0m\r\n", false);
        assert_eq!(vt.tail_plain(1), "clean");

        // Unterminated OSC/CSI sequences bail out cleanly and never wedge the terminal.
        let mut osc_flood = vec![0x1b, b']'];
        osc_flood.extend(std::iter::repeat_n(b'A', 5_000));
        osc_flood.extend_from_slice(b"recovered\r\n");
        vt.push_bytes(&osc_flood, false);
        assert!(vt.tail_plain(1).contains("recovered"));
    }

    #[test]
    fn device_http_url_blocks_ssrf_metadata_whitespace_and_invalid_ports() {
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.169.254./latest/meta-data/",
            "http://0.0.0.1/meta",
            "http://[::]/meta",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:100.100.100.200]/latest/meta-data/",
            "http://[::ffff:0.0.0.1]/meta",
            "http://[::169.254.169.254]/meta",
            "http://[::192.0.2.1]/meta",
            "http://[::ffff:0:169.254.169.254]/meta",
            "http://[::ffff:0:192.0.2.1]/meta",
            "http://[fe80::1]:8080/frame",
            "http://[fec0::1]:8080/frame",
            "http://[feff::1]:8080/frame",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://[64:ff9b::169.254.169.254]/meta",
            "http://[64:ff9b::192.0.2.1]/meta",
            "http://[64:ff9b:1::1]/meta",
            "http://[2002:a9fe:a9fe::]/meta",
            "http://[2002:c000:0201::]/meta",
            "http://[2001::a9fe:a9fe]/meta",
            "http://[2001::1]/meta",
            "http://2852039166/latest/meta-data/",
            "http://0xa9fea9fe/latest/meta-data/",
            "http://0251.0376.0251.0376/latest/meta-data/",
            "http://metadata/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://sub.metadata.google.internal./computeMetadata/v1/",
            "http://METADATA.GOOG/computeMetadata/v1/",
            "http://instance-data/latest/meta-data/",
            "http://metadata.aws.internal/latest/meta-data/",
            "http://metadata.azure.internal/metadata/instance",
            "http://vm.internal.cloudapp.net/metadata/instance",
            "http://192.0.2.10:8080/foo bar",
            "http://:8080/frame",
            "http://192.0.2.10:99999/frame",
            "http://192.0.2.10:0/frame",
        ] {
            assert!(
                validate_device_http_url(bad).is_err(),
                "expected URL `{bad}` to be rejected"
            );
        }
        assert!(validate_device_http_url("http://192.0.2.10:8080/frame").is_ok());
        assert!(validate_device_http_url("https://[2001:db8::1]:8443/stream").is_ok());
        assert!(validate_device_http_url("http://[::ffff:192.0.2.10]:8080/frame").is_ok());
        assert!(validate_device_http_url("http://[::1]:8080/frame").is_ok());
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
