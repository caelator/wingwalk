#![forbid(unsafe_code)]

//! Cross-platform OS host trait, `WWP2` binary IPC framing, and supervised helper lifecycle (`L2`).

pub mod error;
pub mod helper;
pub mod host;
pub mod wwp2;

pub use error::{PlatformError, Result};
pub use helper::{
    HelperSttPayload, HelperSttSegment, SupervisedChild, is_trusted_helper_binary,
    locate_wingwalk_helper, transcribe_via_helper,
};
pub use host::{
    FrontmostWindowInfo, PlatformHost, PlatformKind, TccPermissionState, TccPreflightReport,
};
#[cfg(unix)]
pub use wwp2::bind_private_uds_listener;
pub use wwp2::{
    WWP2_HEADER_SIZE, WWP2_MAGIC, WWP2_MAX_FRAME_BYTES, WWP2_VERSION, Wwp2Frame, Wwp2Opcode,
    Wwp2StreamDecoder, crc32_ieee, decode_single, encode_frame, read_frame, write_frame,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn crc32_matches_standard_ieee_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn wwp2_round_trip_and_one_byte_split_read_decoding() {
        let f1 = Wwp2Frame::new(Wwp2Opcode::Hello, 42, br#"{"hello":"wingwalk"}"#.to_vec());
        let f2 = Wwp2Frame::new(
            Wwp2Opcode::VideoFrame,
            43,
            vec![0xFF, 0xD8, 0x01, 0xFF, 0xD9],
        );
        let mut wire = encode_frame(&f1, WWP2_MAX_FRAME_BYTES).unwrap();
        wire.extend_from_slice(&encode_frame(&f2, WWP2_MAX_FRAME_BYTES).unwrap());

        // Verify exact magic bytes "WWP2" at [0..4]
        assert_eq!(&wire[0..4], b"WWP2");

        let mut dec = Wwp2StreamDecoder::new(WWP2_MAX_FRAME_BYTES);
        let mut out = Vec::new();
        for &b in &wire {
            dec.push_bytes(&[b]);
            while let Some(frame) = dec.next_frame().unwrap() {
                out.push(frame);
            }
        }
        assert_eq!(out, vec![f1, f2]);
        assert_eq!(dec.buffered_bytes(), 0);
    }

    #[test]
    fn wwp2_rejects_bad_magic_crc_version_and_oversized() {
        let valid = encode_frame(
            &Wwp2Frame::new(Wwp2Opcode::Control, 1, b"abc".to_vec()),
            WWP2_MAX_FRAME_BYTES,
        )
        .unwrap();

        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            decode_single(&bad_magic, WWP2_MAX_FRAME_BYTES),
            Err(PlatformError::InvalidMagic(_))
        ));

        let mut bad_ver = valid.clone();
        bad_ver[4] = 9;
        assert!(matches!(
            decode_single(&bad_ver, WWP2_MAX_FRAME_BYTES),
            Err(PlatformError::UnsupportedVersion(9))
        ));

        let mut bad_hdr = valid.clone();
        bad_hdr[8] ^= 0x01;
        assert!(matches!(
            decode_single(&bad_hdr, WWP2_MAX_FRAME_BYTES),
            Err(PlatformError::HeaderCrcMismatch { .. })
        ));

        let mut bad_payload = valid.clone();
        bad_payload[WWP2_HEADER_SIZE] ^= 0x01;
        assert!(matches!(
            decode_single(&bad_payload, WWP2_MAX_FRAME_BYTES),
            Err(PlatformError::PayloadCrcMismatch { .. })
        ));

        let big = encode_frame(
            &Wwp2Frame::new(Wwp2Opcode::VideoFrame, 2, vec![0u8; 100]),
            1024,
        )
        .unwrap();
        assert!(matches!(
            decode_single(&big, 64),
            Err(PlatformError::PayloadTooLarge {
                actual: 100,
                limit: 64
            })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn uds_0600_listener_exchanges_wwp2_frames() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;

        let dir = std::env::temp_dir().join(format!(
            "wingwalk-wwp2-test-{}",
            wingwalk_core::random_hex(6)
        ));
        let sock = dir.join("ipc.sock");
        let listener = bind_private_uds_listener(&sock).unwrap();

        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mut client = UnixStream::connect(&sock).unwrap();
        let (mut server, _) = listener.accept().unwrap();

        let sent = Wwp2Frame::new(
            Wwp2Opcode::TrayTrigger,
            7,
            br#"{"action":"capture"}"#.to_vec(),
        );
        write_frame(&mut client, &sent, WWP2_MAX_FRAME_BYTES).unwrap();
        let mut dec = Wwp2StreamDecoder::new(WWP2_MAX_FRAME_BYTES);
        let received = read_frame(&mut server, &mut dec).unwrap().unwrap();
        assert_eq!(received, sent);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn supervised_child_reaps_cleanly_within_500ms_on_drop() {
        let mut cmd = std::process::Command::new("/bin/sleep");
        cmd.arg("30");
        let child = SupervisedChild::spawn(cmd).unwrap();
        let t0 = Instant::now();
        drop(child);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "SupervisedChild::drop took {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn wwp2_decoder_caps_buffer_and_reports_truncated_payload() {
        let mut dec = Wwp2StreamDecoder::new(64);
        let huge = vec![0xAA; 1024];
        dec.push_bytes(&huge);
        assert!(dec.buffered_bytes() <= 64 + WWP2_HEADER_SIZE);

        let valid =
            encode_frame(&Wwp2Frame::new(Wwp2Opcode::Control, 9, vec![1u8; 32]), 64).unwrap();
        let mut partial = std::io::Cursor::new(&valid[..WWP2_HEADER_SIZE + 10]);
        let mut dec2 = Wwp2StreamDecoder::new(64);
        assert!(matches!(
            read_frame(&mut partial, &mut dec2),
            Err(PlatformError::TruncatedPayload {
                expected: 32,
                actual: 10
            })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn uds_bind_refuses_regular_file_and_helper_trust_rejects_symlinks_and_writable() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir().join(format!(
            "wingwalk-platform-sec-{}",
            wingwalk_core::random_hex(6)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let regular = dir.join("not-a-socket");
        std::fs::write(&regular, b"keep-me").unwrap();
        assert!(bind_private_uds_listener(&regular).is_err());
        assert!(regular.is_file(), "regular file must not be unlinked");

        let bin = dir.join("helper-bin");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(is_trusted_helper_binary(&bin));

        let link = dir.join("helper-link");
        symlink(&bin, &link).unwrap();
        assert!(!is_trusted_helper_binary(&link));

        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!is_trusted_helper_binary(&bin));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
