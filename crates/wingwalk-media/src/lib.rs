#![forbid(unsafe_code)]

//! Unified real-time media abstractions (`L2`) for Wingwalk.
//!
//! Provides:
//! - [`CaptureSource`] and [`LiveSurface`] traits with zero-copy `Arc<FrameHandle>` ownership.
//! - [`FrameSlot`] with atomic `(width, height, seq, dropped)` telemetry (`0 B` cloned on `telemetry()`).
//! - Wait-free `#![forbid(unsafe_code)]` [`SpscAudioRing`], anti-aliased [`PolyphaseFirResampler`],
//!   O(1)-RAM [`StreamingWavWriter`], [`StreamingVad`], and [`AudioClockAligner`].
//! - [`ReplayTimeline`] preserving static-hold durations across both CFR and VFR exports.

pub mod audio;
pub mod error;
pub mod replay;
pub mod surface;

pub use audio::{
    AlignedSpeechSpan, AudioClockAligner, AudioConsumer, AudioProducer, MAX_WAV_DATA_BYTES,
    PolyphaseFirResampler, SpscAudioRing, StreamingVad, StreamingWavWriter,
    TARGET_AUDIO_SAMPLE_RATE_HZ, VAD_FRAME_SAMPLES_16K, VAD_HANGOVER_FRAMES,
    compute_rms_and_peak_db,
};
pub use error::{MediaError, Result};
pub use replay::{FrameDelay, ReplayTimeline};
pub use surface::{
    AlphaMode, CaptureSource, FrameHandle, FramePlanes, FrameSlot, LiveSurface,
    MAX_SURFACE_FRAME_BYTES, Nv12Planes, PixelFormat, RepaintWaker, SurfaceCapabilities,
    SurfaceInputEvent, SurfaceTelemetry,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wingwalk_core::{MockClock, SessionClock};

    #[test]
    fn frame_slot_tracks_true_drops_and_zero_copy_telemetry() {
        let slot = FrameSlot::new("test-surface");
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_bg = Arc::clone(&wakes);
        slot.set_repaint_waker(Arc::new(move || {
            wakes_bg.fetch_add(1, Ordering::Relaxed);
        }));

        let make = |seq: u64, w: u32, h: u32| {
            Arc::new(
                FrameHandle::new_rgba(
                    seq,
                    seq * 16,
                    w,
                    h,
                    AlphaMode::Opaque,
                    vec![42u8; (w * h * 4) as usize],
                )
                .expect("valid rgba"),
            )
        };

        // Frame 1 pushed and presented -> 0 drops
        slot.push(make(1, 1920, 1080));
        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        let f1 = slot.latest_if_newer(0).expect("frame 1");
        assert_eq!(f1.seq, 1);

        // Frame 2 pushed after frame 1 presented -> still 0 drops!
        slot.push(make(2, 1920, 1080));
        assert_eq!(slot.telemetry().frames_dropped, 0);

        // Frame 3 pushed BEFORE frame 2 presented -> 1 true drop!
        slot.push(make(3, 1280, 720));
        let stats = slot.telemetry();
        assert_eq!(stats.frames_received, 3);
        assert_eq!(stats.frames_dropped, 1);
        assert_eq!((stats.width, stats.height), (1280, 720));
        assert_eq!(stats.seq, 3);
        assert_eq!(wakes.load(Ordering::Relaxed), 3);

        // Arc pointer sharing proves zero pixel copy on latest_if_newer
        let f3_a = slot.latest_if_newer(1).expect("frame 3");
        let f3_b = slot.latest_ref().expect("frame 3 ref");
        assert!(Arc::ptr_eq(&f3_a, &f3_b));
    }

    #[test]
    fn spsc_audio_ring_wraps_cleanly_and_counts_xruns() {
        let (mut prod, mut cons) = SpscAudioRing::with_capacity_pow2(64).split();
        assert_eq!(prod.capacity(), 63);

        let input: Vec<f32> = (0..50).map(|i| i as f32 * 0.01).collect();
        assert_eq!(prod.push_slice(&input), 50);
        assert_eq!(prod.xruns(), 0);

        // Overflow by 7 samples (13 free, 20 pushed)
        let extra = vec![0.5_f32; 20];
        assert_eq!(prod.push_slice(&extra), 13);
        assert_eq!(prod.xruns(), 7);

        let mut out = vec![0.0_f32; 50];
        assert_eq!(cons.pop_slice(&mut out), 50);
        assert_eq!(out, input);

        // Wrap around write/read
        let wrap = vec![-0.25_f32; 40];
        assert_eq!(prod.push_slice(&wrap), 40);
        let mut drain = vec![0.0_f32; 60];
        let n = cons.pop_slice(&mut drain);
        assert_eq!(n, 53); // 13 remaining + 40 newly pushed
        assert!(cons.is_empty());
    }

    #[test]
    fn polyphase_fir_resampler_attenuates_aliasing_tone_above_nyquist() {
        let src_rate = 48_000_u32;
        let samples = 4800_usize; // 100 ms

        // 1 kHz passband tone (well inside 16 kHz speech band)
        let mut pass_in = Vec::with_capacity(samples);
        for i in 0..samples {
            let t = i as f64 / f64::from(src_rate);
            pass_in.push((2.0 * std::f64::consts::PI * 1000.0 * t).sin() as f32 * 0.8);
        }
        let mut pass_resampler = PolyphaseFirResampler::new(src_rate, 1, 16_000).unwrap();
        let mut pass_out = Vec::new();
        pass_resampler.process_interleaved(&pass_in, &mut pass_out);
        let pass_f32: Vec<f32> = pass_out.iter().map(|&s| f32::from(s) / 32767.0).collect();
        let (pass_rms_db, _) = compute_rms_and_peak_db(&pass_f32);

        // 15 kHz stopband tone (would alias directly onto 1 kHz under naive linear interpolation!)
        let mut alias_in = Vec::with_capacity(samples);
        for i in 0..samples {
            let t = i as f64 / f64::from(src_rate);
            alias_in.push((2.0 * std::f64::consts::PI * 15_000.0 * t).sin() as f32 * 0.8);
        }
        let mut alias_resampler = PolyphaseFirResampler::new(src_rate, 1, 16_000).unwrap();
        let mut alias_out = Vec::new();
        alias_resampler.process_interleaved(&alias_in, &mut alias_out);
        let alias_f32: Vec<f32> = alias_out.iter().map(|&s| f32::from(s) / 32767.0).collect();
        let (alias_rms_db, _) = compute_rms_and_peak_db(&alias_f32);

        // Expect >= 40 dB rejection of 15 kHz aliasing tone compared to 1 kHz speech tone
        assert!(
            pass_rms_db - alias_rms_db >= 40.0,
            "expected >= 40 dB anti-aliasing rejection, got pass={pass_rms_db:.1} dB vs alias={alias_rms_db:.1} dB"
        );
    }

    #[test]
    fn streaming_wav_writer_patches_riff_header_accurately() {
        let mut cursor = Cursor::new(Vec::<u8>::new());
        let mut writer = StreamingWavWriter::create(&mut cursor, 16_000).unwrap();
        writer.write_samples(&[100, -100, 32000, -32000]).unwrap();
        let count = writer.finish().unwrap();
        assert_eq!(count, 4);

        let bytes = cursor.into_inner();
        assert_eq!(bytes.len(), 44 + 8);
        assert_eq!(&bytes[0..4], b"RIFF");
        assert_eq!(
            u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            44
        );
        assert_eq!(&bytes[8..12], b"WAVE");
        assert_eq!(&bytes[36..40], b"data");
        assert_eq!(
            u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
            8
        );
    }

    #[test]
    fn audio_clock_aligner_and_vad_preserve_mid_session_mic_toggle_offset() {
        let mock = Arc::new(MockClock::new(1_700_000_000_000));
        let session_clock = Arc::new(SessionClock::start(mock.clone()));

        // User toggles microphone ON 12,000 ms into Watch Me session!
        mock.advance_ms(12_000);
        let aligner = AudioClockAligner::start(Arc::clone(&session_clock), 16_000);
        let mut vad = StreamingVad::new(-38.0, aligner);

        // 1 s silence (16,000 samples) -> 1 s loud speech tone -> 0.5 s silence
        let mut pcm = vec![0_i16; 16_000];
        for i in 0..16_000 {
            let t = i as f64 / 16_000.0;
            pcm.push(((2.0 * std::f64::consts::PI * 440.0 * t).sin() * 16_000.0) as i16);
        }
        pcm.extend(vec![0_i16; 8_000]);

        let mut spans = Vec::new();
        vad.push_pcm16(&pcm, &mut spans);
        vad.flush(&mut spans);
        assert_eq!(spans.len(), 1);
        // Speech started at 12,000 + 1,000 = 13,000 ms (within ±20 ms budget!)
        assert!(
            spans[0].start_ms.abs_diff(13_000) <= 20,
            "expected ~13000ms, got {}ms",
            spans[0].start_ms
        );
        assert!(
            spans[0].end_ms.abs_diff(14_000) <= 20,
            "expected ~14000ms, got {}ms",
            spans[0].end_ms
        );
    }

    #[test]
    fn replay_timeline_preserves_static_hold_duration_for_cfr_and_vfr() {
        let mut tl = ReplayTimeline::new(25); // 40 ms per frame
        tl.push_frame(false); // frame 0
        for _ in 0..74 {
            tl.push_frame(true); // 3.0s static hold (75 total ticks of frame 0)
        }
        tl.push_frame(false); // frame 1
        assert_eq!(tl.unique_frames(), 2);
        assert_eq!(tl.total_rendered_frames(), 76);
        assert_eq!(tl.total_duration_ms(), 76 * 40);
        let cfr = tl.expand_cfr_indices();
        assert_eq!(cfr.len(), 76);
        assert!(cfr[..75].iter().all(|&idx| idx == 0));
        assert_eq!(cfr[75], 1);

        // Non-divisor 30fps and 60fps must remain drift-free over 60 seconds.
        let mut tl30 = ReplayTimeline::new(30);
        for i in 0..1800 {
            tl30.push_frame(i > 0);
        }
        assert_eq!(tl30.total_duration_ms(), 60_000);

        let mut tl60 = ReplayTimeline::new(60);
        for i in 0..3600 {
            tl60.push_frame(i > 0);
        }
        assert_eq!(tl60.total_duration_ms(), 60_000);
    }

    #[test]
    fn nv12_odd_width_stride_wav_drop_patch_resampler_nan_and_fps_disconnect() {
        // Odd width=3 requires uv_stride >= 4 (2 chroma pairs = 4 bytes)
        assert!(
            FrameHandle::new_nv12(
                1,
                0,
                3,
                2,
                Nv12Planes {
                    y: vec![16; 6],
                    uv: vec![128; 3],
                    y_stride: 3,
                    uv_stride: 3,
                },
            )
            .is_err()
        );
        assert!(
            FrameHandle::new_nv12(
                1,
                0,
                3,
                2,
                Nv12Planes {
                    y: vec![16; 6],
                    uv: vec![128; 4],
                    y_stride: 3,
                    uv_stride: 4,
                },
            )
            .is_ok()
        );

        // StreamingWavWriter patches RIFF header on Drop even without explicit finish()
        let mut cursor = Cursor::new(Vec::<u8>::new());
        {
            let mut writer = StreamingWavWriter::create(&mut cursor, 16_000).unwrap();
            writer.write_samples(&[100, -100]).unwrap();
        }
        let bytes = cursor.into_inner();
        assert_eq!(
            u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
            4
        );

        // PolyphaseFirResampler sanitizes NaN and buffers partial stereo chunks cleanly
        let mut resampler = PolyphaseFirResampler::new(16_000, 2, 16_000).unwrap();
        let mut out = Vec::new();
        resampler.process_interleaved(&[f32::NAN, 0.5, 0.5], &mut out);
        resampler.process_interleaved(&[0.5], &mut out);
        assert_eq!(out.len(), 2);
        assert!(out[0] > 0);
        assert!(out[1] > 0);

        // FrameSlot zeros fps_x10 on disconnect and records last_frame_ms
        let slot = FrameSlot::new("cam");
        let f =
            Arc::new(FrameHandle::new_rgba(1, 0, 2, 2, AlphaMode::Opaque, vec![0; 16]).unwrap());
        slot.push(f);
        assert!(slot.telemetry().last_frame_ms > 0);
        slot.set_status(false, Some("lost".into()));
        assert_eq!(slot.telemetry().fps_x10, 0);
    }
}
