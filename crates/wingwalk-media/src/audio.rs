#![forbid(unsafe_code)]

use crate::error::{MediaError, Result};
use serde::{Deserialize, Serialize};
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use wingwalk_core::SessionClock;

/// Canonical STT target sample rate (16 kHz mono).
pub const TARGET_AUDIO_SAMPLE_RATE_HZ: u32 = 16_000;
/// 20 ms VAD frame size at 16 kHz.
pub const VAD_FRAME_SAMPLES_16K: usize = 320;
/// 240 ms VAD hangover (12 frames of 20 ms).
pub const VAD_HANGOVER_FRAMES: usize = 12;

/// Maximum RIFF/WAVE payload bytes representable in a standard 32-bit RIFF header (`u32::MAX - 36`).
pub const MAX_WAV_DATA_BYTES: u64 = (u32::MAX - 36) as u64;

struct SpscInner {
    buf: Box<[AtomicU32]>,
    mask: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
    xruns: AtomicU64,
}

impl SpscInner {
    fn capacity(&self) -> usize {
        self.buf.len() - 1
    }

    fn xruns(&self) -> u64 {
        self.xruns.load(Ordering::Relaxed)
    }

    fn len(&self) -> usize {
        // Load tail before head so concurrent monotonic updates never wrap negatively.
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        head.wrapping_sub(tail).min(self.capacity())
    }

    fn push_slice_exclusive(&self, samples: &[f32]) -> usize {
        let mut head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let cap = self.buf.len();
        let free = cap.wrapping_sub(head.wrapping_sub(tail)).saturating_sub(1);
        let to_write = samples.len().min(free);
        if to_write < samples.len() {
            self.xruns
                .fetch_add((samples.len() - to_write) as u64, Ordering::Relaxed);
        }
        for &s in &samples[..to_write] {
            self.buf[head & self.mask].store(s.to_bits(), Ordering::Relaxed);
            head = head.wrapping_add(1);
        }
        self.head.store(head, Ordering::Release);
        to_write
    }

    fn pop_slice_exclusive(&self, dst: &mut [f32]) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let mut tail = self.tail.load(Ordering::Relaxed);
        let avail = head.wrapping_sub(tail);
        let to_read = dst.len().min(avail);
        for slot in &mut dst[..to_read] {
            let bits = self.buf[tail & self.mask].load(Ordering::Relaxed);
            *slot = f32::from_bits(bits);
            tail = tail.wrapping_add(1);
        }
        self.tail.store(tail, Ordering::Release);
        to_read
    }
}

/// Unique (`!Clone`) wait-free producer half of [`SpscAudioRing`].
///
/// Exclusive `&mut self` ownership guarantees at compile time that at most one producer can
/// write to the ring concurrently.
pub struct AudioProducer {
    inner: Arc<SpscInner>,
}

impl AudioProducer {
    /// Usable sample capacity (`buf.len() - 1`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Number of samples dropped due to ring overflow (`xruns`).
    #[must_use]
    pub fn xruns(&self) -> u64 {
        self.inner.xruns()
    }

    /// Real-time producer push: **zero locks, zero heap allocations**.
    pub fn push_slice(&mut self, samples: &[f32]) -> usize {
        self.inner.push_slice_exclusive(samples)
    }

    /// Current approximate unread sample count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Unique (`!Clone`) wait-free consumer half of [`SpscAudioRing`].
///
/// Exclusive `&mut self` ownership guarantees at compile time that at most one consumer can
/// drain the ring concurrently.
pub struct AudioConsumer {
    inner: Arc<SpscInner>,
}

impl AudioConsumer {
    /// Usable sample capacity (`buf.len() - 1`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Number of samples dropped due to ring overflow (`xruns`).
    #[must_use]
    pub fn xruns(&self) -> u64 {
        self.inner.xruns()
    }

    /// Consumer pop: drains up to `dst.len()` samples into `dst`, returning count popped.
    pub fn pop_slice(&mut self, dst: &mut [f32]) -> usize {
        self.inner.pop_slice_exclusive(dst)
    }

    /// Current approximate unread sample count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Wait-free, `#![forbid(unsafe_code)]` Single-Producer Single-Consumer ring buffer for real-time audio.
///
/// Uses `Box<[AtomicU32]>` storing `f32::to_bits()` with `Acquire`/`Release` head/tail atomics.
/// Enforces single-producer/single-consumer exclusivity at compile time via `&mut self` or
/// [`Self::split`] into unique `!Clone` [`AudioProducer`] and [`AudioConsumer`] halves.
pub struct SpscAudioRing {
    inner: Arc<SpscInner>,
}

impl SpscAudioRing {
    /// Creates a new ring buffer with power-of-two capacity (`64..=16_777_216`).
    #[must_use]
    pub fn with_capacity_pow2(min_capacity: usize) -> Self {
        let cap = min_capacity.clamp(64, 1 << 24).next_power_of_two();
        let buf: Vec<AtomicU32> = (0..cap).map(|_| AtomicU32::new(0)).collect();
        Self {
            inner: Arc::new(SpscInner {
                buf: buf.into_boxed_slice(),
                mask: cap - 1,
                head: AtomicUsize::new(0),
                tail: AtomicUsize::new(0),
                xruns: AtomicU64::new(0),
            }),
        }
    }

    /// Splits this ring into unique `!Clone` [`AudioProducer`] and [`AudioConsumer`] endpoints
    /// for safe cross-thread SPSC streaming.
    #[must_use]
    pub fn split(self) -> (AudioProducer, AudioConsumer) {
        let prod = AudioProducer {
            inner: Arc::clone(&self.inner),
        };
        let cons = AudioConsumer { inner: self.inner };
        (prod, cons)
    }

    /// Usable sample capacity (`buf.len() - 1`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Number of samples dropped due to ring overflow (`xruns`).
    #[must_use]
    pub fn xruns(&self) -> u64 {
        self.inner.xruns()
    }

    /// Real-time producer push (requires `&mut self` for single-producer exclusivity).
    pub fn push_slice(&mut self, samples: &[f32]) -> usize {
        self.inner.push_slice_exclusive(samples)
    }

    /// Consumer pop (requires `&mut self` for single-consumer exclusivity).
    pub fn pop_slice(&mut self, dst: &mut [f32]) -> usize {
        self.inner.pop_slice_exclusive(dst)
    }

    /// Current unread sample count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Anti-aliased windowed-sinc polyphase FIR streaming downsampler (`src_rate -> 16 kHz mono i16`).
///
/// Uses a Blackman-windowed low-pass FIR kernel (`cutoff = 0.42 * dst_rate`, 33 taps) so frequencies
/// above the 8 kHz Nyquist limit of 16 kHz audio are attenuated (`> 50 dB` stopband) before decimation,
/// preventing spectral aliasing into the speech band.
pub struct PolyphaseFirResampler {
    src_rate: u32,
    dst_rate: u32,
    channels: usize,
    kernel: Vec<f32>,
    half_taps: usize,
    history: Vec<f32>,
    pending_interleaved: Vec<f32>,
    phase: f64,
}

impl PolyphaseFirResampler {
    /// Creates a streaming anti-aliased resampler to `dst_rate` (typically `16_000` Hz).
    pub fn new(src_rate: u32, channels: u16, dst_rate: u32) -> Result<Self> {
        if src_rate == 0 || dst_rate == 0 || channels == 0 {
            return Err(MediaError::InvalidAudioConfig(format!(
                "invalid resampler rates/channels: src={src_rate}, dst={dst_rate}, ch={channels}"
            )));
        }
        let half_taps = 16usize;
        let tap_count = half_taps * 2 + 1;
        let cutoff_norm = if dst_rate < src_rate {
            // Normalized cutoff relative to src_rate: 0.42 * dst_rate (6.72 kHz for 16 kHz target)
            0.42 * (f64::from(dst_rate) / f64::from(src_rate))
        } else {
            0.45
        };

        let mut kernel = Vec::with_capacity(tap_count);
        let mut sum = 0.0_f64;
        for i in 0..tap_count {
            let n = i as f64 - half_taps as f64;
            let sinc = if n.abs() < 1e-9 {
                2.0 * cutoff_norm
            } else {
                let x = std::f64::consts::PI * n;
                (2.0 * cutoff_norm * x).sin() / x
            };
            // Blackman window for ~74 dB stopband attenuation
            let w_pos = i as f64 / (tap_count - 1) as f64;
            let window = 0.42 - 0.5 * (2.0 * std::f64::consts::PI * w_pos).cos()
                + 0.08 * (4.0 * std::f64::consts::PI * w_pos).cos();
            let coeff = sinc * window;
            kernel.push(coeff as f32);
            sum += coeff;
        }
        if sum.abs() > 1e-9 {
            for c in &mut kernel {
                *c = (f64::from(*c) / sum) as f32;
            }
        }

        Ok(Self {
            src_rate,
            dst_rate,
            channels: usize::from(channels),
            kernel,
            half_taps,
            history: vec![0.0; half_taps * 2],
            pending_interleaved: Vec::with_capacity(usize::from(channels)),
            phase: 0.0,
        })
    }

    /// Processes an interleaved `f32` audio chunk and appends anti-aliased mono `i16` samples to `out`.
    pub fn process_interleaved(&mut self, interleaved: &[f32], out: &mut Vec<i16>) {
        if interleaved.is_empty() {
            return;
        }
        let ch = self.channels;
        let sanitize = |s: f32| {
            if s.is_finite() {
                s.clamp(-1.0, 1.0)
            } else {
                0.0
            }
        };

        let start_hist_len = self.history.len();
        if self.pending_interleaved.is_empty() {
            let mono_frames = interleaved.len() / ch;
            self.history.reserve(mono_frames);
            let mut chunks = interleaved.chunks_exact(ch);
            for frame in &mut chunks {
                let sum: f32 = frame.iter().copied().map(sanitize).sum();
                self.history.push((sum / ch as f32).clamp(-1.0, 1.0));
            }
            if !chunks.remainder().is_empty() {
                self.pending_interleaved
                    .extend(chunks.remainder().iter().copied().map(sanitize));
            }
        } else {
            self.pending_interleaved
                .extend(interleaved.iter().copied().map(sanitize));
            let mono_frames = self.pending_interleaved.len() / ch;
            self.history.reserve(mono_frames);
            let consumed_samples = mono_frames * ch;
            for frame in self.pending_interleaved[..consumed_samples].chunks_exact(ch) {
                let sum: f32 = frame.iter().copied().sum();
                self.history.push((sum / ch as f32).clamp(-1.0, 1.0));
            }
            self.pending_interleaved.drain(..consumed_samples);
        }

        if self.history.len() == start_hist_len {
            return;
        }

        if self.src_rate == self.dst_rate {
            for &s in &self.history[start_hist_len..] {
                out.push((s.clamp(-1.0, 1.0) * f32::from(i16::MAX)).round() as i16);
            }
            let keep = self.half_taps * 2;
            if self.history.len() > keep {
                let drain = self.history.len() - keep;
                self.history.drain(..drain);
            }
            return;
        }

        let step = f64::from(self.src_rate) / f64::from(self.dst_rate);
        let available_center_end = self.history.len().saturating_sub(self.half_taps + 1);
        let mut center = self.half_taps as f64 + self.phase;

        while (center.floor() as usize) < available_center_end {
            let idx = center.floor() as usize;
            let frac = (center - idx as f64) as f32;

            // Compute two adjacent FIR-filtered samples and linearly interpolate between them
            // (sub-sample phase accuracy on an already band-limited signal).
            let mut acc0 = 0.0_f32;
            let mut acc1 = 0.0_f32;
            let base0 = idx - self.half_taps;
            for (k_i, &coeff) in self.kernel.iter().enumerate() {
                acc0 += self.history[base0 + k_i] * coeff;
                acc1 += self.history[base0 + k_i + 1] * coeff;
            }
            let sample = (acc0 + (acc1 - acc0) * frac).clamp(-1.0, 1.0);
            out.push((sample * f32::from(i16::MAX)).round() as i16);
            center += step;
        }

        let consumed = (center.floor() as usize).saturating_sub(self.half_taps);
        let drained = consumed.min(self.history.len());
        if drained > 0 {
            self.history.drain(..drained);
        }
        self.phase = center - (self.half_taps + drained) as f64;
    }
}

/// O(1)-RAM streaming 16-bit mono RIFF/WAVE writer (never buffers the entire clip in memory).
pub struct StreamingWavWriter<W: Write + Seek> {
    writer: W,
    sample_rate: u32,
    samples_written: u64,
    finished: bool,
}

impl<W: Write + Seek> StreamingWavWriter<W> {
    /// Writes a 44-byte RIFF/WAVE placeholder header and prepares for streaming writes.
    pub fn create(mut writer: W, sample_rate: u32) -> Result<Self> {
        let sr = sample_rate.max(1);
        let header = build_wav_header(sr, 0);
        writer.write_all(&header)?;
        Ok(Self {
            writer,
            sample_rate: sr,
            samples_written: 0,
            finished: false,
        })
    }

    /// Streams PCM16 samples directly to the underlying writer in O(1) memory, refusing to
    /// exceed the 4 GiB RIFF/WAVE payload limit.
    pub fn write_samples(&mut self, samples: &[i16]) -> Result<()> {
        let new_bytes = self
            .samples_written
            .saturating_add(samples.len() as u64)
            .saturating_mul(2);
        if new_bytes > MAX_WAV_DATA_BYTES {
            return Err(MediaError::InvalidAudioConfig(format!(
                "WAV stream exceeds 32-bit RIFF payload limit ({new_bytes} > {MAX_WAV_DATA_BYTES})"
            )));
        }
        let mut chunk_bytes = [0u8; 2048];
        for part in samples.chunks(chunk_bytes.len() / 2) {
            let mut off = 0usize;
            for &s in part {
                let le = s.to_le_bytes();
                chunk_bytes[off] = le[0];
                chunk_bytes[off + 1] = le[1];
                off += 2;
            }
            self.writer.write_all(&chunk_bytes[..off])?;
            self.samples_written = self.samples_written.saturating_add(part.len() as u64);
        }
        Ok(())
    }

    /// Number of PCM16 samples written so far.
    #[must_use]
    pub const fn samples_written(&self) -> u64 {
        self.samples_written
    }

    fn patch_header(&mut self) -> Result<()> {
        let data_bytes = self
            .samples_written
            .saturating_mul(2)
            .min(MAX_WAV_DATA_BYTES) as u32;
        let header = build_wav_header(self.sample_rate, data_bytes);
        self.writer.seek(SeekFrom::Start(0))?;
        self.writer.write_all(&header)?;
        self.writer.flush()?;
        self.finished = true;
        Ok(())
    }

    /// Patches the RIFF/data byte lengths at offset 0 and flushes the stream.
    pub fn finish(mut self) -> Result<u64> {
        self.patch_header()?;
        Ok(self.samples_written)
    }
}

impl<W: Write + Seek> Drop for StreamingWavWriter<W> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.patch_header();
        }
    }
}

fn build_wav_header(sample_rate: u32, data_bytes: u32) -> [u8; 44] {
    let riff_size = 36_u32.saturating_add(data_bytes);
    let byte_rate = sample_rate.saturating_mul(2);
    let mut hdr = [0u8; 44];
    hdr[0..4].copy_from_slice(b"RIFF");
    hdr[4..8].copy_from_slice(&riff_size.to_le_bytes());
    hdr[8..12].copy_from_slice(b"WAVE");
    hdr[12..16].copy_from_slice(b"fmt ");
    hdr[16..20].copy_from_slice(&16_u32.to_le_bytes());
    hdr[20..22].copy_from_slice(&1_u16.to_le_bytes()); // PCM
    hdr[22..24].copy_from_slice(&1_u16.to_le_bytes()); // Mono
    hdr[24..28].copy_from_slice(&sample_rate.to_le_bytes());
    hdr[28..32].copy_from_slice(&byte_rate.to_le_bytes());
    hdr[32..34].copy_from_slice(&2_u16.to_le_bytes()); // Block align
    hdr[34..36].copy_from_slice(&16_u16.to_le_bytes()); // Bits per sample
    hdr[36..40].copy_from_slice(b"data");
    hdr[40..44].copy_from_slice(&data_bytes.to_le_bytes());
    hdr
}

/// Computes both RMS dBFS and true peak-sample dBFS (fixing legacy `voice.rs:490` misnaming).
#[must_use]
pub fn compute_rms_and_peak_db(samples: &[f32]) -> (f32, f32) {
    if samples.is_empty() {
        return (-120.0, -120.0);
    }
    let mut sum_sq = 0.0_f64;
    let mut peak = 0.0_f32;
    for &s in samples {
        let clamped = s.clamp(-1.0, 1.0);
        let abs = clamped.abs();
        if abs > peak {
            peak = abs;
        }
        sum_sq += f64::from(clamped) * f64::from(clamped);
    }
    let rms = (sum_sq / samples.len() as f64).sqrt() as f32;
    let rms_db = 20.0 * rms.max(1e-6).log10();
    let peak_db = 20.0 * peak.max(1e-6).log10();
    (rms_db, peak_db)
}

/// Speech span aligned to the authoritative monotonic [`SessionClock`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AlignedSpeechSpan {
    pub start_ms: u64,
    pub end_ms: u64,
    pub peak_db: f32,
    pub rms_db: f32,
}

/// Aligns sample-counted audio offsets (including mid-session mic toggles!) to monotonic `SessionClock`.
#[derive(Clone, Debug)]
pub struct AudioClockAligner {
    session_clock: Arc<SessionClock>,
    audio_origin_session_ms: u64,
    sample_rate_hz: u32,
}

impl AudioClockAligner {
    /// Captures the exact monotonic `SessionClock` offset when microphone capture starts.
    #[must_use]
    pub fn start(session_clock: Arc<SessionClock>, sample_rate_hz: u32) -> Self {
        let origin = session_clock.elapsed_ms();
        Self {
            session_clock,
            audio_origin_session_ms: origin,
            sample_rate_hz: sample_rate_hz.max(1),
        }
    }

    /// Monotonic session offset recorded when audio capture started.
    #[must_use]
    pub const fn audio_origin_session_ms(&self) -> u64 {
        self.audio_origin_session_ms
    }

    /// Maps an audio-relative millisecond timestamp (e.g. from Whisper/SFSpeech or VAD) into
    /// authoritative Watch Me session-relative milliseconds.
    #[must_use]
    pub const fn map_audio_ms_to_session_ms(&self, audio_ms: u64) -> u64 {
        self.audio_origin_session_ms.saturating_add(audio_ms)
    }

    /// Maps a sample index into session-relative milliseconds.
    #[must_use]
    pub const fn map_sample_index_to_session_ms(&self, sample_idx: u64) -> u64 {
        let audio_ms = sample_idx.saturating_mul(1000) / (self.sample_rate_hz as u64);
        self.map_audio_ms_to_session_ms(audio_ms)
    }

    /// Sample rate (Hz) configured on this aligner.
    #[must_use]
    pub const fn sample_rate_hz(&self) -> u32 {
        self.sample_rate_hz
    }

    /// Returns signed clock drift (`session_elapsed - expected_from_samples`) in milliseconds.
    #[must_use]
    pub fn drift_ms(&self, total_samples_captured: u64) -> i64 {
        let sample_session_ms = self.map_sample_index_to_session_ms(total_samples_captured);
        let now_session_ms = self.session_clock.elapsed_ms();
        (i128::from(now_session_ms) - i128::from(sample_session_ms))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }
}

/// Streaming 20 ms frame energy VAD emitting session-aligned [`AlignedSpeechSpan`]s.
pub struct StreamingVad {
    threshold_db: f32,
    aligner: AudioClockAligner,
    frame_samples: usize,
    frame_duration_ms: u64,
    pending: Vec<i16>,
    processed_samples: u64,
    active_start_ms: Option<u64>,
    last_voice_end_ms: u64,
    active_peak_db: f32,
    active_rms_db: f32,
    silence_frames: usize,
}

impl StreamingVad {
    /// Creates a new streaming VAD anchored to `aligner`, deriving 20 ms frame length from
    /// `aligner.sample_rate_hz()`.
    #[must_use]
    pub fn new(threshold_db: f32, aligner: AudioClockAligner) -> Self {
        let sr = aligner.sample_rate_hz() as usize;
        let frame_samples = (sr.saturating_mul(20) / 1000).max(1);
        let frame_duration_ms = ((frame_samples as u64).saturating_mul(1000) / sr as u64).max(1);
        Self {
            threshold_db,
            aligner,
            frame_samples,
            frame_duration_ms,
            pending: Vec::with_capacity(frame_samples * 2),
            processed_samples: 0,
            active_start_ms: None,
            last_voice_end_ms: 0,
            active_peak_db: -120.0,
            active_rms_db: -120.0,
            silence_frames: 0,
        }
    }

    /// Feeds mono PCM16 samples at `aligner.sample_rate_hz()` and appends completed
    /// [`AlignedSpeechSpan`]s to `out` in O(N) time.
    pub fn push_pcm16(&mut self, pcm: &[i16], out: &mut Vec<AlignedSpeechSpan>) {
        self.pending.extend_from_slice(pcm);
        let frame_len = self.frame_samples;
        let mut float_buf = vec![0.0_f32; frame_len];
        let mut offset = 0_usize;

        while self.pending.len().saturating_sub(offset) >= frame_len {
            let slice = &self.pending[offset..offset + frame_len];
            for (dst, &src) in float_buf.iter_mut().zip(slice) {
                *dst = f32::from(src) / f32::from(i16::MAX);
            }
            let frame_start = self
                .aligner
                .map_sample_index_to_session_ms(self.processed_samples);
            self.processed_samples = self.processed_samples.saturating_add(frame_len as u64);
            let frame_end = self
                .aligner
                .map_sample_index_to_session_ms(self.processed_samples);
            offset += frame_len;

            let (rms_db, peak_db) = compute_rms_and_peak_db(&float_buf);
            if rms_db >= self.threshold_db {
                if self.active_start_ms.is_none() {
                    self.active_start_ms = Some(frame_start);
                    self.active_peak_db = peak_db;
                    self.active_rms_db = rms_db;
                } else {
                    self.active_peak_db = self.active_peak_db.max(peak_db);
                    self.active_rms_db = self.active_rms_db.max(rms_db);
                }
                self.last_voice_end_ms = frame_end;
                self.silence_frames = 0;
            } else if let Some(start) = self.active_start_ms {
                self.silence_frames += 1;
                if self.silence_frames >= VAD_HANGOVER_FRAMES {
                    out.push(AlignedSpeechSpan {
                        start_ms: start,
                        end_ms: self
                            .last_voice_end_ms
                            .max(start.saturating_add(self.frame_duration_ms)),
                        peak_db: self.active_peak_db,
                        rms_db: self.active_rms_db,
                    });
                    self.active_start_ms = None;
                    self.silence_frames = 0;
                    self.active_peak_db = -120.0;
                    self.active_rms_db = -120.0;
                }
            }
        }
        if offset > 0 {
            self.pending.drain(..offset);
        }
    }

    /// Flushes any trailing active speech span when recording stops.
    pub fn flush(&mut self, out: &mut Vec<AlignedSpeechSpan>) {
        if let Some(start) = self.active_start_ms.take() {
            out.push(AlignedSpeechSpan {
                start_ms: start,
                end_ms: self
                    .last_voice_end_ms
                    .max(start.saturating_add(self.frame_duration_ms)),
                peak_db: self.active_peak_db,
                rms_db: self.active_rms_db,
            });
        }
    }
}
