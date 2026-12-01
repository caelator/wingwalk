use crate::config::VoiceConfig;
use crate::council::find_binary;
use crate::sandbox::home_dir;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(feature = "voice")]
use std::collections::VecDeque;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const TARGET_SAMPLE_RATE: u32 = 16_000;
#[cfg(feature = "voice")]
const WAVEFORM_BARS: usize = 36;
const VAD_FRAME_SAMPLES: usize = 320; // 20ms at 16 kHz
const VAD_HANGOVER_FRAMES: usize = 12; // 240ms hangover

/// Detected speech activity span in milliseconds.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeechSpan {
    pub start_ms: u64,
    pub end_ms: u64,
    pub peak_db: f32,
}

/// Timestamped speech-to-text transcript segment.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceSegment {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f32>,
    #[serde(default = "default_true")]
    pub is_final: bool,
}

const fn default_true() -> bool {
    true
}

/// Complete local speech-to-text result for a recorded audio clip.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceTranscriptResult {
    pub full_text: String,
    pub segments: Vec<VoiceSegment>,
    pub engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Summary metadata produced when [`VoiceRecorder::stop`] finishes writing the 16kHz mono WAV file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VoiceCaptureResult {
    pub wav_path: PathBuf,
    pub duration_ms: u64,
    pub sample_rate: u32,
    pub sample_count: usize,
    pub peak_db: f32,
    pub speech_spans: Vec<SpeechSpan>,
    pub device_name: String,
}

/// Live microphone telemetry snapshot used by UI waveform visualizers.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveVoiceMetrics {
    pub is_recording: bool,
    pub elapsed_ms: u64,
    pub current_rms: f32,
    pub current_db: f32,
    pub peak_db: f32,
    pub is_speaking: bool,
    pub waveform_bars: Vec<f32>,
    pub device_name: String,
    pub speech_span_count: usize,
}

/// Computes root-mean-square amplitude (`0.0..=1.0`) and dBFS (`<= 0.0`).
#[must_use]
pub fn compute_rms_and_db(samples: &[f32]) -> (f32, f32) {
    if samples.is_empty() {
        return (0.0, -120.0);
    }
    let mut sum_sq = 0.0_f64;
    for &s in samples {
        let clamped = f64::from(s.clamp(-1.0, 1.0));
        sum_sq += clamped * clamped;
    }
    let rms = (sum_sq / samples.len() as f64).sqrt() as f32;
    let db = 20.0 * rms.max(1e-6).log10();
    (rms, db)
}

/// Downmixes interleaved multi-channel `f32` audio at `src_rate` to 16,000 Hz mono `i16` PCM.
#[must_use]
pub fn resample_mono_to_16k(samples: &[f32], src_rate: u32, channels: u16) -> Vec<i16> {
    let ch = usize::from(channels.max(1));
    if samples.is_empty() || src_rate == 0 {
        return Vec::new();
    }

    let mono_len = samples.len() / ch;
    if mono_len == 0 {
        return Vec::new();
    }

    let mut mono = Vec::with_capacity(mono_len);
    for frame in samples.chunks_exact(ch) {
        let sum: f32 = frame.iter().copied().sum();
        mono.push((sum / ch as f32).clamp(-1.0, 1.0));
    }

    if src_rate == TARGET_SAMPLE_RATE {
        return mono
            .into_iter()
            .map(|s| (s * f32::from(i16::MAX)).round() as i16)
            .collect();
    }

    let out_len = ((mono.len() as f64 * f64::from(TARGET_SAMPLE_RATE)) / f64::from(src_rate))
        .round()
        .max(1.0) as usize;
    let mut out = Vec::with_capacity(out_len);
    let ratio = f64::from(src_rate) / f64::from(TARGET_SAMPLE_RATE);

    for i in 0..out_len {
        let pos = i as f64 * ratio;
        let idx = (pos.floor() as usize).min(mono.len() - 1);
        let next = (idx + 1).min(mono.len() - 1);
        let frac = (pos - idx as f64) as f32;
        let sample = mono[idx] + (mono[next] - mono[idx]) * frac;
        out.push((sample.clamp(-1.0, 1.0) * f32::from(i16::MAX)).round() as i16);
    }
    out
}

/// Encodes mono or multi-channel PCM16 samples as a standard 44-byte RIFF/WAVE byte buffer.
#[must_use]
pub fn encode_wav_pcm16(samples: &[i16], sample_rate: u32) -> Vec<u8> {
    let sr = sample_rate.max(1);
    let data_bytes = (samples.len() * 2) as u32;
    let riff_size = 36_u32.saturating_add(data_bytes);
    let byte_rate = sr.saturating_mul(2);
    let mut buf = Vec::with_capacity(44 + data_bytes as usize);

    buf.extend_from_slice(b"RIFF");
    buf.extend_from_slice(&riff_size.to_le_bytes());
    buf.extend_from_slice(b"WAVE");
    buf.extend_from_slice(b"fmt ");
    buf.extend_from_slice(&16_u32.to_le_bytes()); // PCM chunk size
    buf.extend_from_slice(&1_u16.to_le_bytes()); // PCM format
    buf.extend_from_slice(&1_u16.to_le_bytes()); // Mono
    buf.extend_from_slice(&sr.to_le_bytes());
    buf.extend_from_slice(&byte_rate.to_le_bytes());
    buf.extend_from_slice(&2_u16.to_le_bytes()); // Block align
    buf.extend_from_slice(&16_u16.to_le_bytes()); // Bits per sample
    buf.extend_from_slice(b"data");
    buf.extend_from_slice(&data_bytes.to_le_bytes());

    for &s in samples {
        buf.extend_from_slice(&s.to_le_bytes());
    }
    buf
}

/// Writes `samples` as a PCM16 WAV file to `path`.
pub fn write_wav_pcm16(path: &Path, samples: &[i16], sample_rate: u32) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let wav = encode_wav_pcm16(samples, sample_rate);
    let mut f = fs::File::create(path)?;
    f.write_all(&wav)?;
    f.flush()?;
    let _ = crate::sandbox::set_private_file_permissions(path);
    Ok(())
}

/// Segments 16kHz PCM16 audio into speech spans using 20ms frame energy + 240ms hangover VAD.
#[must_use]
pub fn detect_speech_spans(pcm_16k: &[i16], threshold_db: f32) -> Vec<SpeechSpan> {
    if pcm_16k.is_empty() {
        return Vec::new();
    }

    let mut spans = Vec::new();
    let mut active_start_ms: Option<u64> = None;
    let mut last_voice_end_ms = 0_u64;
    let mut active_peak_db = -120.0_f32;
    let mut silence_frames = 0_usize;

    for (frame_idx, chunk) in pcm_16k.chunks(VAD_FRAME_SAMPLES).enumerate() {
        let frame_start_ms = (frame_idx as u64) * 20;
        let frame_end_ms =
            frame_start_ms + ((chunk.len() as u64 * 1000) / u64::from(TARGET_SAMPLE_RATE)).max(1);

        let float_chunk: Vec<f32> = chunk
            .iter()
            .map(|&s| f32::from(s) / f32::from(i16::MAX))
            .collect();
        let (_, db) = compute_rms_and_db(&float_chunk);

        if db >= threshold_db {
            if active_start_ms.is_none() {
                active_start_ms = Some(frame_start_ms);
                active_peak_db = db;
            } else {
                active_peak_db = active_peak_db.max(db);
            }
            last_voice_end_ms = frame_end_ms;
            silence_frames = 0;
        } else if let Some(start) = active_start_ms {
            silence_frames += 1;
            if silence_frames >= VAD_HANGOVER_FRAMES {
                spans.push(SpeechSpan {
                    start_ms: start,
                    end_ms: last_voice_end_ms.max(start + 20),
                    peak_db: active_peak_db,
                });
                active_start_ms = None;
                silence_frames = 0;
                active_peak_db = -120.0;
            }
        }
    }

    if let Some(start) = active_start_ms {
        spans.push(SpeechSpan {
            start_ms: start,
            end_ms: last_voice_end_ms.max(start + 20),
            peak_db: active_peak_db,
        });
    }

    spans
}

struct SharedMicState {
    metrics: LiveVoiceMetrics,
    #[cfg(feature = "voice")]
    waveform: VecDeque<f32>,
    #[cfg(feature = "voice")]
    hangover_ticks: usize,
}

#[cfg(feature = "voice")]
impl SharedMicState {
    fn new(device_name: String) -> Self {
        let mut waveform = VecDeque::with_capacity(WAVEFORM_BARS);
        for _ in 0..WAVEFORM_BARS {
            waveform.push_back(0.0);
        }
        Self {
            metrics: LiveVoiceMetrics {
                is_recording: true,
                elapsed_ms: 0,
                current_rms: 0.0,
                current_db: -120.0,
                peak_db: -120.0,
                is_speaking: false,
                waveform_bars: vec![0.0; WAVEFORM_BARS],
                device_name,
                speech_span_count: 0,
            },
            waveform,
            hangover_ticks: 0,
        }
    }

    fn push_chunk(&mut self, interleaved: &[f32], threshold_db: f32, elapsed_ms: u64) {
        let (rms, db) = compute_rms_and_db(interleaved);
        self.metrics.elapsed_ms = elapsed_ms;
        self.metrics.current_rms = rms;
        self.metrics.current_db = db;
        if db > self.metrics.peak_db {
            self.metrics.peak_db = db;
        }
        let was_speaking = self.metrics.is_speaking;
        if db >= threshold_db {
            self.metrics.is_speaking = true;
            self.hangover_ticks = 6;
            if !was_speaking {
                self.metrics.speech_span_count += 1;
            }
        } else if self.hangover_ticks > 0 {
            self.hangover_ticks -= 1;
        } else {
            self.metrics.is_speaking = false;
        }

        // Normalize -60..0 dBFS to 0.05..=1.0 for crisp live UI bars.
        let level = ((db + 60.0) / 52.0).clamp(0.04, 1.0);
        if self.waveform.len() >= WAVEFORM_BARS {
            self.waveform.pop_front();
        }
        self.waveform.push_back(level);
        self.metrics.waveform_bars = self.waveform.iter().copied().collect();
    }
}

/// Thread-safe (`Send + Sync`) live microphone audio capture handle.
///
/// Captures raw audio via `cpal` on a dedicated background worker thread, streams live RMS/dBFS
/// waveform metrics to the UI, and resamples to 16kHz mono PCM16 WAV on stop.
pub struct VoiceRecorder {
    stop_flag: Arc<AtomicBool>,
    shared: Arc<Mutex<SharedMicState>>,
    worker: Option<JoinHandle<Result<VoiceCaptureResult>>>,
}

impl std::fmt::Debug for VoiceRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceRecorder")
            .field("is_stopping", &self.stop_flag.load(Ordering::Relaxed))
            .finish()
    }
}

impl VoiceRecorder {
    /// Starts capturing from the default system input device into `out_wav`.
    #[cfg(feature = "voice")]
    pub fn start(out_wav: PathBuf, vad_threshold_db: f32) -> Result<Self> {
        use cpal::SampleFormat;
        use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};

        let host = cpal::default_host();
        let device = host
            .default_input_device()
            .ok_or_else(|| Error::Voice("no default microphone input device found".into()))?;
        let device_name = device
            .name()
            .unwrap_or_else(|_| "Default Microphone".to_owned());
        let supported = device
            .default_input_config()
            .map_err(|e| Error::Voice(format!("failed to read mic config: {e}")))?;
        let stream_config: cpal::StreamConfig = supported.clone().into();
        let sample_format = supported.sample_format();
        let src_rate = stream_config.sample_rate.0;
        let channels = stream_config.channels;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(Mutex::new(SharedMicState::new(device_name.clone())));
        let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);

        let stop_worker = Arc::clone(&stop_flag);
        let shared_worker = Arc::clone(&shared);

        let worker = thread::Builder::new()
            .name("wingwalk-voice-rec".into())
            .spawn(move || -> Result<VoiceCaptureResult> {
                let raw_samples = Arc::new(Mutex::new(Vec::<f32>::with_capacity(
                    src_rate as usize * usize::from(channels.max(1)) * 15,
                )));
                let started_at = Instant::now();

                let raw_cb = Arc::clone(&raw_samples);
                let shared_cb = Arc::clone(&shared_worker);
                let err_msg = Arc::new(Mutex::new(None::<String>));
                let err_cb = Arc::clone(&err_msg);

                let stream_res = match sample_format {
                    SampleFormat::F32 => device.build_input_stream(
                        &stream_config,
                        move |data: &[f32], _| {
                            if let Ok(mut buf) = raw_cb.lock() {
                                buf.extend_from_slice(data);
                            }
                            if let Ok(mut st) = shared_cb.lock() {
                                st.push_chunk(
                                    data,
                                    vad_threshold_db,
                                    started_at.elapsed().as_millis() as u64,
                                );
                            }
                        },
                        move |err| {
                            if let Ok(mut e) = err_cb.lock() {
                                *e = Some(err.to_string());
                            }
                        },
                        None,
                    ),
                    SampleFormat::I16 => device.build_input_stream(
                        &stream_config,
                        move |data: &[i16], _| {
                            let converted: Vec<f32> = data
                                .iter()
                                .map(|&s| f32::from(s) / f32::from(i16::MAX))
                                .collect();
                            if let Ok(mut buf) = raw_cb.lock() {
                                buf.extend_from_slice(&converted);
                            }
                            if let Ok(mut st) = shared_cb.lock() {
                                st.push_chunk(
                                    &converted,
                                    vad_threshold_db,
                                    started_at.elapsed().as_millis() as u64,
                                );
                            }
                        },
                        move |err| {
                            if let Ok(mut e) = err_cb.lock() {
                                *e = Some(err.to_string());
                            }
                        },
                        None,
                    ),
                    SampleFormat::U16 => device.build_input_stream(
                        &stream_config,
                        move |data: &[u16], _| {
                            let converted: Vec<f32> = data
                                .iter()
                                .map(|&s| (f32::from(s) - 32768.0) / 32768.0)
                                .collect();
                            if let Ok(mut buf) = raw_cb.lock() {
                                buf.extend_from_slice(&converted);
                            }
                            if let Ok(mut st) = shared_cb.lock() {
                                st.push_chunk(
                                    &converted,
                                    vad_threshold_db,
                                    started_at.elapsed().as_millis() as u64,
                                );
                            }
                        },
                        move |err| {
                            if let Ok(mut e) = err_cb.lock() {
                                *e = Some(err.to_string());
                            }
                        },
                        None,
                    ),
                    other => {
                        let _ = init_tx.send(Err(Error::Voice(format!(
                            "unsupported mic sample format: {other:?}"
                        ))));
                        return Err(Error::Voice("unsupported sample format".into()));
                    }
                };

                let stream = match stream_res {
                    Ok(s) => s,
                    Err(e) => {
                        let msg = format!("failed to open mic input stream: {e}");
                        let _ = init_tx.send(Err(Error::Voice(msg.clone())));
                        return Err(Error::Voice(msg));
                    }
                };

                if let Err(e) = stream.play() {
                    let msg = format!("failed to start mic stream: {e}");
                    let _ = init_tx.send(Err(Error::Voice(msg.clone())));
                    return Err(Error::Voice(msg));
                }

                let _ = init_tx.send(Ok(()));

                while !stop_worker.load(Ordering::Relaxed) {
                    if let Ok(mut st) = shared_worker.lock() {
                        st.metrics.elapsed_ms = started_at.elapsed().as_millis() as u64;
                    }
                    thread::sleep(Duration::from_millis(25));
                }

                drop(stream);
                if let Ok(mut st) = shared_worker.lock() {
                    st.metrics.is_recording = false;
                }

                if let Ok(guard) = err_msg.lock()
                    && let Some(ref e) = *guard
                {
                    return Err(Error::Voice(format!("audio stream error: {e}")));
                }

                let captured = raw_samples.lock().map(|g| g.clone()).unwrap_or_default();
                let (_, peak_db) = compute_rms_and_db(&captured);
                let pcm_16k = resample_mono_to_16k(&captured, src_rate, channels);
                write_wav_pcm16(&out_wav, &pcm_16k, TARGET_SAMPLE_RATE)?;
                let speech_spans = detect_speech_spans(&pcm_16k, vad_threshold_db);
                let duration_ms = (pcm_16k.len() as u64 * 1000) / u64::from(TARGET_SAMPLE_RATE);

                Ok(VoiceCaptureResult {
                    wav_path: out_wav,
                    duration_ms: duration_ms.max(started_at.elapsed().as_millis() as u64),
                    sample_rate: TARGET_SAMPLE_RATE,
                    sample_count: pcm_16k.len(),
                    peak_db,
                    speech_spans,
                    device_name,
                })
            })
            .map_err(|e| Error::Voice(format!("failed to spawn audio worker: {e}")))?;

        match init_rx.recv_timeout(Duration::from_secs(4)) {
            Ok(Ok(())) => Ok(Self {
                stop_flag,
                shared,
                worker: Some(worker),
            }),
            Ok(Err(e)) => {
                stop_flag.store(true, Ordering::Relaxed);
                let _ = worker.join();
                Err(e)
            }
            Err(_) => {
                stop_flag.store(true, Ordering::Relaxed);
                let _ = worker.join();
                Err(Error::Voice(
                    "timed out initializing microphone input".into(),
                ))
            }
        }
    }

    #[cfg(not(feature = "voice"))]
    pub fn start(_out_wav: PathBuf, _vad_threshold_db: f32) -> Result<Self> {
        Err(Error::Voice(
            "wingwalk was compiled without the `voice` feature".into(),
        ))
    }

    /// Returns a live snapshot of RMS/dBFS levels, waveform bars, and speech activity.
    #[must_use]
    pub fn metrics(&self) -> LiveVoiceMetrics {
        self.shared
            .lock()
            .map(|s| s.metrics.clone())
            .unwrap_or_default()
    }

    /// Stops recording, writes the 16kHz mono WAV file, and returns [`VoiceCaptureResult`].
    pub fn stop(mut self) -> Result<VoiceCaptureResult> {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.worker.take() {
            handle
                .join()
                .map_err(|_| Error::Voice("audio worker thread panicked".into()))?
        } else {
            Err(Error::Voice("recorder already stopped".into()))
        }
    }
}

impl Drop for VoiceRecorder {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// Parses structured JSON (`{text, segments}` or `[{startMs,endMs,text}]`), SRT, or plain text
/// emitted by any STT engine into [`VoiceTranscriptResult`].
#[must_use]
pub fn parse_stt_output(raw: &str, engine: &str) -> VoiceTranscriptResult {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return VoiceTranscriptResult {
            full_text: String::new(),
            segments: Vec::new(),
            engine: engine.to_owned(),
            warning: None,
        };
    }

    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        if let Some(res) = parse_stt_json(&val, engine) {
            return res;
        }
    }

    // Try last JSON line if stdout included diagnostic lines before JSON.
    for line in trimmed.lines().rev() {
        let l = line.trim();
        if (l.starts_with('{') || l.starts_with('['))
            && let Ok(val) = serde_json::from_str::<Value>(l)
            && let Some(res) = parse_stt_json(&val, engine)
        {
            return res;
        }
    }

    // Check for SRT subtitle blocks.
    let srt_segments = parse_srt_segments(trimmed);
    if !srt_segments.is_empty() {
        let full_text = srt_segments
            .iter()
            .map(|s| s.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        return VoiceTranscriptResult {
            full_text,
            segments: srt_segments,
            engine: engine.to_owned(),
            warning: None,
        };
    }

    VoiceTranscriptResult {
        full_text: trimmed.to_owned(),
        segments: vec![VoiceSegment {
            start_ms: 0,
            end_ms: 0,
            text: trimmed.to_owned(),
            confidence: None,
            is_final: true,
        }],
        engine: engine.to_owned(),
        warning: None,
    }
}

fn parse_stt_json(val: &Value, engine: &str) -> Option<VoiceTranscriptResult> {
    if let Some(arr) = val.as_array() {
        let segments = parse_segment_array(arr);
        if !segments.is_empty() {
            let full_text = segments
                .iter()
                .map(|s| s.text.as_str())
                .collect::<Vec<_>>()
                .join(" ");
            return Some(VoiceTranscriptResult {
                full_text,
                segments,
                engine: engine.to_owned(),
                warning: None,
            });
        }
        return None;
    }

    let obj = val.as_object()?;
    let warning = obj
        .get("warning")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let mut segments = obj
        .get("segments")
        .and_then(Value::as_array)
        .map(|a| parse_segment_array(a))
        .unwrap_or_default();

    // whisper.cpp JSON format uses `transcription: [{offsets: {from, to}, text}]`
    if segments.is_empty()
        && let Some(trans) = obj.get("transcription").and_then(Value::as_array)
    {
        for item in trans {
            let text = item
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_owned();
            if text.is_empty() {
                continue;
            }
            let start_ms = item
                .get("offsets")
                .and_then(|o| o.get("from"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let end_ms = item
                .get("offsets")
                .and_then(|o| o.get("to"))
                .and_then(Value::as_u64)
                .unwrap_or(start_ms);
            segments.push(VoiceSegment {
                start_ms,
                end_ms,
                text,
                confidence: None,
                is_final: true,
            });
        }
    }

    let full_text = obj
        .get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            segments
                .iter()
                .map(|s| s.text.as_str())
                .collect::<Vec<_>>()
                .join(" ")
        });

    if full_text.is_empty() && segments.is_empty() && warning.is_none() {
        return None;
    }

    Some(VoiceTranscriptResult {
        full_text,
        segments,
        engine: engine.to_owned(),
        warning,
    })
}

fn parse_segment_array(arr: &[Value]) -> Vec<VoiceSegment> {
    let mut out = Vec::new();
    for item in arr {
        let Some(text) = item.get("text").and_then(Value::as_str) else {
            continue;
        };
        let cleaned = text.trim();
        if cleaned.is_empty() {
            continue;
        }
        let start_ms = item
            .get("startMs")
            .or_else(|| item.get("start_ms"))
            .and_then(Value::as_u64)
            .or_else(|| {
                item.get("start")
                    .and_then(Value::as_f64)
                    .map(|s| (s.max(0.0) * 1000.0).round() as u64)
            })
            .unwrap_or(0);
        let end_ms = item
            .get("endMs")
            .or_else(|| item.get("end_ms"))
            .and_then(Value::as_u64)
            .or_else(|| {
                item.get("end")
                    .and_then(Value::as_f64)
                    .map(|s| (s.max(0.0) * 1000.0).round() as u64)
            })
            .unwrap_or(start_ms);
        let confidence = item
            .get("confidence")
            .and_then(Value::as_f64)
            .map(|c| c as f32);
        let is_final = item.get("isFinal").and_then(Value::as_bool).unwrap_or(true);
        out.push(VoiceSegment {
            start_ms,
            end_ms: end_ms.max(start_ms),
            text: cleaned.to_owned(),
            confidence,
            is_final,
        });
    }
    out
}

fn parse_srt_segments(raw: &str) -> Vec<VoiceSegment> {
    let mut out = Vec::new();
    let lines: Vec<&str> = raw.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if let Some((left, right)) = line.split_once("-->")
            && let (Some(start_ms), Some(end_ms)) = (parse_srt_ts(left), parse_srt_ts(right))
        {
            i += 1;
            let mut text_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().is_empty() {
                text_lines.push(lines[i].trim());
                i += 1;
            }
            let text = text_lines.join(" ");
            if !text.is_empty() {
                out.push(VoiceSegment {
                    start_ms,
                    end_ms: end_ms.max(start_ms),
                    text,
                    confidence: None,
                    is_final: true,
                });
            }
            continue;
        }
        i += 1;
    }
    out
}

fn parse_srt_ts(ts: &str) -> Option<u64> {
    let cleaned = ts.trim().replace(',', ".");
    let parts: Vec<&str> = cleaned.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let hours: u64 = parts[0].parse().ok()?;
    let mins: u64 = parts[1].parse().ok()?;
    let (secs_str, ms_str) = parts[2].split_once('.').unwrap_or((parts[2], "0"));
    let secs: u64 = secs_str.parse().ok()?;
    let ms_padded = format!("{ms_str:0<3}");
    let ms: u64 = ms_padded[..3].parse().ok()?;
    Some(((hours * 3600 + mins * 60 + secs) * 1000) + ms)
}

/// Runs local offline speech-to-text on `wav_path` using:
/// 1. Custom `cfg.stt_cmd` (substituting `{wav}`)
/// 2. Local Whisper CLIs (`whisper-cli`, `whisper-cpp`, `mlx_whisper`, `whisper`)
/// 3. Native macOS on-device `SFSpeechRecognizer` helper (`swiftc` + signed bundle)
///
/// Never panics or aborts; returns empty `full_text` with a helpful `warning` if no backend succeeded.
#[must_use]
pub fn transcribe_wav(wav_path: &Path, cfg: &VoiceConfig) -> VoiceTranscriptResult {
    if !wav_path.is_file() {
        return VoiceTranscriptResult {
            full_text: String::new(),
            segments: Vec::new(),
            engine: "none".to_owned(),
            warning: Some(format!("audio file missing: {}", wav_path.display())),
        };
    }

    if let Some(ref tpl) = cfg.stt_cmd
        && let Some((prog, args)) = tpl.split_first()
    {
        let wav_str = wav_path.to_string_lossy().into_owned();
        let resolved_args: Vec<String> =
            args.iter().map(|a| a.replace("{wav}", &wav_str)).collect();
        match run_command_with_timeout(Path::new(prog), &resolved_args, Duration::from_secs(30)) {
            Ok(stdout) => {
                let mut res = parse_stt_output(&stdout, "custom-stt");
                if res.full_text.is_empty() && res.warning.is_none() {
                    res.warning = Some("custom STT command returned empty transcript".to_owned());
                }
                return res;
            }
            Err(e) => {
                return VoiceTranscriptResult {
                    full_text: String::new(),
                    segments: Vec::new(),
                    engine: "custom-stt".to_owned(),
                    warning: Some(format!("custom STT failed: {e}")),
                };
            }
        }
    }

    // Try installed Whisper CLI variants if present on PATH.
    for bin_name in ["whisper-cli", "whisper-cpp", "mlx_whisper", "whisper"] {
        if let Some(bin) = find_binary(bin_name)
            && let Some(res) = try_whisper_cli(bin_name, &bin, wav_path, &cfg.locale)
        {
            return res;
        }
    }

    // Try macOS native on-device SFSpeechRecognizer helper.
    #[cfg(target_os = "macos")]
    {
        match transcribe_macos_speech(wav_path, &cfg.locale) {
            Ok(res) => res,
            Err(err) => VoiceTranscriptResult {
                full_text: String::new(),
                segments: Vec::new(),
                engine: "macos-speech".to_owned(),
                warning: Some(format!(
                    "{err}. Audio saved at {} — you can still type or edit your note below.",
                    wav_path.display()
                )),
            },
        }
    }

    #[cfg(not(target_os = "macos"))]
    VoiceTranscriptResult {
        full_text: String::new(),
        segments: Vec::new(),
        engine: "none".to_owned(),
        warning: Some(
            "No local STT engine found (install whisper-cli / mlx_whisper or set [voice].stt_cmd)."
                .to_owned(),
        ),
    }
}

fn try_whisper_cli(
    name: &str,
    bin: &Path,
    wav_path: &Path,
    locale: &str,
) -> Option<VoiceTranscriptResult> {
    let out_dir = std::env::temp_dir().join(format!("wingwalk-stt-out-{}", std::process::id()));
    let _ = fs::create_dir_all(&out_dir);
    let stem = wav_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("audio");
    let lang = locale.split(['-', '_']).next().unwrap_or("en");

    let args: Vec<String> = match name {
        "mlx_whisper" | "whisper" => vec![
            wav_path.to_string_lossy().into_owned(),
            "--language".into(),
            lang.into(),
            "--output_format".into(),
            "json".into(),
            "--output_dir".into(),
            out_dir.to_string_lossy().into_owned(),
        ],
        _ => vec![
            "-f".into(),
            wav_path.to_string_lossy().into_owned(),
            "-l".into(),
            lang.into(),
            "--output-json".into(),
            "-of".into(),
            out_dir.join(stem).to_string_lossy().into_owned(),
        ],
    };

    let stdout = run_command_with_timeout(bin, &args, Duration::from_secs(45)).ok()?;
    let json_path = out_dir.join(format!("{stem}.json"));
    let body = fs::read_to_string(&json_path).unwrap_or(stdout);
    let _ = fs::remove_dir_all(&out_dir);
    let res = parse_stt_output(&body, name);
    if res.full_text.is_empty() && res.segments.is_empty() {
        None
    } else {
        Some(res)
    }
}

fn run_command_with_timeout(bin: &Path, args: &[String], timeout: Duration) -> Result<String> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    cmd.env_clear();
    for key in [
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TMPDIR",
        "TERM",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
    ] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    let mut path_parts = vec!["/opt/homebrew/bin".to_owned(), "/usr/local/bin".to_owned()];
    if let Some(home) = home_dir() {
        path_parts.push(home.join(".local/bin").to_string_lossy().into_owned());
    }
    if let Ok(existing) = std::env::var("PATH") {
        for seg in existing.split(':') {
            if !seg.is_empty() && !path_parts.iter().any(|p| p == seg) {
                path_parts.push(seg.to_owned());
            }
        }
    }
    cmd.env("PATH", path_parts.join(":"));
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| Error::Voice(format!("failed to spawn {}: {e}", bin.display())))?;
    let started = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let out = child.wait_with_output()?;
            if !status.success() {
                return Err(Error::CommandFailed {
                    cmd: bin.display().to_string(),
                    code: status.code().unwrap_or(-1),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                });
            }
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        if started.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::Timeout(timeout.as_secs()));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[cfg(target_os = "macos")]
const MACOS_STT_SWIFT_SRC: &str = r#"
import Foundation
import Speech

struct OutSegment: Codable {
    let startMs: UInt64
    let endMs: UInt64
    let text: String
    let confidence: Float?
    let isFinal: Bool
}

struct OutPayload: Codable {
    let text: String
    let segments: [OutSegment]
    let warning: String?
}

func emit(_ payload: OutPayload) -> Never {
    let enc = JSONEncoder()
    if let data = try? enc.encode(payload), let s = String(data: data, encoding: .utf8) {
        print(s)
    } else {
        print("{\"text\":\"\",\"segments\":[],\"warning\":\"encode error\"}")
    }
    exit(0)
}

let args = CommandLine.arguments
guard args.count >= 2 else {
    emit(OutPayload(text: "", segments: [], warning: "usage: wingwalk-stt <wav> [locale]"))
}
let wavURL = URL(fileURLWithPath: args[1])
let localeId = args.count >= 3 ? args[2] : "en-US"

let authGroup = DispatchGroup()
authGroup.enter()
var authStatus = SFSpeechRecognizer.authorizationStatus()
if authStatus == .notDetermined {
    SFSpeechRecognizer.requestAuthorization { st in
        authStatus = st
        authGroup.leave()
    }
    _ = authGroup.wait(timeout: .now() + 12)
} else {
    authGroup.leave()
}

guard authStatus == .authorized else {
    emit(OutPayload(
        text: "",
        segments: [],
        warning: "macOS Speech Recognition permission not granted (System Settings -> Privacy & Security -> Speech Recognition)"
    ))
}

guard let recognizer = SFSpeechRecognizer(locale: Locale(identifier: localeId)) ?? SFSpeechRecognizer() else {
    emit(OutPayload(text: "", segments: [], warning: "SFSpeechRecognizer unavailable for locale \(localeId)"))
}
guard recognizer.isAvailable else {
    emit(OutPayload(text: "", segments: [], warning: "SFSpeechRecognizer currently unavailable"))
}

let req = SFSpeechURLRecognitionRequest(url: wavURL)
if recognizer.supportsOnDeviceRecognition {
    req.requiresOnDeviceRecognition = true
}
req.shouldReportPartialResults = false
req.addsPunctuation = true

let doneGroup = DispatchGroup()
doneGroup.enter()
var finalResult: SFSpeechRecognitionResult?
var recError: Error?

let task = recognizer.recognitionTask(with: req) { res, err in
    if let r = res, r.isFinal {
        finalResult = r
        doneGroup.leave()
    } else if let e = err {
        recError = e
        doneGroup.leave()
    }
}

if doneGroup.wait(timeout: .now() + 18) == .timedOut {
    task.cancel()
    emit(OutPayload(text: "", segments: [], warning: "macOS speech recognition timed out"))
}

if let res = finalResult {
    let t = res.bestTranscription
    var outSegs: [OutSegment] = []
    var curWords: [String] = []
    var curStartMs: UInt64 = 0
    var curEndMs: UInt64 = 0
    var curConfSum: Float = 0
    var curConfCount: Int = 0

    for seg in t.segments {
        let sMs = UInt64(max(0.0, seg.timestamp * 1000.0).rounded())
        let eMs = UInt64(max(0.0, (seg.timestamp + seg.duration) * 1000.0).rounded())
        if curWords.isEmpty {
            curStartMs = sMs
        } else if sMs > curEndMs + 650 || curWords.count >= 14 {
            let avgConf: Float? = curConfCount > 0 ? (curConfSum / Float(curConfCount)) : nil
            outSegs.append(OutSegment(
                startMs: curStartMs,
                endMs: max(curEndMs, curStartMs),
                text: curWords.joined(separator: " "),
                confidence: avgConf,
                isFinal: true
            ))
            curWords.removeAll(keepingCapacity: true)
            curStartMs = sMs
            curConfSum = 0
            curConfCount = 0
        }
        curWords.append(seg.substring)
        curEndMs = max(eMs, sMs)
        if seg.confidence > 0 {
            curConfSum += seg.confidence
            curConfCount += 1
        }
    }
    if !curWords.isEmpty {
        let avgConf: Float? = curConfCount > 0 ? (curConfSum / Float(curConfCount)) : nil
        outSegs.append(OutSegment(
            startMs: curStartMs,
            endMs: max(curEndMs, curStartMs),
            text: curWords.joined(separator: " "),
            confidence: avgConf,
            isFinal: true
        ))
    }
    emit(OutPayload(text: t.formattedString, segments: outSegs, warning: nil))
} else {
    let msg = recError?.localizedDescription ?? "no speech recognized"
    emit(OutPayload(text: "", segments: [], warning: msg))
}
"#;

#[cfg(target_os = "macos")]
const MACOS_STT_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>dev.wingwalk.stt-helper</string>
    <key>CFBundleName</key>
    <string>wingwalk-stt</string>
    <key>NSSpeechRecognitionUsageDescription</key>
    <string>Wingwalk uses on-device Speech Recognition to transcribe your debugging explanation.</string>
</dict>
</plist>
"#;

#[cfg(target_os = "macos")]
fn ensure_macos_stt_binary() -> Result<PathBuf> {
    let cache_dir = home_dir()
        .map(|h| h.join(".cache/wingwalk"))
        .unwrap_or_else(|| std::env::temp_dir().join("wingwalk-stt-cache"));
    fs::create_dir_all(&cache_dir)?;

    let bin_path = cache_dir.join("wingwalk-stt-v1");
    if bin_path.is_file() {
        return Ok(bin_path);
    }

    let swiftc = Path::new("/usr/bin/swiftc");
    if !swiftc.is_file() {
        return Err(Error::Voice(
            "missing /usr/bin/swiftc for macOS Speech".into(),
        ));
    }

    let src_path = cache_dir.join("wingwalk_stt_v1.swift");
    let plist_path = cache_dir.join("wingwalk_stt_Info.plist");
    fs::write(&src_path, MACOS_STT_SWIFT_SRC)?;
    fs::write(&plist_path, MACOS_STT_PLIST)?;

    let compile_out = Command::new(swiftc)
        .arg("-O")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .args([
            "-Xlinker",
            "-sectcreate",
            "-Xlinker",
            "__TEXT",
            "-Xlinker",
            "__info_plist",
            "-Xlinker",
        ])
        .arg(&plist_path)
        .stdin(Stdio::null())
        .output()?;

    if !compile_out.status.success() {
        return Err(Error::CommandFailed {
            cmd: "swiftc".into(),
            code: compile_out.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&compile_out.stderr).into_owned(),
        });
    }

    let codesign = Path::new("/usr/bin/codesign");
    if codesign.is_file() {
        let sign_out = Command::new(codesign)
            .args(["--force", "--sign", "-"])
            .arg(&bin_path)
            .stdin(Stdio::null())
            .output()?;
        if !sign_out.status.success() {
            return Err(Error::SignOrInstall(
                String::from_utf8_lossy(&sign_out.stderr).into_owned(),
            ));
        }
    }

    Ok(bin_path)
}

#[cfg(target_os = "macos")]
fn transcribe_macos_speech(wav_path: &Path, locale: &str) -> Result<VoiceTranscriptResult> {
    let bin = ensure_macos_stt_binary()?;
    let args = vec![wav_path.to_string_lossy().into_owned(), locale.to_owned()];
    let stdout = run_command_with_timeout(&bin, &args, Duration::from_secs(24))?;
    Ok(parse_stt_output(&stdout, "macos-speech"))
}
