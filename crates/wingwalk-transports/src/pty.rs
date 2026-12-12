#![forbid(unsafe_code)]

//! Bounded incremental VT/ANSI terminal stream state machine (`<= 16 MiB` hard scrollback ceiling).
//!
//! Unlike legacy `terminal_stream.rs` (which blocked on `\n` via `read_until`), [`VtTerminalBuffer`]
//! ingests raw byte chunks immediately, renders prompts without trailing newlines, persists SGR
//! color/bold/dim state across lines, handles `\r` overwrites and CSI/OSC sequences, and enforces
//! strict per-line and total byte bounds.

use std::collections::VecDeque;

/// Maximum buffered terminal lines.
pub const MAX_TERMINAL_LINES: usize = 4_000;
/// Maximum byte length of a single terminal line before truncation.
pub const MAX_TERMINAL_LINE_BYTES: usize = 4_096;
/// Hard total memory ceiling across all scrollback lines (16 MiB).
pub const MAX_TERMINAL_SCROLLBACK_BYTES: usize = 16 * 1024 * 1024;
/// Maximum bytes consumed inside an unterminated CSI sequence before bailing back to Ground.
const MAX_CSI_SEQ_BYTES: usize = 256;
/// Maximum bytes consumed inside an unterminated OSC sequence before bailing back to Ground.
const MAX_OSC_SEQ_BYTES: usize = 4_096;

/// Styled span inside a terminal line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VtSpan {
    pub text: String,
    pub rgb: Option<[u8; 3]>,
    pub bold: bool,
    pub dim: bool,
}

/// One parsed line in [`VtTerminalBuffer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VtLine {
    pub seq: u64,
    pub spans: Vec<VtSpan>,
    pub plain: String,
    pub is_stderr: bool,
}

impl VtLine {
    fn approx_bytes(&self) -> usize {
        self.plain.len() + self.spans.iter().map(|s| s.text.len() + 24).sum::<usize>() + 64
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum ParserMode {
    #[default]
    Ground,
    Escape,
    Csi,
    Osc,
    OscEsc,
}

/// Incremental bounded VT/ANSI byte-stream terminal buffer.
pub struct VtTerminalBuffer {
    lines: VecDeque<VtLine>,
    total_bytes: usize,
    next_seq: u64,
    mode: ParserMode,
    param_buf: String,
    seq_bytes_seen: usize,
    // Persistent SGR state across lines
    cur_rgb: Option<[u8; 3]>,
    cur_bold: bool,
    cur_dim: bool,
    // Active line under construction (flushed visibly even without trailing `\n`!)
    active_spans: Vec<VtSpan>,
    active_plain: String,
    active_text: String,
    active_is_stderr: bool,
    pending_cr: bool,
    utf8_pending: Vec<u8>,
}

impl Default for VtTerminalBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl VtTerminalBuffer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            lines: VecDeque::with_capacity(256),
            total_bytes: 0,
            next_seq: 0,
            mode: ParserMode::Ground,
            param_buf: String::with_capacity(32),
            seq_bytes_seen: 0,
            cur_rgb: None,
            cur_bold: false,
            cur_dim: false,
            active_spans: Vec::new(),
            active_plain: String::new(),
            active_text: String::new(),
            active_is_stderr: false,
            pending_cr: false,
            utf8_pending: Vec::with_capacity(4),
        }
    }

    /// Feeds raw bytes from a PTY/SSH stream immediately (no `\n` required!).
    pub fn push_bytes(&mut self, bytes: &[u8], is_stderr: bool) {
        self.active_is_stderr = is_stderr;
        for &b in bytes {
            self.process_byte(b);
        }
    }

    /// Approximate heap bytes currently occupied by scrollback + active line.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
            + self.active_plain.len()
            + self.active_text.len()
            + self
                .active_spans
                .iter()
                .map(|s| s.text.len() + 24)
                .sum::<usize>()
    }

    /// Number of finalized lines in scrollback.
    #[must_use]
    pub fn finalized_line_count(&self) -> usize {
        self.lines.len()
    }

    /// Returns the currently active (unterminated) line plain text — e.g., an interactive shell
    /// prompt like `$ ` — so UI renders prompts immediately without waiting for `\n`.
    #[must_use]
    pub fn active_line_plain(&self) -> &str {
        &self.active_plain
    }

    /// Returns trailing `n` lines (including active unterminated line if non-empty) as plain text.
    #[must_use]
    pub fn tail_plain(&self, n: usize) -> String {
        let mut out: Vec<&str> = Vec::with_capacity(n.min(self.lines.len() + 1));
        let take_finalized = if !self.active_plain.is_empty() {
            n.saturating_sub(1)
        } else {
            n
        };
        let skip = self.lines.len().saturating_sub(take_finalized);
        for line in self.lines.iter().skip(skip) {
            out.push(line.plain.as_str());
        }
        if !self.active_plain.is_empty() && n > 0 {
            out.push(self.active_plain.as_str());
        }
        out.join("\n")
    }

    fn process_byte(&mut self, b: u8) {
        match self.mode {
            ParserMode::Ground => {
                if !self.utf8_pending.is_empty() {
                    if (b & 0xC0) == 0x80 && self.utf8_pending.len() < 4 {
                        self.utf8_pending.push(b);
                        if let Ok(s) = std::str::from_utf8(&self.utf8_pending) {
                            let ch_str = s.to_owned();
                            self.utf8_pending.clear();
                            for ch in ch_str.chars() {
                                self.push_visible_char(ch);
                            }
                        }
                        return;
                    }
                    self.utf8_pending.clear();
                }
                match b {
                    0x1B => {
                        self.mode = ParserMode::Escape;
                    }
                    b'\n' => {
                        // Ignore a deferred `\r` immediately preceding `\n` (standard PTY/SSH CRLF).
                        self.pending_cr = false;
                        self.commit_active_line();
                    }
                    b'\r' => {
                        // Defer clearing the active line until a subsequent visible byte arrives,
                        // so CRLF (`\r\n`) preserves the line while spinner overwrites (`foo\rbar`)
                        // still replace the active line cleanly.
                        self.pending_cr = true;
                    }
                    b'\t' => {
                        for _ in 0..4 {
                            self.push_visible_char(' ');
                        }
                    }
                    0x20..=0x7E => self.push_visible_char(b as char),
                    0xC2..=0xF4 => {
                        self.utf8_pending.clear();
                        self.utf8_pending.push(b);
                    }
                    _ => {}
                }
            }
            ParserMode::Escape => match b {
                b'[' => {
                    self.param_buf.clear();
                    self.seq_bytes_seen = 0;
                    self.mode = ParserMode::Csi;
                }
                b']' => {
                    self.param_buf.clear();
                    self.seq_bytes_seen = 0;
                    self.mode = ParserMode::Osc;
                }
                _ => {
                    self.mode = ParserMode::Ground;
                }
            },
            ParserMode::Csi => {
                self.seq_bytes_seen = self.seq_bytes_seen.saturating_add(1);
                if (0x40..=0x7E).contains(&b) {
                    if b == b'm' {
                        self.flush_active_span();
                        let params = std::mem::take(&mut self.param_buf);
                        apply_sgr(
                            &params,
                            &mut self.cur_rgb,
                            &mut self.cur_bold,
                            &mut self.cur_dim,
                        );
                    } else if b == b'J' && self.param_buf == "2" {
                        // CSI 2J clear screen
                        self.lines.clear();
                        self.total_bytes = 0;
                        self.active_spans.clear();
                        self.active_plain.clear();
                        self.active_text.clear();
                        self.pending_cr = false;
                    }
                    self.param_buf.clear();
                    self.seq_bytes_seen = 0;
                    self.mode = ParserMode::Ground;
                } else if self.seq_bytes_seen >= MAX_CSI_SEQ_BYTES {
                    // Fail-safe bailout: never wedge permanently on unterminated CSI.
                    self.param_buf.clear();
                    self.seq_bytes_seen = 0;
                    self.mode = ParserMode::Ground;
                } else if self.param_buf.len() < 64 {
                    self.param_buf.push(b as char);
                }
            }
            ParserMode::Osc => {
                self.seq_bytes_seen = self.seq_bytes_seen.saturating_add(1);
                if b == 0x07 {
                    self.seq_bytes_seen = 0;
                    self.mode = ParserMode::Ground;
                } else if b == 0x1B {
                    self.mode = ParserMode::OscEsc;
                } else if self.seq_bytes_seen >= MAX_OSC_SEQ_BYTES {
                    // Fail-safe bailout: never wedge permanently on unterminated OSC.
                    self.seq_bytes_seen = 0;
                    self.mode = ParserMode::Ground;
                }
            }
            ParserMode::OscEsc => {
                self.seq_bytes_seen = 0;
                self.mode = ParserMode::Ground;
            }
        }
    }

    fn push_visible_char(&mut self, ch: char) {
        if self.pending_cr {
            self.pending_cr = false;
            self.active_spans.clear();
            self.active_plain.clear();
            self.active_text.clear();
        }
        if self.active_plain.len() + ch.len_utf8() > MAX_TERMINAL_LINE_BYTES {
            return;
        }
        self.active_text.push(ch);
        self.active_plain.push(ch);
    }

    fn flush_active_span(&mut self) {
        if !self.active_text.is_empty() {
            self.active_spans.push(VtSpan {
                text: std::mem::take(&mut self.active_text),
                rgb: self.cur_rgb,
                bold: self.cur_bold,
                dim: self.cur_dim,
            });
        }
    }

    fn commit_active_line(&mut self) {
        self.flush_active_span();
        self.next_seq = self.next_seq.saturating_add(1);
        let line = VtLine {
            seq: self.next_seq,
            spans: std::mem::take(&mut self.active_spans),
            plain: std::mem::take(&mut self.active_plain),
            is_stderr: self.active_is_stderr,
        };
        let line_bytes = line.approx_bytes();
        self.total_bytes = self.total_bytes.saturating_add(line_bytes);
        self.lines.push_back(line);

        while self.lines.len() > MAX_TERMINAL_LINES
            || self.total_bytes > MAX_TERMINAL_SCROLLBACK_BYTES
        {
            if let Some(evicted) = self.lines.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.approx_bytes());
            } else {
                break;
            }
        }
    }
}

fn apply_sgr(params: &str, rgb: &mut Option<[u8; 3]>, bold: &mut bool, dim: &mut bool) {
    if params.is_empty() {
        *rgb = None;
        *bold = false;
        *dim = false;
        return;
    }
    let nums: Vec<u16> = params
        .split(';')
        .filter_map(|p| {
            if p.is_empty() {
                Some(0)
            } else {
                p.parse().ok()
            }
        })
        .collect();
    let mut i = 0;
    while i < nums.len() {
        match nums[i] {
            0 => {
                *rgb = None;
                *bold = false;
                *dim = false;
            }
            1 => *bold = true,
            2 => *dim = true,
            22 => {
                *bold = false;
                *dim = false;
            }
            39 => *rgb = None,
            30..=37 => *rgb = Some(ansi_16((nums[i] - 30) as u8)),
            90..=97 => *rgb = Some(ansi_16((nums[i] - 90 + 8) as u8)),
            38 => {
                if i + 1 < nums.len() {
                    match nums[i + 1] {
                        2 => {
                            if i + 4 < nums.len() {
                                *rgb = Some([
                                    nums[i + 2].min(255) as u8,
                                    nums[i + 3].min(255) as u8,
                                    nums[i + 4].min(255) as u8,
                                ]);
                                i += 4;
                            } else {
                                i = nums.len() - 1;
                            }
                        }
                        5 => {
                            if i + 2 < nums.len() {
                                let idx = nums[i + 2];
                                if idx < 16 {
                                    *rgb = Some(ansi_16(idx as u8));
                                }
                                i += 2;
                            } else {
                                i = nums.len() - 1;
                            }
                        }
                        _ => {}
                    }
                }
            }
            48 | 58 => {
                // Consume background / underline extended color sub-parameters so they never
                // bleed into standalone SGR codes (e.g. `2` = dim or `0` = reset).
                if i + 1 < nums.len() {
                    match nums[i + 1] {
                        2 => i = (i + 4).min(nums.len() - 1),
                        5 => i = (i + 2).min(nums.len() - 1),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}

fn ansi_16(idx: u8) -> [u8; 3] {
    match idx {
        0 => [71, 85, 105],
        1 => [239, 68, 68],
        2 => [34, 197, 94],
        3 => [245, 158, 11],
        4 => [96, 165, 250],
        5 => [192, 132, 252],
        6 => [45, 212, 191],
        7 => [226, 232, 240],
        8 => [100, 116, 139],
        9 => [248, 113, 113],
        10 => [74, 222, 128],
        11 => [251, 191, 36],
        12 => [147, 197, 253],
        13 => [216, 180, 254],
        14 => [94, 234, 212],
        _ => [248, 250, 252],
    }
}
