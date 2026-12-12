#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
enum JsonVal {
    Obj(BTreeMap<String, JsonVal>),
    Str(String),
    Num(f64),
    Bool(bool),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            Self::Obj(map) => map,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("expected JSON number, got {other:?}"),
        }
    }

    fn as_u32(&self) -> u32 {
        let n = self.as_f64();
        assert!(
            n >= 0.0 && n.fract() == 0.0 && n <= f64::from(u32::MAX),
            "expected non-negative u32, got {n}"
        );
        n as u32
    }

    fn as_u16(&self) -> u16 {
        let n = self.as_u32();
        u16::try_from(n).expect("expected u16")
    }

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("expected JSON bool, got {other:?}"),
        }
    }

    fn req(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing required JSON key `{key}`"))
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect(&mut self, expected: u8) {
        self.skip_ws();
        let actual = self.bytes.get(self.pos).copied();
        assert_eq!(
            actual,
            Some(expected),
            "expected `{}` at byte {}",
            expected as char,
            self.pos
        );
        self.pos += 1;
    }

    fn parse_value(&mut self) -> JsonVal {
        match self.peek().expect("unexpected EOF in tokens.json") {
            b'{' => self.parse_obj(),
            b'"' => JsonVal::Str(self.parse_str()),
            b't' => {
                assert!(self.bytes[self.pos..].starts_with(b"true"));
                self.pos += 4;
                JsonVal::Bool(true)
            }
            b'f' => {
                assert!(self.bytes[self.pos..].starts_with(b"false"));
                self.pos += 5;
                JsonVal::Bool(false)
            }
            b'-' | b'0'..=b'9' => JsonVal::Num(self.parse_num()),
            other => panic!(
                "unsupported JSON token `{}` at byte {}",
                other as char, self.pos
            ),
        }
    }

    fn parse_obj(&mut self) -> JsonVal {
        self.expect(b'{');
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            let key = self.parse_str();
            self.expect(b':');
            let val = self.parse_value();
            map.insert(key, val);
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                other => panic!("expected `,` or `}}` at byte {}, got {other:?}", self.pos),
            }
        }
        JsonVal::Obj(map)
    }

    fn parse_str(&mut self) -> String {
        self.expect(b'"');
        let mut out: Vec<u8> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => {
                    return String::from_utf8(out)
                        .unwrap_or_else(|e| panic!("invalid UTF-8 in JSON string: {e}"));
                }
                b'\\' => {
                    assert!(
                        self.pos < self.bytes.len(),
                        "unterminated JSON escape sequence at EOF"
                    );
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        other => panic!("unsupported JSON escape `\\{}`", other as char),
                    }
                }
                other => out.push(other),
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_num(&mut self) -> f64 {
        self.skip_ws();
        let start = self.pos;
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        while self.pos < self.bytes.len()
            && (self.bytes[self.pos].is_ascii_digit() || self.bytes[self.pos] == b'.')
        {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii number");
        s.parse::<f64>()
            .unwrap_or_else(|e| panic!("invalid number `{s}`: {e}"))
    }
}

fn parse_hex_rgb(raw: &str) -> (u8, u8, u8) {
    let hex = raw
        .strip_prefix('#')
        .unwrap_or_else(|| panic!("color `{raw}` must start with `#`"));
    assert_eq!(hex.len(), 6, "color `{raw}` must be 6-digit `#RRGGBB`");
    let r = u8::from_str_radix(&hex[0..2], 16).expect("valid red hex");
    let g = u8::from_str_radix(&hex[2..4], 16).expect("valid green hex");
    let b = u8::from_str_radix(&hex[4..6], 16).expect("valid blue hex");
    (r, g, b)
}

fn rgb_expr(raw: &str) -> String {
    let (r, g, b) = parse_hex_rgb(raw);
    format!("Rgb::new({r}, {g}, {b})")
}

fn emit_badge(out: &mut String, indent: &str, obj: &JsonVal) {
    let bg = rgb_expr(obj.req("bg").as_str());
    let fg = rgb_expr(obj.req("fg").as_str());
    let border = rgb_expr(obj.req("border").as_str());
    let _ = writeln!(out, "BadgeTokens {{");
    let _ = writeln!(out, "{indent}    bg: {bg},");
    let _ = writeln!(out, "{indent}    fg: {fg},");
    let _ = writeln!(out, "{indent}    border: {border},");
    let _ = write!(out, "{indent}}}");
}

fn emit_sensor_badge(out: &mut String, indent: &str, obj: &JsonVal) {
    let bg = rgb_expr(obj.req("bg").as_str());
    let fg = rgb_expr(obj.req("fg").as_str());
    let border = rgb_expr(obj.req("border").as_str());
    let dot = rgb_expr(obj.req("dot").as_str());
    let _ = writeln!(out, "SensorBadgeTokens {{");
    let _ = writeln!(out, "{indent}    bg: {bg},");
    let _ = writeln!(out, "{indent}    fg: {fg},");
    let _ = writeln!(out, "{indent}    border: {border},");
    let _ = writeln!(out, "{indent}    dot: {dot},");
    let _ = write!(out, "{indent}}}");
}

fn emit_theme(out: &mut String, const_name: &str, theme: &JsonVal) {
    let _ = writeln!(out, "pub const {const_name}: ThemeTokens = ThemeTokens {{");
    for key in [
        "bg_canvas",
        "bg_panel",
        "bg_elevated",
        "bg_input",
        "text_primary",
        "text_secondary",
        "text_muted",
        "accent",
        "accent_fg",
        "accent_hover",
        "accent_soft",
        "accent_soft_fg",
        "danger",
        "danger_fg",
        "danger_soft",
        "danger_soft_fg",
        "warning",
        "warning_fg",
        "warning_soft",
        "warning_soft_fg",
        "success",
        "success_fg",
        "success_soft",
        "success_soft_fg",
        "info",
        "info_fg",
        "info_soft",
        "info_soft_fg",
        "border_subtle",
        "border_strong",
        "focus_ring",
    ] {
        let expr = rgb_expr(theme.req(key).as_str());
        let _ = writeln!(out, "    {key}: {expr},");
    }

    let risk = theme.req("risk_tiers");
    let _ = writeln!(out, "    risk_tiers: RiskTierTokens {{");
    for rk in ["t0_read_only", "t1_local", "t2_high_impact", "t3_critical"] {
        let _ = write!(out, "        {rk}: ");
        emit_badge(out, "        ", risk.req(rk));
        let _ = writeln!(out, ",");
    }
    let _ = writeln!(out, "    }},");

    let sensors = theme.req("sensors");
    let _ = writeln!(out, "    sensors: SensorTokens {{");
    for sk in [
        "mic_live",
        "watch_live",
        "sim_badge",
        "remote_target",
        "worktree_badge",
    ] {
        let _ = write!(out, "        {sk}: ");
        emit_sensor_badge(out, "        ", sensors.req(sk));
        let _ = writeln!(out, ",");
    }
    let _ = writeln!(out, "    }},");
    let _ = writeln!(out, "}};\n");
}

fn emit_type_style(out: &mut String, name: &str, obj: &JsonVal) {
    let size_px = obj.req("size_px").as_f64();
    let line_height_px = obj.req("line_height_px").as_f64();
    let weight = obj.req("weight").as_u16();
    let _ = writeln!(
        out,
        "        {name}: TypeStyle {{ size_px: {size_px:.1}, line_height_px: {line_height_px:.1}, weight: {weight} }},"
    );
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let workspace_tokens = manifest_dir
        .join("..")
        .join("..")
        .join("design")
        .join("tokens.json");
    let packaged_tokens = manifest_dir.join("tokens.json");

    let raw = if workspace_tokens.is_file() {
        println!("cargo:rerun-if-changed={}", workspace_tokens.display());
        let ws_raw = fs::read_to_string(&workspace_tokens)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", workspace_tokens.display()));
        if packaged_tokens.is_file() {
            println!("cargo:rerun-if-changed={}", packaged_tokens.display());
            let pkg_raw = fs::read_to_string(&packaged_tokens)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", packaged_tokens.display()));
            assert!(
                ws_raw == pkg_raw,
                "{} has drifted from {}; copy design/tokens.json to crates/wingwalk-tokens/tokens.json",
                packaged_tokens.display(),
                workspace_tokens.display()
            );
        }
        ws_raw
    } else {
        println!("cargo:rerun-if-changed={}", packaged_tokens.display());
        fs::read_to_string(&packaged_tokens)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", packaged_tokens.display()))
    };
    let mut parser = Parser::new(&raw);
    let root = parser.parse_value();

    let mut out = String::new();
    let schema_version = root.req("schema_version").as_u32();
    let _ = writeln!(out, "pub const SCHEMA_VERSION: u32 = {schema_version};\n");

    let themes = root.req("themes");
    emit_theme(&mut out, "DARK_THEME", themes.req("dark"));
    emit_theme(&mut out, "LIGHT_THEME", themes.req("light"));
    emit_theme(&mut out, "HIGH_CONTRAST_THEME", themes.req("high_contrast"));

    let typo = root.req("typography");
    let scale = typo.req("scale");
    let _ = writeln!(
        out,
        "pub const TYPOGRAPHY: TypographyTokens = TypographyTokens {{"
    );
    let _ = writeln!(out, "    font_sans: {:?},", typo.req("font_sans").as_str());
    let _ = writeln!(out, "    font_mono: {:?},", typo.req("font_mono").as_str());
    let _ = writeln!(out, "    scale: TypeScale {{");
    for k in [
        "display", "heading", "title", "body", "label", "caption", "code", "micro",
    ] {
        emit_type_style(&mut out, k, scale.req(k));
    }
    let _ = writeln!(out, "    }},");
    let _ = writeln!(out, "}};\n");

    let sp = root.req("spacing");
    let _ = writeln!(out, "pub const SPACING: SpacingTokens = SpacingTokens {{");
    for k in ["s0", "s1", "s2", "s3", "s4", "s5", "s6", "s8", "s10", "s12"] {
        let _ = writeln!(out, "    {k}: {},", sp.req(k).as_u16());
    }
    let _ = writeln!(out, "}};\n");

    let radii = root.req("radii");
    let _ = writeln!(out, "pub const RADII: RadiiTokens = RadiiTokens {{");
    for k in ["none", "xs", "sm", "md", "lg", "xl", "pill"] {
        let _ = writeln!(out, "    {k}: {},", radii.req(k).as_u16());
    }
    let _ = writeln!(out, "}};\n");

    let elev = root.req("elevation");
    let _ = writeln!(
        out,
        "pub const ELEVATION: ElevationTokens = ElevationTokens {{"
    );
    for k in ["none", "sm", "md", "lg"] {
        let _ = writeln!(out, "    {k}: {:?},", elev.req(k).as_str());
    }
    let _ = writeln!(
        out,
        "    scrim_alpha_dark: {:.2},",
        elev.req("scrim_alpha_dark").as_f64()
    );
    let _ = writeln!(
        out,
        "    scrim_alpha_light: {:.2},",
        elev.req("scrim_alpha_light").as_f64()
    );
    let _ = writeln!(out, "}};\n");

    let targets = root.req("targets");
    let touch_hit_px = targets.req("touch_hit_px").as_u16();
    let _ = writeln!(out, "pub const TOUCH_HIT_PX: u16 = {touch_hit_px};\n");
    let _ = writeln!(out, "pub const TARGETS: TargetMinimums = TargetMinimums {{");
    for k in [
        "min_hit_px",
        "standard_hit_px",
        "touch_hit_px",
        "primary_cta_height_px",
        "safety_bar_height_px",
        "focus_ring_width_px",
        "focus_ring_offset_px",
    ] {
        let _ = writeln!(out, "    {k}: {},", targets.req(k).as_u16());
    }
    let _ = writeln!(
        out,
        "    min_surface_opacity: {:.2},",
        targets.req("min_surface_opacity").as_f64()
    );
    let _ = writeln!(out, "}};\n");

    let motion = root.req("motion");
    let rm = motion.req("reduced_motion");
    let _ = writeln!(out, "pub const MOTION: MotionTokens = MotionTokens {{");
    let _ = writeln!(out, "    fast_ms: {},", motion.req("fast_ms").as_u16());
    let _ = writeln!(out, "    base_ms: {},", motion.req("base_ms").as_u16());
    let _ = writeln!(out, "    slow_ms: {},", motion.req("slow_ms").as_u16());
    let _ = writeln!(
        out,
        "    easing_standard: {:?},",
        motion.req("easing_standard").as_str()
    );
    let _ = writeln!(out, "    reduced_motion: ReducedMotionTokens {{");
    let _ = writeln!(out, "        fast_ms: {},", rm.req("fast_ms").as_u16());
    let _ = writeln!(out, "        base_ms: {},", rm.req("base_ms").as_u16());
    let _ = writeln!(out, "        slow_ms: {},", rm.req("slow_ms").as_u16());
    let _ = writeln!(
        out,
        "        allow_pulse: {},",
        rm.req("allow_pulse").as_bool()
    );
    let _ = writeln!(out, "    }},");
    let _ = writeln!(out, "}};");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("generated_tokens.rs"), out).expect("write generated_tokens.rs");
}
