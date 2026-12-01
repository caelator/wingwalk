use thiserror::Error;

/// Crate-wide result type for `wingwalk`.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors returned by council routing, sandboxed CLI invocation, vision capture, or self-repair.
#[derive(Debug, Error)]
pub enum Error {
    /// No enabled AI CLI binary (`claude`, `codex`, `gemini`, `agy`, or custom) was found.
    #[error("no available AI CLI adapters found on PATH or standard install locations")]
    NoAvailableAdapters,

    /// Configured workspace root does not exist or is not a directory.
    #[error("workspace root does not exist: {0}")]
    WorkspaceNotFound(String),

    /// Guarded self-repair blocked a disallowed file modification or unsafe action.
    #[error("repair policy violation: {0}")]
    PolicyViolation(String),

    /// Subprocess exited with a non-zero status code.
    #[error("command `{cmd}` failed with exit code {code}: {stderr}")]
    CommandFailed {
        cmd: String,
        code: i32,
        stderr: String,
    },

    /// Subprocess exceeded its configured hard timeout and was terminated.
    #[error("command timed out after {0}s")]
    Timeout(u64),

    /// AI adapter returned output that could not be parsed into the expected schema.
    #[error("invalid structured model output: {0}")]
    InvalidModelOutput(String),

    /// Binary installation or platform codesigning failed.
    #[error("install/codesign failed: {0}")]
    SignOrInstall(String),

    /// Detached application relaunch failed.
    #[error("relaunch failed: {0}")]
    Relaunch(String),

    /// No compatible `wgpu` GPU adapter was found on the host.
    #[error("no suitable wgpu GPU adapter found")]
    NoAdapter,

    /// Requested viewport/image dimensions or buffer size were invalid.
    #[error(
        "invalid dimensions ({width_pt}x{height_pt} @ {scale_factor}x); must be finite and positive"
    )]
    InvalidDimensions {
        width_pt: f32,
        height_pt: f32,
        scale_factor: f32,
    },

    /// PNG encoding or pixel-buffer error.
    #[error("image error: {0}")]
    ImageEncode(#[from] image::ImageError),

    /// GPU buffer mapping or `wgpu` device error.
    #[error("GPU buffer/device error: {0}")]
    BufferMap(String),

    /// Filesystem or process I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Configuration parsing or validation error (`wingwalk.toml`).
    #[error("configuration error: {0}")]
    Config(String),

    /// Operation was canceled by the user.
    #[error("operation canceled by user")]
    Canceled,

    /// Action-replay UI target could not be located in the rendered frame.
    #[error("UI target not found: {0}")]
    TargetNotFound(String),

    /// Requested external encoder or video tool is unavailable.
    #[error("missing external encoder: {0}")]
    MissingEncoder(String),

    /// Localhost web bridge error.
    #[error("bridge error: {0}")]
    Bridge(String),

    /// Voice capture or local speech-to-text transcription error.
    #[error("voice capture/transcription error: {0}")]
    Voice(String),

    /// Watch Me recording session error.
    #[error("watch session error: {0}")]
    Watch(String),
}
