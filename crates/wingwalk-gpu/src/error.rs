#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors returned by `wingwalk-gpu`.
#[derive(Debug, Error)]
pub enum GpuError {
    #[error("no compatible GPU adapter available")]
    NoAdapter,
    #[error("failed to request GPU device: {0}")]
    DeviceRequest(String),
    #[error("invalid texture or buffer dimensions: {width}x{height}")]
    InvalidDimensions { width: u32, height: u32 },
    #[error("GPU buffer map error: {0}")]
    BufferMap(String),
    #[error("WGSL shader validation failed: {0}")]
    ShaderValidation(String),
    #[error("invalid NV12 plane buffer: {0}")]
    InvalidNv12(String),
}

pub type Result<T> = std::result::Result<T, GpuError>;
