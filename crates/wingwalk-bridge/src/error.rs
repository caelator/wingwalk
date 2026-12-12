#![forbid(unsafe_code)]

use thiserror::Error;

/// Errors produced by `wingwalk-bridge`.
#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("deployment ID retired. A new operation needs fresh approval")]
    RetiredOperation,

    #[error("not found: {0}")]
    NotFound(String),

    #[error("method not allowed: {0}")]
    MethodNotAllowed(String),

    #[error("request timeout: {0}")]
    RequestTimeout(String),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("request headers too large: {0}")]
    HeadersTooLarge(String),

    #[error("too many requests: {0}")]
    TooManyRequests(String),

    #[error("not implemented: {0}")]
    NotImplemented(String),

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("authentication error: {0}")]
    Auth(#[from] wingwalk_auth::AuthError),

    #[error("internal error: {0}")]
    Internal(String),
}

impl BridgeError {
    /// Maps this error into an HTTP status code and reason phrase.
    #[must_use]
    pub const fn http_status(&self) -> (u16, &'static str) {
        match self {
            Self::BadRequest(_) => (400, "Bad Request"),
            Self::Unauthorized(_) => (401, "Unauthorized"),
            Self::Forbidden(_) | Self::RetiredOperation => (403, "Forbidden"),
            Self::NotFound(_) => (404, "Not Found"),
            Self::MethodNotAllowed(_) => (405, "Method Not Allowed"),
            Self::RequestTimeout(_) => (408, "Request Timeout"),
            Self::PayloadTooLarge(_) => (413, "Payload Too Large"),
            Self::TooManyRequests(_) => (429, "Too Many Requests"),
            Self::HeadersTooLarge(_) => (431, "Request Header Fields Too Large"),
            Self::NotImplemented(_) => (501, "Not Implemented"),
            Self::ServiceUnavailable(_) => (503, "Service Unavailable"),
            Self::Auth(ae) => match ae {
                wingwalk_auth::AuthError::InvalidInput(_) => (400, "Bad Request"),
                wingwalk_auth::AuthError::Auth(_)
                | wingwalk_auth::AuthError::Expired(_)
                | wingwalk_auth::AuthError::AttestationFailed(_) => (401, "Unauthorized"),
                wingwalk_auth::AuthError::PolicyViolation(_)
                | wingwalk_auth::AuthError::GitVerifyFailed(_) => (403, "Forbidden"),
                _ => (500, "Internal Server Error"),
            },
            Self::Io(_) | Self::Internal(_) => (500, "Internal Server Error"),
        }
    }
}

pub type Result<T> = std::result::Result<T, BridgeError>;
