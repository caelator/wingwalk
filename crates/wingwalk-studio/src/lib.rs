#![forbid(unsafe_code)]

//! Studio application coordinator, [`StudioActor`] / [`StudioActorHandle`],
//! [`StudioBridgeService`] (`BridgeService` implementation), and strict-CSP
//! [`StudioShellHost`] asset server (`L3` crate).

pub mod actor;
mod deploy;
pub mod error;
mod jobs;
pub mod png_encode;
pub mod shell_host;
pub mod state;

pub use actor::{
    CouncilRunMode, StoredMediaItem, StudioActor, StudioActorHandle, StudioBridgeService,
};
pub use error::{Result, StudioError};
pub use jobs::{preserve_job_backups, reconcile_deployment};
pub use shell_host::{
    STUDIO_STRICT_CSP, StudioRuntimeConfig, StudioShellConfig, StudioShellHost,
    ViewportBindingSpec, studio_csp_for_bridge,
};
pub use state::{ProjectProfile, StudioSnapshot, StudioTab};
