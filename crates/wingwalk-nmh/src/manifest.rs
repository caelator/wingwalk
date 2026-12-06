#![forbid(unsafe_code)]

//! Chrome Native Messaging Host manifest generator for Chrome, Chromium, Arc, and Brave on
//! macOS and Linux.

use crate::error::{NmhError, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Reverse-DNS Native Messaging host identifier registered with Chromium browsers.
pub const NMH_HOST_NAME: &str = "com.walkthewing.wingwalk";

/// Human-readable description stored in the Native Messaging Host manifest.
pub const NMH_HOST_DESCRIPTION: &str =
    "Wingwalk local native messaging host for MV3 browser extension RPC";

/// Supported Chromium-family browsers for Native Messaging manifest installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NmhBrowser {
    Chrome,
    Chromium,
    Arc,
    Brave,
}

impl NmhBrowser {
    /// All supported browsers.
    pub const ALL: &'static [Self] = &[Self::Chrome, Self::Chromium, Self::Arc, Self::Brave];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Chromium => "chromium",
            Self::Arc => "arc",
            Self::Brave => "brave",
        }
    }
}

/// Native Messaging Host JSON manifest schema per Chromium documentation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NmhManifest {
    pub name: String,
    pub description: String,
    pub path: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub allowed_origins: Vec<String>,
}

/// Validates a Chromium extension ID (strictly 32 lowercase ASCII characters in `a..=p`).
pub fn validate_extension_id(extension_id: &str) -> Result<()> {
    let id = extension_id.trim();
    if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(NmhError::InvalidManifest(format!(
            "invalid Chrome extension ID `{extension_id}` (must be 32 lowercase characters in a-p)"
        )));
    }
    Ok(())
}

/// Generates a pinned [`NmhManifest`] granting access ONLY to `chrome-extension://<extension_id>/`.
///
/// Refuses invalid extension IDs, wildcard origins, and non-absolute `binary_path` values.
pub fn generate_nmh_manifest(extension_id: &str, binary_path: &Path) -> Result<NmhManifest> {
    validate_extension_id(extension_id)?;
    if !binary_path.is_absolute() {
        return Err(NmhError::InvalidManifest(format!(
            "NMH binary path must be absolute: {}",
            binary_path.display()
        )));
    }
    let path_str = binary_path
        .to_str()
        .ok_or_else(|| NmhError::InvalidManifest("NMH binary path must be valid UTF-8".into()))?;
    if path_str.contains('\0') || path_str.contains('\n') || path_str.contains('\r') {
        return Err(NmhError::InvalidManifest(
            "NMH binary path contains invalid control characters".into(),
        ));
    }

    Ok(NmhManifest {
        name: NMH_HOST_NAME.to_owned(),
        description: NMH_HOST_DESCRIPTION.to_owned(),
        path: path_str.to_owned(),
        kind: "stdio".to_owned(),
        allowed_origins: vec![format!("chrome-extension://{}/", extension_id.trim())],
    })
}

/// Returns the user-scoped Native Messaging Host manifest file path for `browser` on macOS.
#[must_use]
pub fn manifest_install_path_macos(browser: NmhBrowser, home_dir: &Path) -> PathBuf {
    let rel = match browser {
        NmhBrowser::Chrome => "Library/Application Support/Google/Chrome/NativeMessagingHosts",
        NmhBrowser::Chromium => "Library/Application Support/Chromium/NativeMessagingHosts",
        NmhBrowser::Arc => "Library/Application Support/Arc/User Data/NativeMessagingHosts",
        NmhBrowser::Brave => {
            "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
        }
    };
    home_dir.join(rel).join(format!("{NMH_HOST_NAME}.json"))
}

/// Returns the user-scoped Native Messaging Host manifest file path for `browser` on Linux.
#[must_use]
pub fn manifest_install_path_linux(browser: NmhBrowser, home_dir: &Path) -> PathBuf {
    let rel = match browser {
        NmhBrowser::Chrome => ".config/google-chrome/NativeMessagingHosts",
        NmhBrowser::Chromium => ".config/chromium/NativeMessagingHosts",
        NmhBrowser::Arc => ".config/arc/NativeMessagingHosts",
        NmhBrowser::Brave => ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
    };
    home_dir.join(rel).join(format!("{NMH_HOST_NAME}.json"))
}

/// Returns the user-scoped manifest path for the current target OS (`macos` or `linux`).
#[must_use]
pub fn manifest_install_path(browser: NmhBrowser, home_dir: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        manifest_install_path_macos(browser, home_dir)
    }
    #[cfg(not(target_os = "macos"))]
    {
        manifest_install_path_linux(browser, home_dir)
    }
}
