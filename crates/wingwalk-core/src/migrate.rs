#![forbid(unsafe_code)]

//! Lossless v1 → v2 configuration, key-store, and config-directory migrator.
//!
//! Guarantees:
//! - Atomic backup of all existing config files before any in-place mutation.
//! - Lossless preservation of `keys.toml` (tagging legacy enrolled keys with `legacy_unattested = true`),
//!   `allowed_signers`, `projects/*.toml`, `[[sites]]`, and `[[streamed_targets]]`.
//! - Safe removal of stale `wingwalk-stt-v1` compiled cache binaries (non-symlink regular files only).
//! - Atomic `0o600` temp-file + `sync_all` + `rename` writes.

use crate::config::CONFIG_SCHEMA_VERSION;
use crate::crypto::random_hex;
use crate::error::{CoreError, Result};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Summary of a v1 → v2 config directory migration run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    pub schema_from: u32,
    pub schema_to: u32,
    pub backup_dir: Option<PathBuf>,
    pub migrated_files: Vec<PathBuf>,
    pub tagged_legacy_keys: usize,
    pub removed_stale_artifacts: Vec<PathBuf>,
    pub warnings: Vec<String>,
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn atomic_write_private(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let file_name = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");
    let tmp = parent.join(format!(".{file_name}.tmp.{}", random_hex(8)));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

/// Losslessly migrates a v1 `wingwalk.toml` document to v2 TOML.
///
/// Preserves all unknown/custom keys, `[[sites]]`, and `[[streamed_targets]]` entries verbatim,
/// stamps `schema_version = 2`, ensures `[repair].auto_test_in_worktree` defaults to fail-closed
/// (`false`) if unset, and promotes legacy `[[streamed_targets]]` into `[[sites]]` when not
/// already mirrored (while preserving the original fields).
pub fn migrate_v1_wingwalk_toml(raw: &str) -> Result<(String, Vec<String>)> {
    let mut doc: toml::Value = toml::from_str(raw)?;
    let Some(table) = doc.as_table_mut() else {
        return Err(CoreError::Migration(
            "wingwalk.toml root must be a TOML table".into(),
        ));
    };

    let mut warnings = Vec::new();
    table.insert(
        "schema_version".to_owned(),
        toml::Value::Integer(i64::from(CONFIG_SCHEMA_VERSION)),
    );

    // Ensure fail-closed default for repair.auto_test_in_worktree if absent.
    if let Some(repair_tbl) = table.get_mut("repair").and_then(toml::Value::as_table_mut)
        && !repair_tbl.contains_key("auto_test_in_worktree")
    {
        repair_tbl.insert(
            "auto_test_in_worktree".to_owned(),
            toml::Value::Boolean(false),
        );
    }

    // Preserve legacy `[[streamed_targets]]` losslessly AND ensure matching `[[sites]]` entries
    // exist when not already represented by `frame_url`.
    if let Some(streamed_arr) = table
        .get("streamed_targets")
        .and_then(toml::Value::as_array)
        .cloned()
    {
        let existing_urls: std::collections::BTreeSet<String> = table
            .get("sites")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| {
                s.get("streamed")
                    .and_then(|st| st.get("frame_url"))
                    .and_then(toml::Value::as_str)
                    .map(|u| u.trim().to_ascii_lowercase())
            })
            .collect();

        let sites_entry = table
            .entry("sites".to_owned())
            .or_insert_with(|| toml::Value::Array(Vec::new()));
        if let Some(sites_arr) = sites_entry.as_array_mut() {
            for (idx, item) in streamed_arr.into_iter().enumerate() {
                let Some(st_tbl) = item.as_table() else {
                    continue;
                };
                let frame_url = st_tbl
                    .get("frame_url")
                    .and_then(toml::Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if !frame_url.is_empty() && existing_urls.contains(&frame_url) {
                    continue;
                }
                let name = st_tbl
                    .get("name")
                    .and_then(toml::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("streamed-target-{}", idx + 1));
                let mut site_tbl = toml::map::Map::new();
                site_tbl.insert("name".to_owned(), toml::Value::String(name));
                site_tbl.insert(
                    "kind".to_owned(),
                    toml::Value::String("streamed".to_owned()),
                );
                site_tbl.insert("streamed".to_owned(), toml::Value::Table(st_tbl.clone()));
                sites_arr.push(toml::Value::Table(site_tbl));
                warnings.push(format!(
                    "mirrored legacy [[streamed_targets]] entry #{} into [[sites]]",
                    idx + 1
                ));
            }
        }
    }

    let rendered = toml::to_string_pretty(&doc)?;
    Ok((rendered, warnings))
}

/// Losslessly migrates a v1 `keys.toml` hardware-key store to v2, tagging any enrolled key that
/// lacks `attestation_verified = true` with `legacy_unattested = true` while preserving all
/// credential IDs, COSE/P-256 public keys, AAGUIDs, labels, and sign counters verbatim.
pub fn migrate_v1_keys_toml(raw: &str) -> Result<(String, usize)> {
    let mut doc: toml::Value = toml::from_str(raw)?;
    let Some(table) = doc.as_table_mut() else {
        return Err(CoreError::Migration(
            "keys.toml root must be a TOML table".into(),
        ));
    };

    table.insert(
        "schema_version".to_owned(),
        toml::Value::Integer(i64::from(CONFIG_SCHEMA_VERSION)),
    );

    let mut tagged = 0_usize;
    if let Some(keys_arr) = table.get_mut("keys").and_then(toml::Value::as_array_mut) {
        for key in keys_arr.iter_mut() {
            let Some(kt) = key.as_table_mut() else {
                continue;
            };
            let attested = kt
                .get("attestation_verified")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            if !attested && !kt.contains_key("legacy_unattested") {
                kt.insert("legacy_unattested".to_owned(), toml::Value::Boolean(true));
                tagged += 1;
            }
        }
    }

    let rendered = toml::to_string_pretty(&doc)?;
    Ok((rendered, tagged))
}

fn backup_file_if_regular(src: &Path, backup_root: &Path, rel: &Path) -> Result<bool> {
    let Ok(meta) = fs::symlink_metadata(src) else {
        return Ok(false);
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    let dst = backup_root.join(rel);
    if let Some(parent) = dst.parent() {
        ensure_private_dir(parent)?;
    }
    let bytes = fs::read(src)?;
    atomic_write_private(&dst, &bytes)?;
    Ok(true)
}

fn is_reserved_non_project_toml(name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "keys.toml" | "global.toml" | "studio.toml" | "settings.toml" | "credentials.toml"
    )
}

/// Migrates a `~/.config/wingwalk` directory from v1 to v2 with an atomic pre-migration backup.
///
/// Idempotent: if `.schema-version` already records `2` (or higher), returns immediately without
/// creating duplicate backups or rewriting files.
pub fn migrate_v1_config_dir(config_dir: &Path) -> Result<MigrationReport> {
    if !config_dir.exists() {
        return Ok(MigrationReport {
            schema_from: CONFIG_SCHEMA_VERSION,
            schema_to: CONFIG_SCHEMA_VERSION,
            ..Default::default()
        });
    }
    if !config_dir.is_dir() {
        return Err(CoreError::Migration(format!(
            "config path is not a directory: {}",
            config_dir.display()
        )));
    }

    let version_marker = config_dir.join(".schema-version");
    if let Ok(raw_ver) = fs::read_to_string(&version_marker)
        && let Ok(ver) = raw_ver.trim().parse::<u32>()
        && ver >= CONFIG_SCHEMA_VERSION
    {
        return Ok(MigrationReport {
            schema_from: ver,
            schema_to: CONFIG_SCHEMA_VERSION,
            ..Default::default()
        });
    }

    let backup_dir = config_dir.join(format!(".migration-backup-v1-{}", random_hex(6)));
    ensure_private_dir(&backup_dir)?;

    let mut report = MigrationReport {
        schema_from: 1,
        schema_to: CONFIG_SCHEMA_VERSION,
        backup_dir: Some(backup_dir.clone()),
        ..Default::default()
    };

    // 1. Preserve `allowed_signers` untouched (back up copy only).
    let allowed_signers = config_dir.join("allowed_signers");
    let _ = backup_file_if_regular(&allowed_signers, &backup_dir, Path::new("allowed_signers"))?;

    // 2. Migrate `keys.toml` losslessly, tagging legacy keys.
    let keys_path = config_dir.join("keys.toml");
    if backup_file_if_regular(&keys_path, &backup_dir, Path::new("keys.toml"))? {
        let raw = fs::read_to_string(&keys_path)?;
        let (migrated, tagged) = migrate_v1_keys_toml(&raw)?;
        atomic_write_private(&keys_path, migrated.as_bytes())?;
        report.tagged_legacy_keys = tagged;
        report.migrated_files.push(keys_path);
    }

    // 3. Migrate top-level non-reserved `*.toml` configs (legacy profiles + `wingwalk.toml`).
    let mut toml_targets: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Ok(entries) = fs::read_dir(config_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.to_ascii_lowercase().ends_with(".toml") {
                continue;
            }
            if is_reserved_non_project_toml(name) {
                continue;
            }
            let rel = PathBuf::from(name);
            toml_targets.push((p, rel));
        }
    }

    // 4. Migrate `projects/*.toml`.
    let projects_dir = config_dir.join("projects");
    if projects_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&projects_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !name.to_ascii_lowercase().ends_with(".toml") {
                continue;
            }
            let rel = PathBuf::from("projects").join(name);
            toml_targets.push((p, rel));
        }
    }
    toml_targets.sort();

    for (path, rel) in toml_targets {
        if !backup_file_if_regular(&path, &backup_dir, &rel)? {
            continue;
        }
        let raw = fs::read_to_string(&path)?;
        match migrate_v1_wingwalk_toml(&raw) {
            Ok((migrated, mut warns)) => {
                atomic_write_private(&path, migrated.as_bytes())?;
                report.migrated_files.push(path);
                report.warnings.append(&mut warns);
            }
            Err(e) => {
                report.warnings.push(format!(
                    "skipped invalid TOML `{}` (preserved unmodified): {e}",
                    rel.display()
                ));
            }
        }
    }

    // 5. Remove stale `wingwalk-stt-v1` JIT cache binaries (regular non-symlink files only).
    for stale_rel in ["wingwalk-stt-v1", "cache/wingwalk-stt-v1"] {
        let stale_path = config_dir.join(stale_rel);
        if let Ok(meta) = fs::symlink_metadata(&stale_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && fs::remove_file(&stale_path).is_ok()
        {
            report.removed_stale_artifacts.push(stale_path);
        }
    }

    // 6. Stamp `.schema-version` atomically.
    atomic_write_private(
        &version_marker,
        format!("{CONFIG_SCHEMA_VERSION}\n").as_bytes(),
    )?;

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WingwalkConfig;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wingwalk-migrate-{tag}-{}", random_hex(8)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn migrate_v1_wingwalk_toml_is_lossless_and_mirrors_streamed_targets() {
        let v1 = r#"
[wingwalk]
project_name = "Demo App"
workspace = "/tmp/demo"
mode = "live"

[bridge]
port = 0
allow_origins = ["http://localhost:3000"]

[[sites]]
name = "web"
kind = "browser"
origins = ["http://localhost:3000"]
workspace = "/tmp/demo"

[[streamed_targets]]
name = "kiosk"
frame_url = "http://127.0.0.1:18765/frame"
max_fps = 15
"#;
        let (v2_str, warns) = migrate_v1_wingwalk_toml(v1).unwrap();
        assert_eq!(warns.len(), 1);
        let parsed = WingwalkConfig::from_toml_str(&v2_str).unwrap();
        assert_eq!(parsed.schema_version, CONFIG_SCHEMA_VERSION);
        assert_eq!(parsed.wingwalk.project_name.as_deref(), Some("Demo App"));
        assert!(!parsed.repair.auto_test_in_worktree);
        assert_eq!(parsed.sites.len(), 2);
        assert_eq!(parsed.streamed_targets.len(), 1);
        assert_eq!(
            parsed.sites[1]
                .streamed
                .as_ref()
                .map(|s| s.frame_url.as_str()),
            Some("http://127.0.0.1:18765/frame")
        );
    }

    #[test]
    fn migrate_v1_config_dir_backs_up_tags_keys_preserves_signers_and_cleans_stt_cache() {
        let root = temp_dir("dir");
        let projects = root.join("projects");
        fs::create_dir_all(&projects).unwrap();

        let keys_v1 = r#"
[[keys]]
id = "key-1"
label = "YubiKey 5"
credential_id = "cred-abc"
public_key_b64 = "AAAA"
aaguid_hex = "2fc0579f811347eab116bb5a8db9202a"
sign_count = 7
enrolled_at_utc = "2026-01-01T00:00:00Z"
"#;
        atomic_write_private(&root.join("keys.toml"), keys_v1.as_bytes()).unwrap();
        atomic_write_private(
            &root.join("allowed_signers"),
            b"dev@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n",
        )
        .unwrap();
        atomic_write_private(
            &projects.join("demo.toml"),
            b"[wingwalk]\nproject_name = \"Demo\"\nworkspace = \"/tmp/demo\"\n",
        )
        .unwrap();
        fs::write(root.join("wingwalk-stt-v1"), b"stale-binary").unwrap();

        let report = migrate_v1_config_dir(&root).unwrap();
        assert_eq!(report.schema_from, 1);
        assert_eq!(report.schema_to, CONFIG_SCHEMA_VERSION);
        assert_eq!(report.tagged_legacy_keys, 1);
        assert_eq!(report.removed_stale_artifacts.len(), 1);
        assert!(!root.join("wingwalk-stt-v1").exists());
        assert!(
            report
                .backup_dir
                .as_ref()
                .unwrap()
                .join("keys.toml")
                .is_file()
        );
        assert!(
            report
                .backup_dir
                .as_ref()
                .unwrap()
                .join("projects/demo.toml")
                .is_file()
        );

        // Verify allowed_signers byte-exact preservation
        assert_eq!(
            fs::read_to_string(root.join("allowed_signers")).unwrap(),
            "dev@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n"
        );

        // Verify keys.toml tagged legacy_unattested = true while keeping sign_count = 7
        let migrated_keys: toml::Value =
            toml::from_str(&fs::read_to_string(root.join("keys.toml")).unwrap()).unwrap();
        assert_eq!(
            migrated_keys["schema_version"].as_integer(),
            Some(i64::from(CONFIG_SCHEMA_VERSION))
        );
        let k0 = &migrated_keys["keys"].as_array().unwrap()[0];
        assert_eq!(k0["legacy_unattested"].as_bool(), Some(true));
        assert_eq!(k0["sign_count"].as_integer(), Some(7));

        // Verify idempotency on second run
        let report2 = migrate_v1_config_dir(&root).unwrap();
        assert_eq!(report2.schema_from, CONFIG_SCHEMA_VERSION);
        assert!(report2.backup_dir.is_none());
        assert!(report2.migrated_files.is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}
