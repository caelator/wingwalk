#![forbid(unsafe_code)]

//! Lossless v1 → v2 configuration, key-store, and config-directory migrator.
//!
//! Guarantees:
//! - Atomic backup of all existing config files before any in-place mutation.
//! - Lossless preservation of `keys.toml` (tagging legacy enrolled keys with `legacy_unattested = true`),
//!   `allowed_signers`, `projects/*.toml`, `[[sites]]`, and `[[streamed_targets]]`.
//! - Safe removal of stale `wingwalk-stt-v1` compiled cache binaries (non-symlink regular files only).
//! - Atomic `0o600` temp-file + `sync_all` + `rename` writes.

use crate::config::{
    CONFIG_SCHEMA_VERSION, MAX_TRUSTED_CONFIG_BYTES, open_file_nofollow, read_bounded,
};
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
    let write_res = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp);
            return Err(err.into());
        }
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn already_current(table: &toml::Table) -> Result<bool> {
    match table.get("schema_version") {
        None | Some(toml::Value::Integer(1)) => Ok(false),
        Some(toml::Value::Integer(v)) if *v == i64::from(CONFIG_SCHEMA_VERSION) => Ok(true),
        Some(_) => Err(CoreError::Migration("unsupported schema_version".into())),
    }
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

    if already_current(table)? {
        return Ok((raw.to_owned(), Vec::new()));
    }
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
        let mut existing_urls: std::collections::BTreeSet<String> = table
            .get("sites")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| {
                s.get("streamed")
                    .and_then(|st| st.get("frame_url"))
                    .and_then(toml::Value::as_str)
                    .map(|u| u.trim().to_ascii_lowercase())
                    .filter(|u| !u.is_empty())
            })
            .collect();
        let mut existing_streamed_names: std::collections::BTreeSet<String> = table
            .get("sites")
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter(|s| {
                s.get("streamed").is_some()
                    || s.get("kind").and_then(toml::Value::as_str) == Some("streamed")
            })
            .filter_map(|s| {
                s.get("name")
                    .and_then(toml::Value::as_str)
                    .map(|n| n.trim().to_ascii_lowercase())
                    .filter(|n| !n.is_empty())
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
                let name = st_tbl
                    .get("name")
                    .and_then(toml::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .unwrap_or_else(|| format!("streamed-target-{}", idx + 1));
                let name_lc = name.to_ascii_lowercase();
                if (!frame_url.is_empty() && existing_urls.contains(&frame_url))
                    || (frame_url.is_empty() && existing_streamed_names.contains(&name_lc))
                {
                    continue;
                }
                if !frame_url.is_empty() {
                    existing_urls.insert(frame_url);
                }
                existing_streamed_names.insert(name_lc);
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

    if already_current(table)? {
        return Ok((raw.to_owned(), 0));
    }
    if let Some(keys) = table.get("keys")
        && !keys
            .as_array()
            .is_some_and(|a| a.iter().all(toml::Value::is_table))
    {
        return Err(CoreError::Migration("invalid keys table".into()));
    }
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

fn read_regular_nofollow(src: &Path) -> Result<Option<Vec<u8>>> {
    let meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(None);
    }
    let file = match open_file_nofollow(src) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    Ok(Some(read_bounded(file, MAX_TRUSTED_CONFIG_BYTES, src)?))
}

fn is_reserved_non_project_toml(name: &str) -> bool {
    let lc = name.to_ascii_lowercase();
    matches!(
        lc.as_str(),
        "keys.toml" | "global.toml" | "studio.toml" | "settings.toml" | "credentials.toml"
    )
}

/// Stable lock shared by config migration and credential read-modify-write.
/// Locking keys.toml itself would lose exclusion when it is atomically replaced.
#[cfg(unix)]
pub fn lock_key_store(dir: &Path) -> std::io::Result<fs::File> {
    use rustix::fs::{FlockOperation, OFlags, flock};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(dir.join(".key-store.lock"))?;
    let meta = lock.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
        return Err(std::io::Error::other("invalid credential lock"));
    }
    flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
    Ok(lock)
}

#[cfg(not(unix))]
pub fn lock_key_store(_: &Path) -> std::io::Result<fs::File> {
    Err(std::io::Error::other(
        "credential locking unavailable on this platform",
    ))
}

/// Migrates a `~/.config/wingwalk` directory from v1 to v2 with an atomic pre-migration backup.
///
/// Idempotent: if `.schema-version` already records `2`, returns immediately without
/// creating duplicate backups or rewriting files.
pub fn migrate_v1_config_dir(config_dir: &Path) -> Result<MigrationReport> {
    migrate_config_dir(config_dir, false)
}

/// Validates the same complete set of inputs as migration, without creating any files.
pub fn preview_v1_config_dir(config_dir: &Path) -> Result<MigrationReport> {
    migrate_config_dir(config_dir, true)
}

fn migrate_config_dir(config_dir: &Path, preview: bool) -> Result<MigrationReport> {
    let dir_meta = match fs::symlink_metadata(config_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(MigrationReport {
                schema_from: CONFIG_SCHEMA_VERSION,
                schema_to: CONFIG_SCHEMA_VERSION,
                ..Default::default()
            });
        }
        Err(e) => return Err(e.into()),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(CoreError::Migration(format!(
            "refusing to migrate symlinked config directory: {}",
            config_dir.display()
        )));
    }
    if !dir_meta.is_dir() {
        return Err(CoreError::Migration(format!(
            "config path is not a directory: {}",
            config_dir.display()
        )));
    }

    let version_marker = config_dir.join(".schema-version");
    let marker = read_regular_nofollow(&version_marker)?;
    if marker.is_none() && fs::symlink_metadata(&version_marker).is_ok() {
        return Err(CoreError::Migration(
            "invalid .schema-version marker".into(),
        ));
    }
    let from = match marker.as_deref() {
        None => 1,
        Some(bytes) => std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|v| (1..=CONFIG_SCHEMA_VERSION).contains(v))
            .ok_or_else(|| CoreError::Migration("unsupported .schema-version".into()))?,
    };
    let mut report = MigrationReport {
        schema_from: from,
        schema_to: CONFIG_SCHEMA_VERSION,
        ..Default::default()
    };
    if from == CONFIG_SCHEMA_VERSION {
        return Ok(report);
    }

    let mut targets = vec![PathBuf::from("allowed_signers"), PathBuf::from("keys.toml")];
    for sub in ["", "projects"] {
        let dir = config_dir.join(sub);
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => {
                return Err(CoreError::Migration(format!(
                    "invalid migration directory {}",
                    dir.display()
                )));
            }
        }
        for entry in fs::read_dir(dir)? {
            let name = entry?.file_name();
            let name = name
                .to_str()
                .ok_or_else(|| CoreError::Migration("invalid profile filename".into()))?;
            if !name.starts_with('.')
                && name.to_ascii_lowercase().ends_with(".toml")
                && !(sub.is_empty() && is_reserved_non_project_toml(name))
            {
                targets.push(Path::new(sub).join(name));
            }
        }
    }
    targets.sort();
    let mut inputs = Vec::new();
    for rel in targets {
        let path = config_dir.join(&rel);
        let Some(bytes) = read_regular_nofollow(&path)? else {
            if fs::symlink_metadata(&path).is_ok()
                || (rel != Path::new("allowed_signers") && rel != Path::new("keys.toml"))
            {
                return Err(CoreError::Migration(format!(
                    "invalid migration input {}",
                    path.display()
                )));
            }
            continue;
        };
        let replacement = if rel == Path::new("allowed_signers") {
            None
        } else {
            let raw = std::str::from_utf8(&bytes)
                .map_err(|_| CoreError::Migration(format!("invalid UTF-8 in {}", rel.display())))?;
            let rendered = if rel == Path::new("keys.toml") {
                let (text, count) = migrate_v1_keys_toml(raw)?;
                report.tagged_legacy_keys = count;
                text
            } else {
                let (text, warnings) = migrate_v1_wingwalk_toml(raw)
                    .map_err(|e| CoreError::Migration(format!("{}: {e}", rel.display())))?;
                crate::config::WingwalkConfig::from_toml_str(&text)
                    .map_err(|e| CoreError::Migration(format!("{}: {e}", rel.display())))?;
                report.warnings.extend(warnings);
                text
            };
            if rendered == raw {
                None
            } else {
                report.migrated_files.push(path);
                Some(rendered)
            }
        };
        inputs.push((rel, bytes, replacement));
    }

    for sub in ["", "cache"] {
        let parent = config_dir.join(sub);
        if !fs::symlink_metadata(&parent).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        let stale = parent.join("wingwalk-stt-v1");
        if fs::symlink_metadata(&stale).is_ok_and(|m| m.is_file()) {
            report.removed_stale_artifacts.push(stale);
        }
    }
    if preview {
        return Ok(report);
    }
    // Validation and dry runs must have no filesystem side effects.
    let _lock = lock_key_store(config_dir)?;
    if read_regular_nofollow(&version_marker)? != marker {
        return Err(CoreError::Migration(
            "configuration changed during migration, retry".into(),
        ));
    }
    for (rel, original, _) in &inputs {
        if read_regular_nofollow(&config_dir.join(rel))?.as_deref() != Some(original.as_slice()) {
            return Err(CoreError::Migration(
                "migration input changed, retry".into(),
            ));
        }
    }
    let backup = config_dir.join(format!(".migration-backup-v1-{}", random_hex(8)));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&backup)?;
    for (rel, bytes, _) in &inputs {
        atomic_write_private(&backup.join(rel), bytes)?;
    }
    if let Some(bytes) = marker {
        atomic_write_private(&backup.join(".schema-version"), &bytes)?;
    }
    #[cfg(unix)]
    fs::File::open(config_dir)?.sync_all()?;
    report.backup_dir = Some(backup);
    for (rel, original, replacement) in inputs {
        let path = config_dir.join(rel);
        if !fs::symlink_metadata(path.parent().unwrap())?.is_dir()
            || read_regular_nofollow(&path)?.as_deref() != Some(original.as_slice())
        {
            return Err(CoreError::Migration(format!(
                "migration input changed: {}",
                path.display()
            )));
        }
        if let Some(new) = replacement {
            atomic_write_private(&path, new.as_bytes())?;
        }
    }
    for path in &report.removed_stale_artifacts {
        if !fs::symlink_metadata(path.parent().unwrap())?.is_dir()
            || !fs::symlink_metadata(path)?.is_file()
        {
            return Err(CoreError::Migration("stale cache changed".into()));
        }
        fs::remove_file(path)?;
    }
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
    fn invalid_profile_prevents_partial_migration_and_retry_matches_preview() {
        let dir = temp_dir("invalid");
        let keys = dir.join("keys.toml");
        let profile = dir.join("profile.toml");
        fs::write(&keys, "[[keys]]\nid = 'old'").unwrap();
        for invalid in [
            "schema_version=99",
            "schema_version=0",
            "[broken",
            "schema_version='2'",
        ] {
            fs::write(&profile, invalid).unwrap();
            assert!(preview_v1_config_dir(&dir).is_err());
            assert!(migrate_v1_config_dir(&dir).is_err());
            assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
            assert_eq!(fs::read_to_string(&keys).unwrap(), "[[keys]]\nid = 'old'");
        }
        fs::write(&profile, "schema_version=1").unwrap();
        let preview = preview_v1_config_dir(&dir).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        let mut actual = migrate_v1_config_dir(&dir).unwrap();
        assert!(actual.backup_dir.take().is_some());
        assert_eq!(preview, actual);
        fs::remove_dir_all(dir).unwrap();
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

    #[test]
    fn migrate_v1_wingwalk_toml_deduplicates_empty_frame_url_entries() {
        let v1 = "[[streamed_targets]]\nname = \"kiosk\"\nframe_url = \"\"\n";
        let (once, w1) = migrate_v1_wingwalk_toml(v1).unwrap();
        assert_eq!(w1.len(), 1);
        let (twice, w2) = migrate_v1_wingwalk_toml(&once).unwrap();
        assert!(
            w2.is_empty(),
            "second run must not duplicate empty frame_url"
        );
        let doc: toml::Value = toml::from_str(&twice).unwrap();
        assert_eq!(doc["sites"].as_array().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn migrate_v1_config_dir_refuses_symlinked_root_and_marker() {
        use std::os::unix::fs::symlink;

        let base = temp_dir("symlink");
        let real = base.join("real");
        fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        symlink(&real, &link).unwrap();
        assert!(migrate_v1_config_dir(&link).is_err());

        let marker_target = base.join("ver");
        fs::write(&marker_target, "2\n").unwrap();
        symlink(&marker_target, real.join(".schema-version")).unwrap();
        assert!(migrate_v1_config_dir(&real).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
