#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use wingwalk::WingwalkConfig;

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");

    let res = match cmd {
        "app" | "gui" | "studio" => {
            tokio::task::block_in_place(|| cmd_app(&args[1..], tokio::runtime::Handle::current()))
        }
        "init" => cmd_init(&args[1..]),
        "serve" => cmd_serve(&args[1..]).await,
        "hud" => cmd_hud(&args[1..]),
        "key" => cmd_key(&args[1..]).await,
        "security" => cmd_security(&args[1..]),
        _ => {
            print_help();
            Ok(())
        }
    };

    if let Err(e) = res {
        eprintln!("wingwalk error: {e}");
        std::process::exit(1);
    }
}

fn print_help() {
    println!(
        "wingwalk — drop-in self-repair & visual/action-replay plugin\n\n\
         USAGE:\n  \
           wingwalk app [--config <path>] [--sim]       Launch friendly Desktop Control Center (recommended)\n  \
           wingwalk init [--dir <path>]                  Generate wingwalk.toml for detected stack\n  \
           wingwalk serve [--config <path>] [--port N] [--allow-origin <origin>] [--allow-mutations] [--sim]\n  \
           wingwalk hud [--config <path>] [--sim]        Launch universal floating desktop HUD\n  \
           wingwalk key <add|list|revoke> [--config <path>] [--label <name>]\n  \
           wingwalk security audit-git [--repo <path>]   Verify YubiKey SSH commit signing & git setup"
    );
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn arg_values(args: &[String], flag: &str) -> Vec<String> {
    args.windows(2)
        .filter(|w| w[0] == flag)
        .map(|w| w[1].clone())
        .collect()
}

fn load_cfg(args: &[String]) -> wingwalk::Result<WingwalkConfig> {
    if let Some(path) = arg_value(args, "--config") {
        WingwalkConfig::load_trusted(PathBuf::from(path).as_path())
    } else {
        if Path::new("wingwalk.toml").exists() {
            eprintln!(
                "warning: ignoring untrusted ./wingwalk.toml in CWD; pass --config ./wingwalk.toml explicitly to load it"
            );
        }
        Ok(WingwalkConfig::detect_or_load("."))
    }
}

fn cmd_init(args: &[String]) -> wingwalk::Result<()> {
    let dir = arg_value(args, "--dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let cfg = WingwalkConfig::detect_or_load(&dir);
    let out_path = dir.join("wingwalk.toml");
    let body = cfg.to_toml_pretty()?;
    fs::write(&out_path, body)?;
    println!("wrote {}", out_path.display());
    Ok(())
}

async fn cmd_serve(args: &[String]) -> wingwalk::Result<()> {
    let mut cfg = load_cfg(args)?;
    if let Some(p) = arg_value(args, "--port").and_then(|s| s.parse::<u16>().ok()) {
        cfg.bridge.port = p;
    }
    for origin in arg_values(args, "--allow-origin") {
        let trimmed = origin.trim().to_owned();
        if !trimmed.is_empty() && !cfg.bridge.allow_origins.contains(&trimmed) {
            cfg.bridge.allow_origins.push(trimmed);
        }
    }
    if args.iter().any(|a| a == "--allow-mutations") {
        cfg.bridge.allow_mutations = true;
    }
    let force_sim = args.iter().any(|a| a == "--sim");
    wingwalk::bridge::run_bridge(cfg, force_sim).await
}

fn cmd_hud(args: &[String]) -> wingwalk::Result<()> {
    let cfg = load_cfg(args)?;
    let force_sim = args.iter().any(|a| a == "--sim");
    #[cfg(feature = "hud")]
    {
        wingwalk::hud::run_hud(cfg, force_sim)
    }
    #[cfg(not(feature = "hud"))]
    {
        let _ = (cfg, force_sim);
        Err(wingwalk::Error::Config(
            "wingwalk binary compiled without `hud` feature".into(),
        ))
    }
}

fn cwd_looks_like_project() -> bool {
    [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "Package.swift",
        "go.mod",
    ]
    .iter()
    .any(|m| Path::new(m).is_file())
}

fn cmd_app(args: &[String], tokio_handle: tokio::runtime::Handle) -> wingwalk::Result<()> {
    let force_sim = args.iter().any(|a| a == "--sim");
    #[cfg(feature = "hud")]
    {
        let (cfg, cfg_path) = if let Some(path) = arg_value(args, "--config") {
            let pb = PathBuf::from(path);
            (WingwalkConfig::load_trusted(&pb)?, Some(pb))
        } else if cwd_looks_like_project() {
            (load_cfg(args)?, None)
        } else {
            let (c, p) = wingwalk::studio::load_standalone_studio_config();
            (c, Some(p))
        };
        wingwalk::studio::run_studio(cfg, cfg_path, force_sim, tokio_handle)
    }
    #[cfg(not(feature = "hud"))]
    {
        let _ = (load_cfg(args)?, force_sim, tokio_handle);
        Err(wingwalk::Error::Config(
            "wingwalk binary compiled without `hud` feature".into(),
        ))
    }
}

async fn cmd_key(args: &[String]) -> wingwalk::Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let rest = args.get(1..).unwrap_or(&[]);
    let cfg = load_cfg(rest)?;
    let policy = cfg.to_webauthn_policy();

    match sub {
        "list" => {
            let mgr = wingwalk::webauthn::WebAuthnManager::new(policy.clone())?;
            let keys = mgr.enrolled_keys();
            println!("keys file: {}", policy.keys_path.display());
            if keys.is_empty() {
                println!("no enrolled hardware keys (run `wingwalk key add`)");
            } else {
                for k in keys {
                    println!(
                        "- {} | {} | aaguid={} | signCount={} | enrolled={}",
                        k.id, k.label, k.aaguid_hex, k.sign_count, k.enrolled_at_utc
                    );
                }
            }
            Ok(())
        }
        "revoke" => {
            let target = rest
                .first()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .ok_or_else(|| {
                    wingwalk::Error::Config(
                        "usage: wingwalk key revoke <key-id-or-label> [--config <path>]".into(),
                    )
                })?;
            let mgr = wingwalk::webauthn::WebAuthnManager::new(policy)?;
            if mgr.revoke_key(&target)? {
                println!("revoked key `{target}`");
                Ok(())
            } else {
                Err(wingwalk::Error::Config(format!(
                    "no enrolled key matched `{target}`"
                )))
            }
        }
        "add" => {
            let label = arg_value(rest, "--label").unwrap_or_else(|| "YubiKey".to_owned());
            let mut enroll_cfg = cfg;
            enroll_cfg.bridge.allow_mutations = false;
            enroll_cfg.wingwalk.mode = "sim".to_owned();
            let handle =
                match wingwalk::bridge::start_bridge_server(enroll_cfg.clone(), None, true).await {
                    Ok(h) => h,
                    Err(_) => {
                        enroll_cfg.bridge.port = 0;
                        wingwalk::bridge::start_bridge_server(enroll_cfg, None, true).await?
                    }
                };
            let before = handle.webauthn().enrolled_keys().len();
            let nonce = handle.webauthn().arm_cli_enrollment(&label);
            let url = format!(
                "http://localhost:{}/auth?mode=enroll&enroll={nonce}",
                handle.addr().port()
            );
            println!("Open this URL in Chrome to enroll your physical YubiKey:");
            println!("  {url}");
            println!(
                "Waiting up to 120s for enrollment (keys file: {})…",
                policy.keys_path.display()
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
            loop {
                let keys = handle.webauthn().enrolled_keys();
                if keys.len() > before {
                    let newest = &keys[keys.len() - 1];
                    println!(
                        "Enrolled {} ({}) [aaguid={}]. Recommended: run `wingwalk key add` once more for a backup YubiKey.",
                        newest.id, newest.label, newest.aaguid_hex
                    );
                    handle.shutdown();
                    return Ok(());
                }
                if std::time::Instant::now() >= deadline {
                    handle.shutdown();
                    return Err(wingwalk::Error::Timeout(120));
                }
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
        }
        other => Err(wingwalk::Error::Config(format!(
            "unknown `wingwalk key` subcommand `{other}` (expected add|list|revoke)"
        ))),
    }
}

fn cmd_security(args: &[String]) -> wingwalk::Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("audit-git");
    if sub != "audit-git" {
        return Err(wingwalk::Error::Config(format!(
            "unknown `wingwalk security` subcommand `{sub}` (expected audit-git)"
        )));
    }
    let rest = args.get(1..).unwrap_or(&[]);
    let cfg = load_cfg(rest)?;
    let repo = arg_value(rest, "--repo")
        .map(PathBuf::from)
        .unwrap_or_else(|| cfg.wingwalk.workspace.clone());
    let policy = cfg.to_repair_policy();

    let git_get = |key: &str| -> String {
        std::process::Command::new("git")
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "diff.external=",
                "-c",
                "core.pager=cat",
                "-c",
                "protocol.ext.allow=never",
                "--no-optional-locks",
            ])
            .env("GIT_TERMINAL_PROMPT", "0")
            .arg("-C")
            .arg(&repo)
            .args(["config", "--get", key])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
            .unwrap_or_default()
    };

    let fmt = git_get("gpg.format");
    let sign = git_get("commit.gpgsign");
    let prog = git_get("gpg.ssh.program");
    let key = git_get("user.signingkey");
    let signers = policy.allowed_signers_path.clone().unwrap_or_else(|| {
        wingwalk::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config/wingwalk/allowed_signers")
    });

    println!("Repository: {}", repo.display());
    println!("  gpg.format      = {fmt}");
    println!("  commit.gpgsign  = {sign}");
    println!("  gpg.ssh.program = {prog}");
    println!("  user.signingkey = {key}");

    let mut issues = Vec::new();
    if fmt != "ssh" {
        issues.push("gpg.format is not `ssh`");
    }
    if sign != "true" {
        issues.push("commit.gpgsign is not `true`");
    }
    if prog == "/usr/bin/ssh-keygen" || prog.is_empty() {
        issues.push("gpg.ssh.program should point to Homebrew OpenSSH (`/opt/homebrew/bin/ssh-keygen`) for FIDO2 ed25519-sk");
    }
    let head_check =
        wingwalk::verify_git_signed_head(&repo, signers.exists().then_some(signers.as_path()));
    if let Err(e) = head_check {
        issues.push("HEAD commit signature verification failed");
        println!("  HEAD verify     = FAILED ({e})");
    } else {
        println!("  HEAD verify     = OK");
    }

    if issues.is_empty() {
        println!("Git hardware signing audit PASSED.");
        Ok(())
    } else {
        Err(wingwalk::Error::PolicyViolation(format!(
            "git hardware signing audit found issues: {}",
            issues.join("; ")
        )))
    }
}
