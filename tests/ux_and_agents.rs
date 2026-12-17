//! End-to-end integration tests for zero-setup CLI UX, `dynodoc doctor`, `dynodoc agent`,
//! expanded `dynodoc add` formats, `dynodoc mcp serve`, non-TTY bare `dynodoc`, and
//! `integrations/` sample config templates.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

use serde_json::{json, Value};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn scratch(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "dynodoc-ux-agents-{tag}-{}-{nanos}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dynodoc"));
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .env_remove("DYNODOC_REPO")
        .env_remove("DYNODOC_PROJECT")
        .env_remove("DYNODOC_BRANCH")
        .env_remove("DYNODOC_KEY")
        .env_remove("DYNODOC_REMOTE")
        .env_remove("DYNODOC_URL")
        .env_remove("DYNODOC_WRITE")
        .env("RUST_LOG", "off");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn parse_json(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "command failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout was not valid JSON ({e}):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[test]
fn bare_dynodoc_without_tty_prints_help_and_never_hangs() {
    let dir = scratch("bare-help");
    let out = run_cli(&dir, &[], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Usage: dynodoc"), "{stdout}");
    assert!(stdout.contains("doctor"), "{stdout}");
    assert!(stdout.contains("agent"), "{stdout}");
    assert!(stdout.contains("tui"), "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn doctor_json_and_plain_output_work_in_isolated_environment() {
    let dir = scratch("doctor");
    let home = dir.join("home");
    let xdg = dir.join("xdg");
    let appdata = dir.join("appdata");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(&appdata).unwrap();
    let iso_env = [
        ("HOME", home.to_str().unwrap()),
        ("USERPROFILE", home.to_str().unwrap()),
        ("XDG_CONFIG_HOME", xdg.to_str().unwrap()),
        ("APPDATA", appdata.to_str().unwrap()),
        ("NO_COLOR", "1"),
    ];

    // Initialize local repo so doctor reports a healthy repository check too.
    let init = parse_json(&run_cli(&dir, &["init", "--json"], &iso_env));
    assert!(init["project"].is_string());

    let report = parse_json(&run_cli(&dir, &["doctor", "--json", "--offline"], &iso_env));
    assert_eq!(report["ok"], true, "{report}");
    let checks = report["checks"].as_array().unwrap();
    for id in [
        "cli_version",
        "keystore",
        "signing_key",
        "remote",
        "repository",
        "agents",
    ] {
        assert!(
            checks.iter().any(|c| c["id"] == id),
            "missing check `{id}` in {report}"
        );
    }
    assert!(report["agents"].is_array());

    // Human mode respects NO_COLOR=1 (zero ANSI escapes) and prints actionable next steps.
    let human = run_cli(&dir, &["doctor", "--offline"], &iso_env);
    assert!(
        human.status.success(),
        "{}",
        String::from_utf8_lossy(&human.stderr)
    );
    let text = String::from_utf8_lossy(&human.stdout);
    assert!(
        !text.contains('\x1b'),
        "ANSI leaked under NO_COLOR=1: {text:?}"
    );
    assert!(text.contains("Dynodoc Doctor"), "{text}");
    assert!(text.contains("Next: run `dynodoc login`"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn agent_connect_list_disconnect_roundtrip_json_and_toml_hermetically() {
    let dir = scratch("agent-rt");
    let cursor_cfg = dir.join("cursor-mcp.json");
    let codex_cfg = dir.join("codex-config.toml");

    // Pre-populate sibling server in Cursor JSON.
    std::fs::write(
        &cursor_cfg,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "sibling": { "command": "sibling-bin", "args": ["--stdio"] }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 1. Dry-run does not modify file or create .bak.
    let dry = parse_json(&run_cli(
        &dir,
        &[
            "agent",
            "connect",
            "cursor",
            "--config-path",
            cursor_cfg.to_str().unwrap(),
            "--dry-run",
            "--json",
        ],
        &[],
    ));
    assert_eq!(dry["results"][0]["dry_run"], true);
    assert!(!dir.join("cursor-mcp.json.bak").exists());

    // 2. Read-only connect (default) writes ["mcp", "serve"] without "--write" and creates .bak.
    let conn = parse_json(&run_cli(
        &dir,
        &[
            "agent",
            "connect",
            "cursor",
            "--config-path",
            cursor_cfg.to_str().unwrap(),
            "--json",
        ],
        &[],
    ));
    assert_eq!(conn["results"][0]["write_enabled"], false);
    assert!(dir.join("cursor-mcp.json.bak").is_file());
    let parsed: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_cfg).unwrap()).unwrap();
    assert_eq!(parsed["mcpServers"]["sibling"]["command"], "sibling-bin");
    assert_eq!(
        parsed["mcpServers"]["dynodoc"]["args"],
        json!(["mcp", "serve"])
    );

    // 3. Explicit --write adds "--write".
    let conn_w = parse_json(&run_cli(
        &dir,
        &[
            "agent",
            "connect",
            "cursor",
            "--config-path",
            cursor_cfg.to_str().unwrap(),
            "--write",
            "--json",
        ],
        &[],
    ));
    assert_eq!(conn_w["results"][0]["write_enabled"], true);
    let parsed_w: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_cfg).unwrap()).unwrap();
    assert_eq!(
        parsed_w["mcpServers"]["dynodoc"]["args"],
        json!(["mcp", "serve", "--write"])
    );

    // 4. Disconnect removes only dynodoc, keeping sibling intact.
    let disc = parse_json(&run_cli(
        &dir,
        &[
            "agent",
            "disconnect",
            "cursor",
            "--config-path",
            cursor_cfg.to_str().unwrap(),
            "--json",
        ],
        &[],
    ));
    assert_eq!(disc["changed"], true);
    let parsed_after: Value =
        serde_json::from_str(&std::fs::read_to_string(&cursor_cfg).unwrap()).unwrap();
    assert_eq!(
        parsed_after["mcpServers"]["sibling"]["command"],
        "sibling-bin"
    );
    assert!(parsed_after["mcpServers"].get("dynodoc").is_none());

    // 5. Codex TOML round-trip preserving comments & sibling MCP servers.
    std::fs::write(
        &codex_cfg,
        "# Codex settings\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other-mcp\"\nargs = [\"serve\"]\n",
    )
    .unwrap();
    parse_json(&run_cli(
        &dir,
        &[
            "agent",
            "connect",
            "codex",
            "--config-path",
            codex_cfg.to_str().unwrap(),
            "--json",
        ],
        &[],
    ));
    let toml_text = std::fs::read_to_string(&codex_cfg).unwrap();
    assert!(toml_text.contains("# Codex settings"));
    assert!(toml_text.contains("[mcp_servers.other]"));
    assert!(toml_text.contains("[mcp_servers.dynodoc]"));
    assert!(toml_text.contains(r#"args = ["mcp", "serve"]"#));
    assert!(!toml_text.contains("--write"));

    parse_json(&run_cli(
        &dir,
        &[
            "agent",
            "disconnect",
            "codex",
            "--config-path",
            codex_cfg.to_str().unwrap(),
            "--json",
        ],
        &[],
    ));
    let toml_after = std::fs::read_to_string(&codex_cfg).unwrap();
    assert!(toml_after.contains("[mcp_servers.other]"));
    assert!(!toml_after.contains("[mcp_servers.dynodoc]"));

    // 6. `agent list --json` returns all 7 supported clients.
    let listed = parse_json(&run_cli(
        &dir,
        &[
            "agent",
            "list",
            "--project-dir",
            dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    ));
    let slugs: Vec<&str> = listed["agents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["client"].as_str().unwrap())
        .collect();
    assert_eq!(
        slugs,
        [
            "claude-code",
            "claude-desktop",
            "codex",
            "cursor",
            "vscode",
            "windsurf",
            "antigravity"
        ]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn add_and_commit_support_rtf_tsv_csv_html_and_preserve_clean_json() {
    let dir = scratch("add-formats");
    parse_json(&run_cli(&dir, &["init", "--json"], &[]));

    let key = dir.join("dev.der");
    let kg = run_cli(
        &dir,
        &[
            "device",
            "keygen",
            "--plain",
            "--i-understand",
            "--out",
            key.to_str().unwrap(),
        ],
        &[],
    );
    assert!(kg.status.success());

    std::fs::write(
        dir.join("note.rtf"),
        r"{\rtf1\ansi Hello RTF\par Second line}",
    )
    .unwrap();
    std::fs::write(dir.join("table.tsv"), "Key\tVal\nA\t1\n").unwrap();
    std::fs::write(dir.join("data.csv"), "Name,Score\nAlice,99\n").unwrap();
    std::fs::write(dir.join("page.html"), "<h1>Title</h1><p>Body text</p>").unwrap();

    let added = parse_json(&run_cli(
        &dir,
        &[
            "add",
            "note.rtf",
            "table.tsv",
            "data.csv",
            "page.html",
            "--json",
        ],
        &[],
    ));
    assert_eq!(added["staged"].as_array().unwrap().len(), 4);

    let committed = parse_json(&run_cli(
        &dir,
        &["commit", "-m", "Add multi-format docs", "--json"],
        &[("DYNODOC_KEY", key.to_str().unwrap())],
    ));
    assert_eq!(committed["files"], 4);
    assert_eq!(committed["branch"], "main");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_serve_subcommand_and_integration_templates_are_valid_and_read_only() {
    let dir = scratch("mcp-serve");
    // `dynodoc mcp serve --help` works cleanly.
    let help = run_cli(&dir, &["mcp", "serve", "--help"], &[]);
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );

    // All new integration templates exist, parse cleanly, and stay read-only by default.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("integrations");
    for (rel, servers_key) in [
        ("cursor/mcp.json", "mcpServers"),
        ("vscode/mcp.json", "servers"),
        ("windsurf/mcp_config.json", "mcpServers"),
        ("antigravity/mcp_config.json", "mcpServers"),
    ] {
        let content = std::fs::read_to_string(root.join(rel)).unwrap();
        let val: Value = serde_json::from_str(&content).unwrap();
        let args = val[servers_key]["dynodoc"]["args"].as_array().unwrap();
        assert_eq!(args, &[json!("mcp"), json!("serve")], "{rel}");
    }
    let codex_toml = std::fs::read_to_string(root.join("codex/config.toml")).unwrap();
    assert!(codex_toml.contains("[mcp_servers.dynodoc]"));
    assert!(codex_toml.contains(r#"args = ["mcp", "serve"]"#));
    assert!(!codex_toml.contains("--write"));

    for client in ["cursor", "vscode", "codex", "windsurf", "antigravity"] {
        let readme = std::fs::read_to_string(root.join(client).join("README.md")).unwrap();
        assert!(
            readme.contains(&format!("dynodoc agent connect {client}")),
            "{client}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
