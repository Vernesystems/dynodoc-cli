//! Private export-carrier CLI: account-authenticated mint, status, resolve and revoke.
//!
//! Tokens are identity carriers, not bearer permissions. Raw tokens are generated
//! securely on the server and only stored as SHA-256 hashes in `export_node_token`.
//! The server's idempotency cache stores replayed responses during its cache window.
//! Carrier files are written with exclusive owner-only permissions (mode 0600 on Unix).
//! Raw tokens are never printed to standard output by default, and carriers are redacted
//! from diagnostics.

use anyhow::{anyhow, ensure, Context};
use clap::{Args, Subcommand};
use engine_shared::{
    auth_wire,
    export_tokens::{
        CreateExportTokensRequest, ExportDetailsResponse, ExportTokensResponse,
        ResolveExportTokensRequest, ResolveExportTokensResponse, RevokeExportResponse,
        CARRIER_FORMAT, CARRIER_VERSION, MAX_EXPORT_MAPPINGS,
    },
};
use reqwest::{header, Method, Url};
use serde_json::Value;
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};
use uuid::Uuid;

#[cfg(test)]
mod tests;

const MAX_CARRIER_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Args, Debug, Clone)]
pub struct Options {
    /// API server base URL or remote.json path (HTTPS; loopback HTTP requires --allow-loopback-http).
    #[arg(long, global = true, env = "DYNODOC_REMOTE")]
    pub remote: Option<String>,
    /// Private file containing the account access token.
    #[arg(
        long,
        global = true,
        value_name = "PATH",
        conflicts_with = "token_stdin"
    )]
    pub token_file: Option<PathBuf>,
    /// Read the account access token from standard input (piped).
    #[arg(long, global = true, conflicts_with = "token_file")]
    pub token_stdin: bool,
    /// Device key file: rejected explicitly because export token endpoints require account authentication.
    #[arg(long, global = true, env = "DYNODOC_KEY", value_name = "PATH")]
    pub key: Option<PathBuf>,
    /// Synthetic local tests only. HTTPS is required for non-loopback addresses.
    #[arg(long, global = true)]
    pub allow_loopback_http: bool,
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Action {
    /// Mint random per-export tokens mapped to nodes and write private carrier.
    Mint {
        /// Document ID (UUID).
        document: Uuid,
        /// Path to write the private versioned carrier JSON (exclusively created, mode 0600).
        #[arg(long)]
        out: PathBuf,
        /// Explicit checked revision in document history (defaults to current head).
        #[arg(long)]
        revision: Option<i64>,
        /// Explicit node ID to map (repeatable; if omitted, maps live nodes at revision).
        #[arg(long = "node", value_name = "NODE_ID")]
        nodes: Vec<String>,
        /// Explicit idempotency key for retries. Never auto-mint after a lost response.
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Inspect status and metadata of an export.
    Status {
        /// Document ID (UUID).
        document: Uuid,
        /// Export ID (UUID).
        export_id: Uuid,
    },
    /// Resolve export tokens and/or legacy block IDs to stable node targets.
    Resolve {
        /// Document ID (UUID).
        document: Uuid,
        /// Path to a versioned carrier JSON file to resolve.
        #[arg(long)]
        carrier: Option<PathBuf>,
        /// Export ID (UUID), required if resolving individual tokens without a carrier file.
        #[arg(long)]
        export_id: Option<Uuid>,
        /// Individual export token to resolve (repeatable).
        #[arg(long = "token", value_name = "TOKEN")]
        tokens: Vec<String>,
        /// Legacy node ID to resolve directly (repeatable), preserving spelling.
        #[arg(long = "legacy-id", value_name = "ID")]
        legacy_ids: Vec<String>,
    },
    /// Revoke an export, permanently preventing further token resolution.
    Revoke {
        /// Document ID (UUID).
        document: Uuid,
        /// Explicit export ID (UUID) to revoke.
        export_id: Uuid,
        /// Confirm permanent revocation without interactive prompt.
        #[arg(long)]
        yes: bool,
    },
}

pub struct Client {
    http: reqwest::Client,
    base: Url,
    authorization: header::HeaderValue,
}

impl Client {
    pub fn new(url_str: &str, token_raw: &str, loopback_ok: bool) -> anyhow::Result<Self> {
        let base = Url::parse(url_str).context("invalid API base URL")?;
        let is_loopback = base.host_str().is_some_and(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        });
        ensure!(
            base.scheme() == "https" || (loopback_ok && is_loopback && base.scheme() == "http"),
            "HTTPS is required (HTTP requires a loopback address and --allow-loopback-http)"
        );
        ensure!(
            base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "API URL must not contain credentials, query or fragment"
        );
        ensure!(
            base.path().ends_with('/'),
            "API base URL path must end with a trailing slash"
        );

        let clean_token = token_raw.trim();
        ensure!(
            !clean_token.is_empty()
                && clean_token.len() <= 16384
                && !clean_token.chars().any(char::is_whitespace),
            "invalid bearer token"
        );
        ensure!(
            !auth_wire::is_project_device_token(clean_token),
            "export token endpoints require account authentication; project-device tokens are rejected"
        );

        let mut auth_header = header::HeaderValue::from_str(&format!("Bearer {clean_token}"))
            .map_err(|_| anyhow!("invalid bearer token characters"))?;
        auth_header.set_sensitive(true);

        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .user_agent("dynodoc-cli/0.1")
            .build()?;

        Ok(Self {
            http,
            base,
            authorization: auth_header,
        })
    }

    async fn send_json<T: serde::de::DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> anyhow::Result<T> {
        let url = self.base.join(path.trim_start_matches('/'))?;
        let mut req = self
            .http
            .request(method, url)
            .header(header::AUTHORIZATION, &self.authorization);

        if let Some(key) = idempotency_key {
            req = req.header("Idempotency-Key", key);
        }

        if let Some(body_val) = body {
            let encoded = serde_json::to_vec(body_val)?;
            req = req
                .header(header::CONTENT_TYPE, "application/json")
                .body(encoded);
        }

        let response = req.send().await.map_err(|err| {
            let reason = if err.is_timeout() {
                "request timed out"
            } else if err.is_connect() {
                "DNS/connect or TLS error reaching remote"
            } else {
                "remote request failed"
            };
            anyhow!("{reason} at {path}")
        })?;

        let status = response.status();
        if !status.is_success() {
            let body_bytes = response.bytes().await.unwrap_or_default();
            let detail = summarize_error_body(&body_bytes[..body_bytes.len().min(1024)]);
            if detail.is_empty() {
                anyhow::bail!("remote HTTP {} at {path}", status.as_u16());
            } else {
                anyhow::bail!("remote HTTP {} at {path}: {detail}", status.as_u16());
            }
        }

        let bytes = response
            .bytes()
            .await
            .map_err(|_| anyhow!("failed to read response body from {path}"))?;
        ensure!(
            bytes.len() <= MAX_RESPONSE_BYTES,
            "response exceeds byte limit"
        );

        serde_json::from_slice(&bytes)
            .map_err(|e| anyhow!("failed to parse server JSON response: {e}"))
    }
}

fn summarize_error_body(bytes: &[u8]) -> String {
    let sanitize = |s: &str| -> String {
        s.chars()
            .filter(|c| !c.is_control() || *c == ' ')
            .take(200)
            .collect::<String>()
            .trim()
            .to_string()
    };
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) {
        let code = map.get("code").and_then(|v| v.as_str()).map(sanitize);
        let msg = map
            .get("error")
            .and_then(|v| v.as_str())
            .or_else(|| map.get("message").and_then(|v| v.as_str()))
            .map(sanitize);
        return match (code, msg) {
            (Some(c), Some(m)) if !c.is_empty() && !m.is_empty() => format!("{c}: {m}"),
            (Some(c), _) if !c.is_empty() => c,
            (_, Some(m)) if !m.is_empty() => m,
            _ => String::new(),
        };
    }
    String::new()
}

fn read_bounded(path: &Path, cap: usize) -> anyhow::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .with_context(|| format!("cannot open {}", path.display()))?
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= cap,
        "input file {} exceeds byte limit",
        path.display()
    );
    Ok(bytes)
}

fn resolve_api_url(options: &Options) -> anyhow::Result<String> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let raw = options
        .remote
        .as_deref()
        .or(cfg.remote.as_deref())
        .ok_or_else(|| anyhow!("--remote (or DYNODOC_REMOTE / config remote) is required"))?;
    crate::config::resolve_remote_url(raw, options.allow_loopback_http).map(|u| u.to_string())
}

fn resolve_account_token(options: &Options) -> anyhow::Result<String> {
    ensure!(
        options.key.is_none(),
        "export token endpoints require account authentication; device-only credentials are not accepted"
    );
    if let Some(ref path) = options.token_file {
        let bytes = read_bounded(path, 16384)?;
        let s = String::from_utf8(bytes).context("token file must contain valid UTF-8")?;
        return Ok(s.trim().to_owned());
    }
    if options.token_stdin {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(16385)
            .read_to_end(&mut bytes)
            .context("reading token from stdin")?;
        ensure!(bytes.len() <= 16384, "stdin token exceeds byte limit");
        let s = String::from_utf8(bytes).context("stdin token must contain valid UTF-8")?;
        let trimmed = s.trim();
        ensure!(!trimmed.is_empty(), "empty token on stdin");
        return Ok(trimmed.to_owned());
    }
    anyhow::bail!("provide account credential via --token-file FILE or --token-stdin")
}

#[cfg(test)]
pub async fn run(options: Options) -> anyhow::Result<()> {
    run_with_options(options, true).await
}

pub async fn run_with_options(options: Options, json_output: bool) -> anyhow::Result<()> {
    let url = resolve_api_url(&options)?;
    let token = resolve_account_token(&options)?;
    let client = Client::new(&url, &token, options.allow_loopback_http)?;

    match options.action {
        Action::Mint {
            document,
            out,
            revision,
            nodes,
            idempotency_key,
        } => {
            mint(
                &client,
                document,
                &out,
                revision,
                &nodes,
                idempotency_key.as_deref(),
            )
            .await
        }
        Action::Status {
            document,
            export_id,
        } => status(&client, document, export_id, json_output).await,
        Action::Resolve {
            document,
            carrier,
            export_id,
            tokens,
            legacy_ids,
        } => {
            resolve(
                &client,
                document,
                carrier.as_deref(),
                export_id,
                tokens,
                legacy_ids,
                json_output,
            )
            .await
        }
        Action::Revoke {
            document,
            export_id,
            yes,
        } => {
            if !yes {
                use std::io::{BufRead, IsTerminal, Write};
                ensure!(
                    std::io::stdin().is_terminal(),
                    "refusing to permanently revoke export {export_id} without --yes"
                );
                eprint!("Revoke export {export_id} on document {document}? [y/N]: ");
                let _ = std::io::stderr().flush();
                let mut answer = String::new();
                std::io::stdin().lock().read_line(&mut answer)?;
                let trimmed = answer.trim();
                ensure!(
                    trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes"),
                    "revocation cancelled by user"
                );
            }
            revoke(&client, document, export_id, json_output).await
        }
    }
}

async fn mint(
    client: &Client,
    document: Uuid,
    out: &Path,
    revision: Option<i64>,
    nodes: &[String],
    idempotency_key: Option<&str>,
) -> anyhow::Result<()> {
    ensure!(
        !out.exists(),
        "output file already exists; will not overwrite: {}",
        out.display()
    );

    let req = CreateExportTokensRequest {
        revision,
        node_ids: if nodes.is_empty() {
            None
        } else {
            Some(nodes.to_vec())
        },
        idempotency_key: idempotency_key.map(|k| k.to_string()),
    };

    let path = format!("documents/{document}/export-tokens");
    let resp: ExportTokensResponse = client
        .send_json(
            Method::POST,
            &path,
            Some(&serde_json::to_value(&req)?),
            idempotency_key,
        )
        .await?;

    // Validate carrier contract on response
    ensure!(
        resp.format == CARRIER_FORMAT,
        "contract failure: server returned unsupported carrier format '{}'",
        resp.format
    );
    ensure!(
        resp.version == CARRIER_VERSION,
        "contract failure: server returned unsupported carrier version {}",
        resp.version
    );
    ensure!(
        resp.document_id == document,
        "contract failure: document mismatch: requested {document}, got {}",
        resp.document_id
    );
    if let Some(rev) = revision {
        ensure!(
            resp.revision == rev,
            "contract failure: revision mismatch: requested {rev}, got {}",
            resp.revision
        );
    }
    if !nodes.is_empty() {
        let mapped_nodes: std::collections::HashSet<&str> =
            resp.mappings.iter().map(|m| m.node_id.as_str()).collect();
        for req_node in nodes {
            ensure!(
                mapped_nodes.contains(req_node.as_str()),
                "contract failure: requested node '{req_node}' not present in export mappings"
            );
        }
    }

    let carrier_bytes = serde_json::to_vec_pretty(&resp)?;
    ensure!(
        carrier_bytes.len() <= MAX_CARRIER_FILE_BYTES,
        "carrier JSON exceeds byte limit"
    );

    crate::private_file::write_new(out, &carrier_bytes)
        .with_context(|| format!("failed to write private carrier file at {}", out.display()))?;

    // Safe stdout: print safe IDs and counts only, never token maps
    println!("Minted export carrier:");
    println!("  Export ID:   {}", resp.export_id);
    println!("  Document ID: {}", resp.document_id);
    println!("  Revision:    {}", resp.revision);
    println!("  Mappings:    {}", resp.mappings.len());
    println!("  Created at:  {}", resp.created_at);
    println!("  Carrier:     {}", out.display());
    println!("Notice: Raw tokens are stored as hashes in document history; carrier written exclusively with private owner-only permissions.");

    Ok(())
}

async fn status(
    client: &Client,
    document: Uuid,
    export_id: Uuid,
    json: bool,
) -> anyhow::Result<()> {
    let path = format!("documents/{document}/export-tokens/{export_id}");
    let details: ExportDetailsResponse = client.send_json(Method::GET, &path, None, None).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&details)?);
    } else {
        println!("Export status:");
        println!("  Export ID:    {}", details.export_id);
        println!("  Document ID:  {}", details.document_id);
        println!("  Revision:     {}", details.revision);
        println!("  Creator:      {}", details.created_by);
        println!("  Created at:   {}", details.created_at);
        if let Some(revoked) = details.revoked_at {
            println!("  Revoked at:   {revoked}");
            println!("  Status:       REVOKED");
        } else {
            println!("  Status:       ACTIVE");
        }
        println!("  Token count:  {}", details.token_count);
    }
    Ok(())
}

async fn resolve(
    client: &Client,
    document: Uuid,
    carrier: Option<&Path>,
    export_id: Option<Uuid>,
    mut tokens: Vec<String>,
    legacy_ids: Vec<String>,
    json: bool,
) -> anyhow::Result<()> {
    let mut resolved_export_id = export_id;

    if let Some(carrier_path) = carrier {
        let bytes = read_bounded(carrier_path, MAX_CARRIER_FILE_BYTES)?;
        let parsed_carrier: ExportTokensResponse = serde_json::from_slice(&bytes)
            .context("failed to parse carrier file as versioned ExportTokensResponse")?;

        ensure!(
            parsed_carrier.format == CARRIER_FORMAT,
            "carrier file has unsupported format '{}'",
            parsed_carrier.format
        );
        ensure!(
            parsed_carrier.version == CARRIER_VERSION,
            "carrier file has unsupported version {}",
            parsed_carrier.version
        );
        ensure!(
            parsed_carrier.document_id == document,
            "carrier document ID mismatch: carrier is for {}, but document is {document}",
            parsed_carrier.document_id
        );

        if let Some(exp_id) = resolved_export_id {
            ensure!(
                exp_id == parsed_carrier.export_id,
                "explicit export ID mismatch with carrier file: {exp_id} != {}",
                parsed_carrier.export_id
            );
        } else {
            resolved_export_id = Some(parsed_carrier.export_id);
        }

        for m in parsed_carrier.mappings {
            tokens.push(m.token);
        }
    }

    let total_count = tokens.len() + legacy_ids.len();
    ensure!(
        total_count <= MAX_EXPORT_MAPPINGS,
        "resolve request exceeds maximum limit of {MAX_EXPORT_MAPPINGS} identifiers"
    );

    if !tokens.is_empty() {
        ensure!(
            resolved_export_id.is_some(),
            "export_id is required to resolve export tokens (provide via --carrier or --export-id)"
        );
    }

    let req = ResolveExportTokensRequest {
        format: Some(CARRIER_FORMAT.to_string()),
        version: Some(CARRIER_VERSION),
        export_id: resolved_export_id,
        tokens,
        legacy_ids,
    };

    let path = format!("documents/{document}/export-tokens/resolve");
    let resp: ResolveExportTokensResponse = client
        .send_json(
            Method::POST,
            &path,
            Some(&serde_json::to_value(&req)?),
            None,
        )
        .await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("Resolved targets ({}):", resp.items.len());
        for item in &resp.items {
            if let Some(ref legacy) = item.legacy_id {
                let status_str = if item.resolved {
                    if item.deleted {
                        "DELETED"
                    } else {
                        "LIVE"
                    }
                } else {
                    "UNRESOLVED"
                };
                let target = item.node_id.as_deref().unwrap_or("<none>");
                println!("  legacy:{legacy} -> {target} [{status_str}]");
            } else {
                let status_str = if item.resolved {
                    if item.deleted {
                        "DELETED"
                    } else {
                        "LIVE"
                    }
                } else {
                    "UNRESOLVED"
                };
                let target = item.node_id.as_deref().unwrap_or("<none>");
                println!("  token:<redacted> -> {target} [{status_str}]");
            }
        }
    }

    Ok(())
}

async fn revoke(
    client: &Client,
    document: Uuid,
    export_id: Uuid,
    json: bool,
) -> anyhow::Result<()> {
    let path = format!("documents/{document}/export-tokens/{export_id}/revoke");
    let resp: RevokeExportResponse = client.send_json(Method::POST, &path, None, None).await?;

    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
    } else {
        println!("Export revocation:");
        println!("  Export ID: {}", resp.export_id);
        println!("  Revoked:   {}", resp.revoked);
        println!("Notice: Export tokens under this export can no longer be resolved.");
    }
    Ok(())
}
