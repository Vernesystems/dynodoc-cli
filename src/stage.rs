//! Everyday Git-like staging (`dynodoc add`), message commits (`dynodoc commit -m`),
//! and project workspace setup (`dynodoc clone`) over the local SQLite repository.
//!
//! Files are converted into standard Dynodoc [`DocumentState`] trees (using the engine's
//! streaming OOXML reader for `.docx`, direct JSON for `.json` states, or heading/paragraph
//! parsing for `.md` / `.txt` / text files), written into the content-addressed object store,
//! and tracked in `.dynodoc/stage.json` beside `repo.sqlite` until committed.
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, ensure, Context as _};
use engine_core::{
    materializer::{DocumentState, MaterializedNode},
    ooxml::{
        docx::{Body, Paragraph},
        zip::{central_directory, data_offset, Inflater, ZipLimits},
    },
    repository::{local::LocalRepository, Commit, FileEntry, SignedCommit},
    shared_checkpoint::Address,
};
use engine_shared::{DocumentId, NodeId};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

const MAX_STAGE_FILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StageIndex {
    pub version: u32,
    pub entries: BTreeMap<String, StagedFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StagedFile {
    pub document: DocumentId,
    pub state: Address,
    pub kind: String,
    pub blocks: usize,
    pub size_bytes: u64,
}

pub fn stage_path_for(repo_path: &Path) -> PathBuf {
    repo_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join("stage.json")
}

pub fn load_stage(repo_path: &Path) -> anyhow::Result<StageIndex> {
    let path = stage_path_for(repo_path);
    if !path.is_file() {
        return Ok(StageIndex {
            version: 1,
            entries: BTreeMap::new(),
        });
    }
    let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
    let idx: StageIndex =
        serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))?;
    Ok(idx)
}

fn save_stage(repo_path: &Path, index: &StageIndex) -> anyhow::Result<()> {
    let path = stage_path_for(repo_path);
    if index.entries.is_empty() {
        if path.is_file() {
            let _ = std::fs::remove_file(&path);
        }
        return Ok(());
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(index)?)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// Normalize a user-supplied file path into a forward-slash repository key relative to `base`.
fn normalize_repo_path(path: &Path, base: &Path) -> anyhow::Result<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let rel = abs.strip_prefix(base).unwrap_or(path);
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                bail!(
                    "path '{}' climbs outside the working directory",
                    path.display()
                );
            }
            _ => {}
        }
    }
    ensure!(
        !parts.is_empty(),
        "invalid empty document path '{}'",
        path.display()
    );
    Ok(parts.join("/"))
}

fn build_paragraph_state(title: &str, paragraphs: Vec<Paragraph>) -> (DocumentState, usize) {
    let mut nodes = BTreeMap::new();
    let root_id = NodeId(ulid::Ulid::generate().to_string());
    nodes.insert(
        root_id.clone(),
        MaterializedNode {
            id: root_id.clone(),
            parent_id: None,
            node_type: "form".to_owned(),
            pos: "000000".to_owned(),
            current_fields: json!({ "label": title }),
            var_name: None,
            deleted: false,
        },
    );
    let items: Vec<Paragraph> = if paragraphs.is_empty() {
        vec![Paragraph {
            text: String::new(),
            level: 0,
        }]
    } else {
        paragraphs
    };
    let count = items.len();
    for (i, p) in items.into_iter().enumerate() {
        let id = NodeId(ulid::Ulid::generate().to_string());
        let content = if p.level > 0 {
            json!({
                "type": "heading",
                "attrs": { "level": p.level.clamp(1, 6) },
                "content": if p.text.is_empty() { json!([]) } else { json!([{ "type": "text", "text": p.text }]) }
            })
        } else {
            json!({
                "type": "paragraph",
                "content": if p.text.is_empty() { json!([]) } else { json!([{ "type": "text", "text": p.text }]) }
            })
        };
        let label: String = p.text.chars().take(120).collect();
        nodes.insert(
            id.clone(),
            MaterializedNode {
                id,
                parent_id: Some(root_id.clone()),
                node_type: "item".to_owned(),
                pos: format!("{i:08}"),
                current_fields: json!({ "label": label, "content": content }),
                var_name: None,
                deleted: false,
            },
        );
    }
    (
        DocumentState {
            nodes,
            ..Default::default()
        },
        count,
    )
}

async fn read_docx_paragraphs(bytes: &[u8]) -> anyhow::Result<Vec<Paragraph>> {
    let mut src = bytes;
    let entries = central_directory(&mut src, ZipLimits::default())
        .await
        .context("reading DOCX archive")?;
    let entry = entries
        .iter()
        .find(|e| e.name == "word/document.xml")
        .ok_or_else(|| anyhow!("DOCX file is missing word/document.xml"))?;
    let start = data_offset(&mut src, entry)
        .await
        .context("locating word/document.xml")? as usize;
    let end = start
        .checked_add(entry.compressed as usize)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| anyhow!("truncated DOCX entry word/document.xml"))?;
    let mut inflater = Inflater::new(entry);
    let mut body = Body::default();
    let mut out = Vec::new();
    for chunk in bytes[start..end].chunks(16 * 1024) {
        inflater.feed(chunk, &mut |plain| {
            body.feed(plain, false)?;
            out.extend(body.take());
            Ok(())
        })?;
    }
    body.feed(&[], true)?;
    out.extend(body.take());
    Ok(out)
}

fn parse_markdown_paragraphs(text: &str) -> Vec<Paragraph> {
    let mut out = Vec::new();
    let mut buf = Vec::new();
    let flush = |buf: &mut Vec<&str>, out: &mut Vec<Paragraph>| {
        if !buf.is_empty() {
            out.push(Paragraph {
                text: buf.join("\n"),
                level: 0,
            });
            buf.clear();
        }
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            flush(&mut buf, &mut out);
            continue;
        }
        let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
        if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
            flush(&mut buf, &mut out);
            out.push(Paragraph {
                text: trimmed[hashes + 1..].trim().to_owned(),
                level: hashes as u8,
            });
        } else {
            buf.push(line);
        }
    }
    flush(&mut buf, &mut out);
    out
}

/// Convert a local document file into a materialized [`DocumentState`].
pub async fn read_file_to_state(
    path: &Path,
) -> anyhow::Result<(DocumentState, String, usize, u64)> {
    let meta = std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    ensure!(meta.is_file(), "'{}' is not a file", path.display());
    ensure!(
        meta.len() <= MAX_STAGE_FILE_BYTES,
        "'{}' exceeds the {} MiB limit",
        path.display(),
        MAX_STAGE_FILE_BYTES / (1024 * 1024)
    );
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let title = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Untitled".to_owned());
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if ext == "docx" {
        let paragraphs = read_docx_paragraphs(&bytes).await?;
        let (state, count) = build_paragraph_state(&title, paragraphs);
        return Ok((state, "document".to_owned(), count, meta.len()));
    }
    if ext == "json" {
        if let Ok(state) = serde_json::from_slice::<DocumentState>(&bytes) {
            if !state.nodes.is_empty() {
                let count = state.nodes.len();
                return Ok((state, "state-json".to_owned(), count, meta.len()));
            }
        }
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        anyhow!(
            "'{}' is a binary file ({ext}); currently `dynodoc add` converts .docx, .md, .txt, .tex, .csv, and Dynodoc state .json files",
            path.display()
        )
    })?;
    let paragraphs = if matches!(ext.as_str(), "md" | "markdown") {
        parse_markdown_paragraphs(&text)
    } else {
        text.lines()
            .map(|l| Paragraph {
                text: l.to_owned(),
                level: 0,
            })
            .collect()
    };
    let (state, count) = build_paragraph_state(&title, paragraphs);
    Ok((state, "document".to_owned(), count, meta.len()))
}

async fn resolve_existing_repo(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
) -> anyhow::Result<(PathBuf, Uuid, PathBuf)> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let cfg = crate::config::Config::load_for(&cwd)?;
    let repo_path = repo_opt
        .or(cfg.repo)
        .or(crate::repository::discover_repo()?)
        .ok_or_else(|| anyhow!("no repository found in this folder — run `dynodoc init` first"))?;
    ensure!(
        repo_path.is_file(),
        "no repository database at {} — run `dynodoc init` first",
        repo_path.display()
    );
    let project = match project_opt.or(cfg.project) {
        Some(p) => p,
        None => crate::repository::inspect_project(&repo_path).await?,
    };
    Ok((repo_path, project, cwd))
}

async fn head_files_for_branch(
    repo: &LocalRepository,
    branch: &str,
) -> anyhow::Result<(Option<Address>, BTreeMap<String, FileEntry>)> {
    let Some(head) = repo.head(branch).await? else {
        return Ok((None, BTreeMap::new()));
    };
    let signed = repo.commit(&head.commit).await?;
    Ok((Some(head.commit), signed.commit.files))
}

/// Stage files into the local repository object store and `.dynodoc/stage.json`.
pub async fn run_add(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    paths: Vec<PathBuf>,
    reset: bool,
    list: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let (repo_path, project, cwd) = resolve_existing_repo(repo_opt, project_opt).await?;
    let mut index = load_stage(&repo_path)?;
    if reset {
        index.entries.clear();
        save_stage(&repo_path, &index)?;
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "staged": [] }))?
            );
        } else {
            println!("Cleared staged files.");
        }
        return Ok(());
    }
    if list || paths.is_empty() {
        if json_output {
            println!("{}", serde_json::to_string_pretty(&index)?);
        } else if index.entries.is_empty() {
            println!("No files staged. Run `dynodoc add <file>` to stage files for commit.");
        } else {
            for (path, entry) in &index.entries {
                let s = entry.state.as_str();
                println!(
                    "  {path}  ({} blocks, state {})",
                    entry.blocks,
                    &s[..s.len().min(12)]
                );
            }
        }
        return Ok(());
    }

    let cfg = crate::config::Config::load_for(&cwd)?;
    let branch = std::env::var("DYNODOC_BRANCH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(cfg.branch)
        .unwrap_or_else(|| "main".to_owned());
    let repo = LocalRepository::open(&repo_path, project).await?;
    let (_head_addr, head_files) = head_files_for_branch(&repo, &branch).await?;
    let mut added = Vec::new();

    for p in paths {
        let key = normalize_repo_path(&p, &cwd)?;
        let (state, kind, blocks, size_bytes) = read_file_to_state(&p).await?;
        let document = index
            .entries
            .get(&key)
            .map(|e| e.document)
            .or_else(|| head_files.get(&key).map(|f| f.document))
            .unwrap_or_else(|| DocumentId(Uuid::new_v4()));
        let (addr, _stats) = repo.write_state(document, &state).await?;
        let entry = StagedFile {
            document,
            state: addr.clone(),
            kind,
            blocks,
            size_bytes,
        };
        index.entries.insert(key.clone(), entry.clone());
        added.push((key, entry));
    }
    repo.close().await;
    save_stage(&repo_path, &index)?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "staged": added.iter().map(|(path, e)| json!({
                    "path": path,
                    "document": e.document.0,
                    "state": e.state,
                    "blocks": e.blocks,
                })).collect::<Vec<_>>()
            }))?
        );
    } else {
        for (path, entry) in added {
            let s = entry.state.as_str();
            println!(
                "staged {path} ({} block{}, state {})",
                entry.blocks,
                if entry.blocks == 1 { "" } else { "s" },
                &s[..s.len().min(12)]
            );
        }
    }
    Ok(())
}

/// Sign and store a commit from staged files (and any inline paths) using `-m <message>`.
#[allow(clippy::too_many_arguments)]
pub async fn run_message_commit(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    message: String,
    paths: Vec<PathBuf>,
    key_opt: Option<PathBuf>,
    update_branch: bool,
    branch_opt: Option<String>,
    json_output: bool,
) -> anyhow::Result<()> {
    let msg = message.trim().to_owned();
    ensure!(!msg.is_empty(), "commit message cannot be empty");
    if !paths.is_empty() {
        run_add(repo_opt.clone(), project_opt, paths, false, false, false).await?;
    }
    let (repo_path, project, cwd) = resolve_existing_repo(repo_opt, project_opt).await?;
    let mut index = load_stage(&repo_path)?;
    ensure!(
        !index.entries.is_empty(),
        "nothing staged to commit — run `dynodoc add <file>` first (or pass files: `dynodoc commit -m \"...\" <file>`)"
    );
    let cfg = crate::config::Config::load_for(&cwd)?;
    let branch_name = branch_opt
        .or_else(|| {
            std::env::var("DYNODOC_BRANCH")
                .ok()
                .filter(|v| !v.trim().is_empty())
        })
        .or(cfg.branch.clone())
        .unwrap_or_else(|| "main".to_owned());
    let key_path = key_opt
        .or_else(|| cfg.resolve_key(None))
        .ok_or_else(|| {
            anyhow!("no signing key configured — run `dynodoc login <URL>` or `dynodoc device keygen` first")
        })?;
    let signer = crate::signing::load_signer(&key_path)?;

    let repo = LocalRepository::open(&repo_path, project).await?;
    let (parent_addr, mut files) = head_files_for_branch(&repo, &branch_name).await?;
    for (path, entry) in &index.entries {
        files.insert(
            path.clone(),
            FileEntry {
                document: entry.document,
                state: entry.state.clone(),
            },
        );
    }
    let parents: Vec<Address> = parent_addr.iter().cloned().collect();
    let commit = Commit {
        sealed: None,
        version: 1,
        project,
        parents,
        files,
        author_key: String::new(),
        authored_at_ms: chrono::Utc::now().timestamp_millis(),
        message: msg.clone(),
        recovery: None,
        project_resolutions: Vec::new(),
        relocations: Vec::new(),
        merge_policy: None,
        same_file_resolutions: Vec::new(),
    };
    let signed = SignedCommit::sign(commit, &*signer)?;
    let commit_addr = repo.import_commit(&signed).await?;
    let mut head_json = None;
    if update_branch {
        let current = repo.head(&branch_name).await?;
        let head = match current {
            Some(prev) => {
                ensure!(
                    parent_addr.as_ref() == Some(&prev.commit),
                    "branch '{branch_name}' moved concurrently; retry the commit"
                );
                repo.compare_and_swap(&branch_name, Some(&prev), &commit_addr)
                    .await?
            }
            None => {
                repo.compare_and_swap(&branch_name, None, &commit_addr)
                    .await?
            }
        };
        head_json = Some(serde_json::to_value(head)?);
    }
    let file_count = index.entries.len();
    index.entries.clear();
    save_stage(&repo_path, &index)?;
    repo.close().await;

    if json_output {
        let mut out = json!({
            "commit": commit_addr,
            "message": msg,
            "files": file_count,
        });
        if let Some(h) = head_json {
            out["branch"] = json!(branch_name);
            out["head"] = h;
        }
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        let short = &commit_addr.as_str()[..commit_addr.as_str().len().min(12)];
        if update_branch {
            println!(
                "[{branch_name} {short}] {msg} ({file_count} file{})",
                if file_count == 1 { "" } else { "s" }
            );
        } else {
            println!(
                "Committed {short}: {msg} ({file_count} file{}, branch unchanged)",
                if file_count == 1 { "" } else { "s" }
            );
        }
    }
    Ok(())
}

/// Initialize a local project folder linked to a Dynodoc server and project UUID, signing in if needed.
#[allow(clippy::too_many_arguments)]
pub async fn run_clone(
    url: String,
    project: Uuid,
    dir: Option<PathBuf>,
    branch: Option<String>,
    allow_loopback_http: bool,
    no_browser: bool,
    quiet_output: bool,
    json_output: bool,
) -> anyhow::Result<()> {
    let cwd = std::env::current_dir().context("reading current working directory")?;
    let target_dir = match dir {
        Some(d) if d.is_absolute() => d,
        Some(d) => cwd.join(d),
        None => cwd.join(format!("dynodoc-{}", &project.to_string()[..8])),
    };
    std::fs::create_dir_all(&target_dir)
        .with_context(|| format!("creating {}", target_dir.display()))?;

    let cfg = crate::config::Config::load_for(&target_dir)?;
    let has_key_and_remote = cfg.remote.is_some() && cfg.resolve_key(None).is_some();
    if !has_key_and_remote {
        crate::login::run(
            crate::login::Options {
                url: Some(url.clone()),
                agent: false,
                keystore: false,
                passphrase: false,
                key: None,
                label: None,
                no_browser,
                allow_loopback_http,
            },
            false,
        )
        .await?;
    }

    let repo_dir = target_dir.join(".dynodoc");
    std::fs::create_dir_all(&repo_dir)?;
    let repo_path = repo_dir.join("repo.sqlite");
    let repo = LocalRepository::open(&repo_path, project).await?;
    repo.close().await;

    crate::config::set_key_for(&target_dir, false, "project", &project.to_string())?;
    if let Some(ref b) = branch {
        crate::config::set_key_for(&target_dir, false, "branch", b)?;
    }

    let updated_cfg = crate::config::Config::load_for(&target_dir)?;
    let remote_has_authority = updated_cfg
        .remote
        .as_deref()
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice::<crate::sync::http::Remote>(&b).ok())
        .is_some_and(|r| !r.public_key.trim().is_empty());

    let mut pulled = false;
    if remote_has_authority {
        let prev = std::env::current_dir()?;
        std::env::set_current_dir(&target_dir)?;
        let pull_res = crate::sync::run_with_options(
            crate::sync::Options {
                repo: Some(repo_path.clone()),
                project: Some(project),
                remote: None,
                token_file: None,
                refresh_token_file: None,
                key: None,
                journal: None,
                branch: branch.clone(),
                allow_loopback_http,
                accept_authority_break: None,
                transparency_policy: None,
                require_level: None,
                action: crate::sync::Action::Pull {
                    local_branch: branch.clone(),
                    expected: None,
                    expected_generation: None,
                },
            },
            quiet_output,
            json_output,
        )
        .await;
        let _ = std::env::set_current_dir(prev);
        match pull_res {
            Ok(()) => pulled = true,
            Err(e) => {
                if !quiet_output && !json_output {
                    eprintln!(
                        "Note: workspace initialized, but initial pull did not complete: {e}"
                    );
                }
            }
        }
    }

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "dir": target_dir,
                "repo": repo_path,
                "project": project,
                "url": url,
                "pulled": pulled,
                "receipt_authority": remote_has_authority,
            }))?
        );
    } else {
        println!("Initialized Dynodoc workspace in {}", target_dir.display());
        println!("  project: {project}");
        if !remote_has_authority {
            println!(
                "  note: this server does not have a signed receipt authority installed yet; `dynodoc api get projects/{project}/files` and `dynodoc mcp` work now, while signed history `pull`/`push` activates once enabled on the server."
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine_core::ooxml::zip::ZipWriter;
    use ring::signature::Ed25519KeyPair;

    #[tokio::test]
    async fn docx_and_markdown_stage_and_commit_without_manual_manifest() {
        let dir = std::env::temp_dir().join(format!("dynodoc-stage-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let repo_path = dir.join(".dynodoc").join("repo.sqlite");
        std::fs::create_dir_all(repo_path.parent().unwrap()).unwrap();
        let project = Uuid::new_v4();
        let repo = LocalRepository::open(&repo_path, project).await.unwrap();
        repo.close().await;

        let md = dir.join("notes.md");
        std::fs::write(&md, "# Overview\n\nFirst paragraph.\n\nSecond paragraph.\n").unwrap();

        let docx = dir.join("brief.docx");
        let mut zw = ZipWriter::new(Vec::new());
        let xml = b"<?xml version=\"1.0\"?><w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:t>Brief</w:t></w:r></w:p><w:p><w:r><w:t>Hello Word</w:t></w:r></w:p></w:body></w:document>";
        zw.start("word/document.xml", 6).await.unwrap();
        zw.write(xml).await.unwrap();
        let (docx_bytes, _) = zw.finish().await.unwrap();
        std::fs::write(&docx, docx_bytes).unwrap();

        let (md_state, md_kind, md_blocks, _) = read_file_to_state(&md).await.unwrap();
        assert_eq!(md_kind, "document");
        assert_eq!(md_blocks, 3);
        assert_eq!(md_state.nodes.len(), 4);

        let (docx_state, docx_kind, docx_blocks, _) = read_file_to_state(&docx).await.unwrap();
        assert_eq!(docx_kind, "document");
        assert_eq!(docx_blocks, 2);
        assert_eq!(docx_state.nodes.len(), 3);

        // Stage and commit directly using a temporary signing key.
        let key_path = dir.join("test.key");
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        crate::private_file::write_new(&key_path, pkcs8.as_ref()).unwrap();

        let repo = LocalRepository::open(&repo_path, project).await.unwrap();
        let doc_md = DocumentId(Uuid::new_v4());
        let (addr1, _) = repo.write_state(doc_md, &md_state).await.unwrap();
        repo.close().await;
        let mut idx = load_stage(&repo_path).unwrap();
        idx.entries.insert(
            "notes.md".into(),
            StagedFile {
                document: doc_md,
                state: addr1.clone(),
                kind: "document".into(),
                blocks: md_blocks,
                size_bytes: 42,
            },
        );
        save_stage(&repo_path, &idx).unwrap();
        assert!(stage_path_for(&repo_path).is_file());

        run_message_commit(
            Some(repo_path.clone()),
            Some(project),
            "Initial commit".into(),
            vec![],
            Some(key_path),
            true,
            Some("main".into()),
            true,
        )
        .await
        .unwrap();

        assert!(!stage_path_for(&repo_path).is_file());
        let repo = LocalRepository::open(&repo_path, project).await.unwrap();
        let head = repo.head("main").await.unwrap().expect("main head");
        let committed = repo.commit(&head.commit).await.unwrap();
        assert_eq!(committed.commit.message, "Initial commit");
        assert_eq!(committed.commit.files["notes.md"].document, doc_md);
        assert_eq!(committed.commit.files["notes.md"].state, addr1);
        repo.close().await;

        let _ = std::fs::remove_dir_all(&dir);
    }
}
