//! Everyday Git-like staging (`dynodoc add`), message commits (`dynodoc commit -m`),
//! and project workspace setup (`dynodoc clone`) over the local SQLite repository.
//!
//! Files are converted into standard Dynodoc [`DocumentState`] trees (using the engine's
//! streaming OOXML/XML reader for `.docx`, `.xlsx`, `.pptx`, `.odt`, `.ods`, `.odp`, direct JSON
//! for `.json` states, structured parsers for `.rtf`, `.html`/`.htm`, `.csv`, `.tsv`, `.md`, and
//! plain text), written into the content-addressed object store, and tracked in
//! `.dynodoc/stage.json` beside `repo.sqlite` until committed.
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, ensure, Context as _};
use engine_core::{
    materializer::{DocumentState, MaterializedNode},
    ooxml::{
        docx::{Body, Paragraph},
        xml::{Token, Tokenizer},
        zip::{central_directory, data_offset, Entry, Inflater, ZipLimits},
        OoxmlError,
    },
    repository::{local::LocalRepository, Commit, FileEntry, SignedCommit},
    shared_checkpoint::Address,
};
use engine_shared::{DocumentId, NodeId};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::ui::Ui;

const MAX_STAGE_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_XML_ENTRY_BYTES: usize = 32 * 1024 * 1024;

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
                pos: format!("{:08}", i + 1),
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

/// Separates the cells of a row until the row becomes a block.
const CELL: &str = "\u{1f}";

/// Sheets of rows, as the web spreadsheet stores them: a section per sheet, a cell per column.
/// `sheet` names the only sheet of a file that has no sheet names of its own.
fn build_sheet_state(
    title: &str,
    sheet: Option<&str>,
    rows: Vec<Paragraph>,
) -> (DocumentState, usize) {
    let (mut state, _) = build_paragraph_state(title, Vec::new());
    let root_id = state
        .nodes
        .values()
        .find(|n| n.parent_id.is_none())
        .map(|n| n.id.clone());
    state.nodes.retain(|_, n| n.parent_id.is_none());
    let mut sheets: Vec<(String, Vec<Vec<String>>)> = Vec::new();
    if let Some(name) = sheet {
        sheets.push((name.to_owned(), Vec::new()));
    }
    for row in rows {
        if sheet.is_none() && row.level > 0 {
            sheets.push((row.text, Vec::new()));
            continue;
        }
        if sheets.is_empty() {
            sheets.push(("Sheet 1".to_owned(), Vec::new()));
        }
        if let Some((_, rows)) = sheets.last_mut() {
            rows.push(row.text.split(CELL).map(str::to_owned).collect());
        }
    }
    let mut count = 0;
    let mut add = |parent: Option<NodeId>, node_type: &str, index: usize, fields| {
        let id = NodeId(ulid::Ulid::generate().to_string());
        state.nodes.insert(
            id.clone(),
            MaterializedNode {
                id: id.clone(),
                parent_id: parent,
                node_type: node_type.to_owned(),
                pos: format!("{:08}", index + 1),
                current_fields: fields,
                var_name: None,
                deleted: false,
            },
        );
        id
    };
    for (i, (name, rows)) in sheets.into_iter().enumerate() {
        let columns = rows.iter().map(Vec::len).max().unwrap_or(0).max(12);
        let section = add(
            root_id.clone(),
            "section",
            i,
            json!({ "label": name, "kind": "sheet", "columns": columns }),
        );
        for (j, row) in rows.into_iter().enumerate() {
            let fields: serde_json::Map<String, serde_json::Value> = row
                .into_iter()
                .enumerate()
                .map(|(c, cell)| (format!("cell_{c}"), json!(cell)))
                .collect();
            add(Some(section.clone()), "item", j, fields.into());
            count += 1;
        }
    }
    (state, count)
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

async fn extract_zip_entry(bytes: &[u8], entry: &Entry) -> anyhow::Result<Vec<u8>> {
    let mut src = bytes;
    let start = data_offset(&mut src, entry)
        .await
        .with_context(|| format!("locating ZIP entry {}", entry.name))? as usize;
    let end = start
        .checked_add(entry.compressed as usize)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| anyhow!("truncated ZIP entry {}", entry.name))?;
    let mut inflater = Inflater::new(entry);
    let mut out = Vec::new();
    for chunk in bytes[start..end].chunks(16 * 1024) {
        inflater.feed(chunk, &mut |plain| {
            if out.len().saturating_add(plain.len()) > MAX_XML_ENTRY_BYTES {
                return Err(OoxmlError::Limit("archive entry exceeds size limit"));
            }
            out.extend_from_slice(plain);
            Ok(())
        })?;
    }
    Ok(out)
}

fn feed_xml_tokens(
    xml: &[u8],
    on: &mut impl FnMut(Token<'_>) -> Result<(), OoxmlError>,
) -> anyhow::Result<()> {
    let mut tokenizer = Tokenizer::default();
    let chunks: Vec<&[u8]> = xml.chunks(16 * 1024).collect();
    if chunks.is_empty() {
        tokenizer.feed(&[], true, on)?;
        return Ok(());
    }
    for (idx, chunk) in chunks.iter().enumerate() {
        tokenizer.feed(chunk, idx + 1 == chunks.len(), on)?;
    }
    Ok(())
}

fn trailing_number(name: &str) -> u32 {
    let stem = name.rsplit('/').next().unwrap_or(name);
    let stem = stem.strip_suffix(".xml").unwrap_or(stem);
    let digits: String = stem
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    digits.parse::<u32>().unwrap_or(u32::MAX)
}

async fn read_odt_paragraphs(bytes: &[u8]) -> anyhow::Result<Vec<Paragraph>> {
    let mut src = bytes;
    let entries = central_directory(&mut src, ZipLimits::default())
        .await
        .context("reading ODT archive")?;
    let entry = entries
        .iter()
        .find(|e| e.name == "content.xml")
        .ok_or_else(|| anyhow!("ODT file is missing content.xml"))?;
    let xml = extract_zip_entry(bytes, entry).await?;

    let mut out = Vec::new();
    let mut active_level: Option<u8> = None;
    let mut buf = String::new();
    feed_xml_tokens(&xml, &mut |token| {
        match token {
            Token::Start { name, empty, .. } => match name {
                "h" => {
                    let level = token
                        .attribute("outline-level")
                        .and_then(|v| v.parse::<u8>().ok())
                        .unwrap_or(1)
                        .clamp(1, 6);
                    if !empty {
                        active_level = Some(level);
                        buf.clear();
                    }
                }
                "p" => {
                    if !empty {
                        active_level = Some(0);
                        buf.clear();
                    }
                }
                "tab" if active_level.is_some() => buf.push('\t'),
                "line-break" if active_level.is_some() => buf.push('\n'),
                "s" if active_level.is_some() => {
                    let count = token
                        .attribute("c")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(1)
                        .clamp(1, 32);
                    for _ in 0..count {
                        buf.push(' ');
                    }
                }
                _ => {}
            },
            Token::Text(t) if active_level.is_some() => buf.push_str(&t),
            Token::End { name: "h" | "p" } => {
                if let Some(level) = active_level.take() {
                    let text = buf.trim().to_owned();
                    buf.clear();
                    if !text.is_empty() {
                        out.push(Paragraph { text, level });
                    }
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(out)
}

async fn read_ods_paragraphs(bytes: &[u8]) -> anyhow::Result<Vec<Paragraph>> {
    let mut src = bytes;
    let entries = central_directory(&mut src, ZipLimits::default())
        .await
        .context("reading ODS archive")?;
    let entry = entries
        .iter()
        .find(|e| e.name == "content.xml")
        .ok_or_else(|| anyhow!("ODS file is missing content.xml"))?;
    let xml = extract_zip_entry(bytes, entry).await?;

    let mut out = Vec::new();
    let mut in_row = false;
    let mut in_cell = false;
    let mut in_p = false;
    let mut cell_repeat: usize = 1;
    let mut cell_parts: Vec<String> = Vec::new();
    let mut p_buf = String::new();
    let mut row_cells: Vec<String> = Vec::new();

    feed_xml_tokens(&xml, &mut |token| {
        match token {
            Token::Start { name, empty, .. } => match name {
                "table" => {
                    if let Some(sheet) = token.attribute("name").filter(|s| !s.trim().is_empty()) {
                        out.push(Paragraph {
                            text: sheet.trim().to_owned(),
                            level: 2,
                        });
                    }
                }
                "table-row" if !empty => {
                    in_row = true;
                    row_cells.clear();
                }
                "table-cell" if in_row => {
                    cell_repeat = token
                        .attribute("number-columns-repeated")
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(1)
                        .clamp(1, 32);
                    if empty {
                        if !row_cells.is_empty() && cell_repeat <= 4 {
                            for _ in 0..cell_repeat {
                                row_cells.push(String::new());
                            }
                        }
                    } else {
                        in_cell = true;
                        cell_parts.clear();
                    }
                }
                "p" if in_cell && !empty => {
                    in_p = true;
                    p_buf.clear();
                }
                _ => {}
            },
            Token::Text(t) if in_p => p_buf.push_str(&t),
            Token::End { name } => match name {
                "p" if in_p => {
                    in_p = false;
                    let text = p_buf.trim().to_owned();
                    p_buf.clear();
                    if !text.is_empty() {
                        cell_parts.push(text);
                    }
                }
                "table-cell" if in_cell => {
                    in_cell = false;
                    let cell_text = cell_parts.join(" ");
                    cell_parts.clear();
                    if cell_text.is_empty() {
                        if !row_cells.is_empty() && cell_repeat <= 4 {
                            for _ in 0..cell_repeat {
                                row_cells.push(String::new());
                            }
                        }
                    } else {
                        for _ in 0..cell_repeat {
                            row_cells.push(cell_text.clone());
                        }
                    }
                }
                "table-row" if in_row => {
                    in_row = false;
                    while row_cells.last().is_some_and(|c| c.is_empty()) {
                        row_cells.pop();
                    }
                    if row_cells.iter().any(|c| !c.is_empty()) {
                        out.push(Paragraph {
                            text: row_cells.join(CELL),
                            level: 0,
                        });
                    }
                    row_cells.clear();
                }
                _ => {}
            },
            _ => {}
        }
        Ok(())
    })?;
    Ok(out)
}

async fn read_odp_paragraphs(bytes: &[u8]) -> anyhow::Result<Vec<Paragraph>> {
    let mut src = bytes;
    let entries = central_directory(&mut src, ZipLimits::default())
        .await
        .context("reading ODP archive")?;
    let entry = entries
        .iter()
        .find(|e| e.name == "content.xml")
        .ok_or_else(|| anyhow!("ODP file is missing content.xml"))?;
    let xml = extract_zip_entry(bytes, entry).await?;

    let mut out = Vec::new();
    let mut slide_num = 0usize;
    let mut active_level: Option<u8> = None;
    let mut buf = String::new();

    feed_xml_tokens(&xml, &mut |token| {
        match token {
            Token::Start { name, empty, .. } => match name {
                "page" => {
                    slide_num += 1;
                    let title = token
                        .attribute("name")
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_owned())
                        .unwrap_or_else(|| format!("Slide {slide_num}"));
                    out.push(Paragraph {
                        text: title,
                        level: 2,
                    });
                }
                "h" if !empty => {
                    active_level = Some(3);
                    buf.clear();
                }
                "p" if !empty => {
                    active_level = Some(0);
                    buf.clear();
                }
                "line-break" if active_level.is_some() => buf.push('\n'),
                "tab" if active_level.is_some() => buf.push('\t'),
                _ => {}
            },
            Token::Text(t) if active_level.is_some() => buf.push_str(&t),
            Token::End { name: "h" | "p" } => {
                if let Some(level) = active_level.take() {
                    let text = buf.trim().to_owned();
                    buf.clear();
                    if !text.is_empty() {
                        out.push(Paragraph { text, level });
                    }
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(out)
}

async fn read_xlsx_paragraphs(bytes: &[u8]) -> anyhow::Result<Vec<Paragraph>> {
    let mut src = bytes;
    let entries = central_directory(&mut src, ZipLimits::default())
        .await
        .context("reading XLSX archive")?;

    // Optional shared string table.
    let mut shared_strings: Vec<String> = Vec::new();
    if let Some(ss) = entries.iter().find(|e| e.name == "xl/sharedStrings.xml") {
        let xml = extract_zip_entry(bytes, ss).await?;
        let mut in_si = false;
        let mut in_t = false;
        let mut cur = String::new();
        feed_xml_tokens(&xml, &mut |token| {
            match token {
                Token::Start {
                    name: "si", empty, ..
                } if !empty => {
                    in_si = true;
                    cur.clear();
                }
                Token::Start {
                    name: "t", empty, ..
                } if in_si && !empty => in_t = true,
                Token::Text(t) if in_si && in_t => cur.push_str(&t),
                Token::End { name: "t" } => in_t = false,
                Token::End { name: "si" } if in_si => {
                    in_si = false;
                    shared_strings.push(std::mem::take(&mut cur));
                }
                _ => {}
            }
            Ok(())
        })?;
    }

    // Optional workbook sheet names.
    let mut sheet_names: Vec<String> = Vec::new();
    if let Some(wb) = entries.iter().find(|e| e.name == "xl/workbook.xml") {
        let xml = extract_zip_entry(bytes, wb).await?;
        feed_xml_tokens(&xml, &mut |token| {
            if let Token::Start { name: "sheet", .. } = token {
                if let Some(n) = token.attribute("name").filter(|s| !s.trim().is_empty()) {
                    sheet_names.push(n.trim().to_owned());
                }
            }
            Ok(())
        })?;
    }

    let mut sheets: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.name.starts_with("xl/worksheets/sheet") && e.name.ends_with(".xml"))
        .collect();
    sheets.sort_by_key(|e| (trailing_number(&e.name), e.name.as_str()));
    ensure!(!sheets.is_empty(), "XLSX file contains no worksheets");

    let mut out = Vec::new();
    for (idx, sheet) in sheets.into_iter().enumerate() {
        let heading = sheet_names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("Sheet {}", idx + 1));
        out.push(Paragraph {
            text: heading,
            level: 2,
        });
        let xml = extract_zip_entry(bytes, sheet).await?;
        let mut in_row = false;
        let mut cell_type = String::new();
        let mut in_v = false;
        let mut in_is = false;
        let mut in_t = false;
        let mut cell_buf = String::new();
        let mut row_cells: Vec<String> = Vec::new();

        feed_xml_tokens(&xml, &mut |token| {
            match token {
                Token::Start { name, empty, .. } => match name {
                    "row" if !empty => {
                        in_row = true;
                        row_cells.clear();
                    }
                    "c" if in_row && !empty => {
                        cell_type = token.attribute("t").unwrap_or("").to_owned();
                        cell_buf.clear();
                    }
                    "v" if in_row && !empty => in_v = true,
                    "is" if in_row && !empty => in_is = true,
                    "t" if in_is && !empty => in_t = true,
                    _ => {}
                },
                Token::Text(t) if in_v || (in_is && in_t) => cell_buf.push_str(&t),
                Token::End { name } => match name {
                    "v" => in_v = false,
                    "t" => in_t = false,
                    "is" => in_is = false,
                    "c" if in_row => {
                        let resolved = if cell_type == "s" {
                            cell_buf
                                .trim()
                                .parse::<usize>()
                                .ok()
                                .and_then(|i| shared_strings.get(i))
                                .cloned()
                                .unwrap_or_default()
                        } else {
                            cell_buf.trim().to_owned()
                        };
                        row_cells.push(resolved);
                        cell_buf.clear();
                        cell_type.clear();
                    }
                    "row" if in_row => {
                        in_row = false;
                        while row_cells.last().is_some_and(|c| c.is_empty()) {
                            row_cells.pop();
                        }
                        if row_cells.iter().any(|c| !c.is_empty()) {
                            out.push(Paragraph {
                                text: row_cells.join(CELL),
                                level: 0,
                            });
                        }
                        row_cells.clear();
                    }
                    _ => {}
                },
                _ => {}
            }
            Ok(())
        })?;
    }
    Ok(out)
}

async fn read_pptx_paragraphs(bytes: &[u8]) -> anyhow::Result<Vec<Paragraph>> {
    let mut src = bytes;
    let entries = central_directory(&mut src, ZipLimits::default())
        .await
        .context("reading PPTX archive")?;
    let mut slides: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.name.starts_with("ppt/slides/slide") && e.name.ends_with(".xml"))
        .collect();
    slides.sort_by_key(|e| (trailing_number(&e.name), e.name.as_str()));
    ensure!(!slides.is_empty(), "PPTX file contains no slides");

    let mut out = Vec::new();
    for (idx, slide) in slides.into_iter().enumerate() {
        out.push(Paragraph {
            text: format!("Slide {}", idx + 1),
            level: 2,
        });
        let xml = extract_zip_entry(bytes, slide).await?;
        let mut in_p = false;
        let mut in_t = false;
        let mut buf = String::new();
        feed_xml_tokens(&xml, &mut |token| {
            match token {
                Token::Start {
                    name: "p", empty, ..
                } if !empty => {
                    in_p = true;
                    buf.clear();
                }
                Token::Start {
                    name: "t", empty, ..
                } if in_p && !empty => in_t = true,
                Token::Start { name: "br", .. } if in_p => buf.push('\n'),
                Token::Text(t) if in_p && in_t => buf.push_str(&t),
                Token::End { name: "t" } => in_t = false,
                Token::End { name: "p" } if in_p => {
                    in_p = false;
                    let text = buf.trim().to_owned();
                    buf.clear();
                    if !text.is_empty() {
                        out.push(Paragraph { text, level: 0 });
                    }
                }
                _ => {}
            }
            Ok(())
        })?;
    }
    Ok(out)
}

fn parse_rtf_paragraphs(bytes: &[u8]) -> Vec<Paragraph> {
    const IGNORED_DESTINATIONS: &[&str] = &[
        "fonttbl",
        "colortbl",
        "stylesheet",
        "info",
        "pict",
        "object",
        "header",
        "headerl",
        "headerr",
        "headerf",
        "footer",
        "footerl",
        "footerr",
        "footerf",
        "listtable",
        "listoverridetable",
        "generator",
        "fldinst",
    ];
    let text = String::from_utf8_lossy(bytes);
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    let mut stack: Vec<(bool, usize)> = vec![(false, 1)]; // (skip_group, uc_skip)
    let mut cur = String::new();
    let mut out = Vec::new();
    let mut skip_chars: usize = 0;

    let flush = |cur: &mut String, out: &mut Vec<Paragraph>| {
        let trimmed = cur.trim().to_owned();
        cur.clear();
        if !trimmed.is_empty() {
            out.push(Paragraph {
                text: trimmed,
                level: 0,
            });
        }
    };

    while i < chars.len() {
        let ch = chars[i];
        let (skipping, uc) = *stack.last().unwrap_or(&(false, 1));
        match ch {
            '{' => {
                stack.push((skipping, uc));
                i += 1;
            }
            '}' => {
                if stack.len() > 1 {
                    stack.pop();
                }
                i += 1;
            }
            '\\' => {
                i += 1;
                if i >= chars.len() {
                    break;
                }
                let next = chars[i];
                match next {
                    '\\' | '{' | '}' => {
                        if !skipping {
                            cur.push(next);
                        }
                        i += 1;
                    }
                    '*' => {
                        if let Some(top) = stack.last_mut() {
                            top.0 = true;
                        }
                        i += 1;
                    }
                    '~' => {
                        if !skipping {
                            cur.push(' ');
                        }
                        i += 1;
                    }
                    '_' => {
                        if !skipping {
                            cur.push('-');
                        }
                        i += 1;
                    }
                    '\'' => {
                        i += 1;
                        if i + 1 < chars.len() {
                            let hex_str: String = [chars[i], chars[i + 1]].iter().collect();
                            if let Ok(b) = u8::from_str_radix(&hex_str, 16) {
                                if !skipping {
                                    cur.push(b as char);
                                }
                            }
                            i += 2;
                        }
                    }
                    '\r' | '\n' => {
                        if !skipping {
                            flush(&mut cur, &mut out);
                        }
                        i += 1;
                    }
                    c if c.is_ascii_alphabetic() => {
                        let start = i;
                        while i < chars.len() && chars[i].is_ascii_alphabetic() {
                            i += 1;
                        }
                        let word: String = chars[start..i].iter().collect();
                        let num_start = i;
                        if i < chars.len() && (chars[i] == '-' || chars[i].is_ascii_digit()) {
                            i += 1;
                            while i < chars.len() && chars[i].is_ascii_digit() {
                                i += 1;
                            }
                        }
                        let num_str: String = chars[num_start..i].iter().collect();
                        if i < chars.len() && chars[i] == ' ' {
                            i += 1;
                        }
                        if IGNORED_DESTINATIONS.contains(&word.as_str()) {
                            if let Some(top) = stack.last_mut() {
                                top.0 = true;
                            }
                        } else if !skipping {
                            match word.as_str() {
                                "par" | "line" => flush(&mut cur, &mut out),
                                "tab" => cur.push('\t'),
                                "uc" => {
                                    if let Ok(n) = num_str.parse::<usize>() {
                                        if let Some(top) = stack.last_mut() {
                                            top.1 = n.min(8);
                                        }
                                    }
                                }
                                "u" => {
                                    if let Ok(n) = num_str.parse::<i32>() {
                                        let code =
                                            if n < 0 { (n + 65536) as u32 } else { n as u32 };
                                        if let Some(u) = char::from_u32(code) {
                                            cur.push(u);
                                        }
                                        skip_chars = uc;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {
                        i += 1;
                    }
                }
            }
            '\r' | '\n' => {
                i += 1;
            }
            _ => {
                if skip_chars > 0 {
                    skip_chars -= 1;
                } else if !skipping {
                    cur.push(ch);
                }
                i += 1;
            }
        }
    }
    flush(&mut cur, &mut out);
    out
}

fn parse_delimited_paragraphs(raw: &str, delimiter: char) -> Vec<Paragraph> {
    let text = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut cell = String::new();
    let mut in_quotes = false;
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    cell.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cell.push(ch);
            }
        } else if ch == '"' && cell.is_empty() {
            in_quotes = true;
        } else if ch == delimiter {
            row.push(cell.trim().to_owned());
            cell.clear();
        } else if ch == '\r' || ch == '\n' {
            if ch == '\r' && chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            row.push(cell.trim().to_owned());
            cell.clear();
            if row.iter().any(|c| !c.is_empty()) {
                rows.push(std::mem::take(&mut row));
            } else {
                row.clear();
            }
        } else {
            cell.push(ch);
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell.trim().to_owned());
        if row.iter().any(|c| !c.is_empty()) {
            rows.push(row);
        }
    }

    rows.into_iter()
        .map(|cols| Paragraph {
            text: cols.join(CELL),
            level: 0,
        })
        .collect()
}

fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        if let Some(semi) = tail.find(';').filter(|&s| s <= 12) {
            let ent = &tail[..semi];
            let decoded = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                "ndash" => Some('\u{2013}'),
                "mdash" => Some('\u{2014}'),
                "hellip" => Some('\u{2026}'),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &tail[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = tail;
    }
    out.push_str(rest);
    out
}

fn parse_html_paragraphs(raw: &str) -> Vec<Paragraph> {
    let html = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let bytes = html.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut heading_level: u8 = 0;
    let mut skip_tag: Option<String> = None;

    let flush = |cur: &mut String, level: u8, out: &mut Vec<Paragraph>| {
        let decoded = decode_html_entities(cur);
        let collapsed: String = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
        cur.clear();
        if !collapsed.is_empty() {
            out.push(Paragraph {
                text: collapsed,
                level,
            });
        }
    };

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // HTML comment: <!-- ... -->
            if html[i..].starts_with("<!--") {
                if let Some(end) = html[i + 4..].find("-->") {
                    i = i + 4 + end + 3;
                    continue;
                }
                break;
            }
            if let Some(rel_end) = html[i..].find('>') {
                let raw_tag = html[i + 1..i + rel_end].trim();
                i += rel_end + 1;

                let is_closing = raw_tag.starts_with('/');
                let name = raw_tag
                    .trim_start_matches('/')
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();

                if let Some(ref skipping) = skip_tag {
                    if is_closing && &name == skipping {
                        skip_tag = None;
                    }
                    continue;
                }

                if !is_closing && matches!(name.as_str(), "script" | "style" | "noscript" | "head")
                {
                    if !raw_tag.ends_with('/') {
                        skip_tag = Some(name);
                    }
                    continue;
                }

                match name.as_str() {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        let lvl = name.as_bytes()[1] - b'0';
                        if is_closing {
                            flush(&mut cur, heading_level.max(lvl), &mut out);
                            heading_level = 0;
                        } else {
                            flush(&mut cur, heading_level, &mut out);
                            heading_level = lvl;
                        }
                    }
                    "p" | "div" | "li" | "tr" | "blockquote" | "pre" | "section" | "article"
                    | "header" | "footer" | "br" | "hr" => {
                        flush(&mut cur, heading_level, &mut out);
                        heading_level = 0;
                    }
                    "td" | "th"
                        if is_closing && !cur.trim().is_empty() && !cur.ends_with(" | ") =>
                    {
                        cur.push_str(" | ");
                    }
                    _ => {}
                }
                continue;
            }
        }

        if skip_tag.is_some() {
            i += 1;
            continue;
        }
        let next_lt = html[i..].find('<').map(|p| i + p).unwrap_or(bytes.len());
        cur.push_str(&html[i..next_lt]);
        i = next_lt;
    }
    flush(&mut cur, heading_level, &mut out);
    // Clean trailing " | " left by last table cell in a row.
    for p in &mut out {
        if let Some(trimmed) = p.text.strip_suffix(" |") {
            p.text = trimmed.trim_end().to_owned();
        }
    }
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

    match ext.as_str() {
        "docx" => {
            let paragraphs = read_docx_paragraphs(&bytes).await?;
            let (state, count) = build_paragraph_state(&title, paragraphs);
            return Ok((state, "document".to_owned(), count, meta.len()));
        }
        "odt" => {
            let paragraphs = read_odt_paragraphs(&bytes).await?;
            let (state, count) = build_paragraph_state(&title, paragraphs);
            return Ok((state, "document".to_owned(), count, meta.len()));
        }
        "ods" => {
            let paragraphs = read_ods_paragraphs(&bytes).await?;
            let (state, count) = build_sheet_state(&title, None, paragraphs);
            return Ok((state, "spreadsheet".to_owned(), count, meta.len()));
        }
        "odp" => {
            let paragraphs = read_odp_paragraphs(&bytes).await?;
            let (state, count) = build_paragraph_state(&title, paragraphs);
            return Ok((state, "presentation".to_owned(), count, meta.len()));
        }
        "xlsx" => {
            let paragraphs = read_xlsx_paragraphs(&bytes).await?;
            let (state, count) = build_sheet_state(&title, None, paragraphs);
            return Ok((state, "spreadsheet".to_owned(), count, meta.len()));
        }
        "pptx" => {
            let paragraphs = read_pptx_paragraphs(&bytes).await?;
            let (state, count) = build_paragraph_state(&title, paragraphs);
            return Ok((state, "presentation".to_owned(), count, meta.len()));
        }
        "rtf" => {
            let paragraphs = parse_rtf_paragraphs(&bytes);
            let (state, count) = build_paragraph_state(&title, paragraphs);
            return Ok((state, "document".to_owned(), count, meta.len()));
        }
        "json" => {
            if let Ok(state) = serde_json::from_slice::<DocumentState>(&bytes) {
                if !state.nodes.is_empty() {
                    let count = state.nodes.len();
                    return Ok((state, "state-json".to_owned(), count, meta.len()));
                }
            }
        }
        _ => {}
    }

    let text = String::from_utf8(bytes).map_err(|_| {
        anyhow!(
            "'{}' is a binary file ({ext}); `dynodoc add` supports .docx, .xlsx, .pptx, .odt, .ods, .odp, .rtf, .html/.htm, .csv, .tsv, .md, .txt, .tex, and Dynodoc state .json files",
            path.display()
        )
    })?;
    let (paragraphs, kind) = match ext.as_str() {
        "md" | "markdown" => (parse_markdown_paragraphs(&text), "document"),
        "csv" => (parse_delimited_paragraphs(&text, ','), "spreadsheet"),
        "tsv" => (parse_delimited_paragraphs(&text, '\t'), "spreadsheet"),
        "html" | "htm" => (parse_html_paragraphs(&text), "document"),
        _ => (
            text.lines()
                .map(|l| Paragraph {
                    text: l.to_owned(),
                    level: 0,
                })
                .collect(),
            "document",
        ),
    };
    let (state, count) = if kind == "spreadsheet" {
        build_sheet_state(&title, Some("Sheet 1"), paragraphs)
    } else {
        build_paragraph_state(&title, paragraphs)
    };
    Ok((state, kind.to_owned(), count, meta.len()))
}

pub(crate) async fn resolve_existing_repo(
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

pub(crate) async fn head_files_for_branch(
    repo: &LocalRepository,
    branch: &str,
) -> anyhow::Result<(Option<Address>, BTreeMap<String, FileEntry>)> {
    let Some(head) = repo.head(branch).await? else {
        return Ok((None, BTreeMap::new()));
    };
    let signed = repo.commit(&head.commit).await?;
    Ok((Some(head.commit), signed.commit.files))
}

/// Whether a lowercase file extension is supported for staging by `dynodoc add`.
pub(crate) fn is_supported_doc_ext(ext: &str) -> bool {
    matches!(
        ext,
        "docx"
            | "xlsx"
            | "pptx"
            | "odt"
            | "ods"
            | "odp"
            | "rtf"
            | "html"
            | "htm"
            | "csv"
            | "tsv"
            | "md"
            | "markdown"
            | "txt"
            | "tex"
            | "json"
    )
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
    let ui = Ui::stdout();
    if reset {
        index.entries.clear();
        save_stage(&repo_path, &index)?;
        if json_output {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "staged": [] }))?
            );
        } else {
            println!("{}", ui.ok("Cleared staged files."));
        }
        return Ok(());
    }
    if list || paths.is_empty() {
        if json_output {
            println!("{}", serde_json::to_string_pretty(&index)?);
        } else if index.entries.is_empty() {
            println!("{}", ui.info("No files staged."));
            println!("  {}", ui.next_step("dynodoc add <file>"));
        } else {
            let rows: Vec<Vec<String>> = index
                .entries
                .iter()
                .map(|(path, entry)| {
                    let s = entry.state.as_str();
                    vec![
                        format!("{} {}", ui.doc_chip(path), path),
                        entry.kind.clone(),
                        format!("{}", entry.blocks),
                        ui.dim(&s[..s.len().min(12)]),
                    ]
                })
                .collect();
            println!("{}", ui.table(&["Path", "Kind", "Blocks", "State"], &rows));
            println!();
            println!(
                "{}",
                ui.next_step("dynodoc commit -m \"Describe your changes\"")
            );
        }
        return Ok(());
    }

    let added = stage_paths_into(&repo_path, project, &cwd, paths, &mut index).await?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "staged": added.iter().map(|(path, e)| json!({
                    "path": path,
                    "document": e.document.0,
                    "state": e.state,
                    "kind": e.kind,
                    "blocks": e.blocks,
                })).collect::<Vec<_>>()
            }))?
        );
    } else {
        for (path, entry) in added {
            let s = entry.state.as_str();
            println!(
                "{}",
                ui.ok(&format!(
                    "Staged {} {} {}",
                    ui.bold(&path),
                    ui.dim(&format!(
                        "({}, {} block{}, state {})",
                        entry.kind,
                        entry.blocks,
                        if entry.blocks == 1 { "" } else { "s" },
                        &s[..s.len().min(12)]
                    )),
                    ""
                ))
                .trim_end()
            );
        }
        println!(
            "  {}",
            ui.next_step("dynodoc commit -m \"Describe your changes\"")
        );
    }
    Ok(())
}

fn branch_for(cwd: &Path) -> anyhow::Result<String> {
    let cfg = crate::config::Config::load_for(cwd)?;
    Ok(std::env::var("DYNODOC_BRANCH")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or(cfg.branch)
        .unwrap_or_else(|| "main".to_owned()))
}

/// The branch everyday commands work on when none is named.
pub(crate) fn current_branch() -> anyhow::Result<String> {
    branch_for(&std::env::current_dir()?)
}

/// `dynodoc diff` without versions: what changed in the files since they were added or committed.
pub(crate) async fn run_edited_diff(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    only: Option<String>,
    json_output: bool,
) -> anyhow::Result<()> {
    let (repo_path, project, cwd) = resolve_existing_repo(repo_opt, project_opt).await?;
    let repo = LocalRepository::open_read_only(&repo_path, project).await?;
    let branch = branch_for(&cwd)?;
    let files = saved_files(&repo, &repo_path, &branch).await?;
    if let Some(path) = &only {
        anyhow::ensure!(
            files.contains_key(path),
            "{path} has not been added yet; run `dynodoc add {path}`"
        );
    }
    let mut edited = edited_files(&repo, &repo_path, &branch).await?;
    edited.retain(|path| only.as_ref().is_none_or(|only| only == path));
    let folder = project_folder(&repo_path);
    let ui = crate::ui::Ui::stdout();
    let mut found = Vec::new();
    for path in edited {
        let entry = &files[&path];
        let saved = repo.read_state(entry.document, &entry.state).await?;
        let (read, _, _, _) = read_file_to_state(&folder.join(&path))
            .await
            .with_context(|| format!("cannot read {path}"))?;
        let now = crate::content::carry_over(&saved, read);
        let report = engine_core::repository::historical_diff::diff_states(
            &entry.state,
            &path,
            entry,
            &saved,
            &entry.state,
            &path,
            entry,
            &now,
        )
        .map_err(|e| anyhow::anyhow!("cannot compare {path}: {e}"))?;
        let changes = crate::content::readable_diff(&report.unified_diff);
        if !json_output {
            println!("{path}\n{}", ui.colorize_diff(&changes));
        }
        found.push(serde_json::json!({ "path": path, "changes": changes }));
    }
    repo.close().await;
    if json_output {
        println!("{}", serde_json::json!({ "edited": found }));
    } else if found.is_empty() {
        println!("{}", ui.info("Nothing has changed in your files."));
    }
    Ok(())
}

async fn stage_paths_into(
    repo_path: &Path,
    project: Uuid,
    cwd: &Path,
    paths: Vec<PathBuf>,
    index: &mut StageIndex,
) -> anyhow::Result<Vec<(String, StagedFile)>> {
    let cfg = crate::config::Config::load_for(cwd)?;
    let branch = branch_for(cwd)?;
    let repo = LocalRepository::open(repo_path, project).await?;
    let (_head_addr, head_files) = head_files_for_branch(&repo, &branch).await?;
    let local_pins = repo.list_local_bases().await?;
    let local_only_mode = cfg.local_originals_only.unwrap_or(false);
    let mut added = Vec::new();

    for p in paths {
        let key = normalize_repo_path(&p, cwd)?;
        let abs = if p.is_absolute() {
            p.clone()
        } else {
            cwd.join(&p)
        };
        let (state, kind, blocks, size_bytes) = read_file_to_state(&p).await?;
        let matched_pin = local_pins.iter().find(|pin| {
            Path::new(&pin.local_path) == abs
                || pin.local_path == key
                || pin.local_path == p.to_string_lossy()
        });
        // Edits are recorded against what is already saved, so untouched paragraphs stay the same.
        // For a file kept on this computer, that is the private copy rather than the sealed change.
        let saved = index
            .entries
            .get(&key)
            .map(|e| (e.document, e.state.clone()))
            .filter(|(document, _)| matched_pin.is_none_or(|pin| pin.document == *document))
            .or_else(|| match matched_pin {
                Some(pin) => pin.base_object.clone().map(|base| (pin.document, base)),
                None => head_files.get(&key).map(|f| (f.document, f.state.clone())),
            });
        let document = matched_pin
            .map(|pin| pin.document)
            .or_else(|| saved.as_ref().map(|(document, _)| *document))
            .unwrap_or_else(|| DocumentId(Uuid::new_v4()));
        let state = match &saved {
            Some((document, address)) if kind != "state-json" => {
                crate::content::carry_over(&repo.read_state(*document, address).await?, state)
            }
            _ => state,
        };
        let addr = if matched_pin.is_some() || local_only_mode {
            let (local_root, all_addrs) =
                crate::privacy::write_local_only_state(&repo, document, &state).await?;
            // Keep all plaintext DYNOTYP objects marked `local_only` so they never leak into
            // remote transfer inventory; preserve any existing starting base pin for delta diff.
            let (pin_path, base_root, base_obj) = match matched_pin {
                Some(pin) => (
                    pin.local_path.clone(),
                    pin.base_manifest_root.clone(),
                    pin.base_object.clone(),
                ),
                None => {
                    let (root_key, _, _) =
                        crate::privacy::load_or_init_privacy_key(repo_path, project)?;
                    let ledger_key =
                        crate::privacy::ledger_key_for(&root_key, project, document.0)?;
                    let root_hex = hex::encode(
                        engine_core::e2ee::delta::manifest_root(ledger_key.as_bytes(), &state)
                            .map_err(|e| anyhow!("{e}"))?,
                    );
                    (
                        abs.to_string_lossy().into_owned(),
                        root_hex,
                        Some(local_root.clone()),
                    )
                }
            };
            repo.pin_local_base(
                document,
                &pin_path,
                &base_root,
                base_obj.as_ref(),
                &all_addrs,
                chrono::Utc::now().timestamp_millis(),
            )
            .await?;
            local_root
        } else {
            let (a, _stats) = repo.write_state(document, &state).await?;
            a
        };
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
    save_stage(repo_path, index)?;
    Ok(added)
}

/// The project folder: the one holding `.dynodoc`, or the repository file's own folder.
pub(crate) fn project_folder(repo_path: &Path) -> PathBuf {
    let parent = |p: &Path| {
        p.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    };
    let folder = parent(repo_path);
    if folder.file_name().is_some_and(|n| n == ".dynodoc") {
        parent(&folder)
    } else {
        folder
    }
}

/// The last saved or added copy of every file, by path. A file kept on this computer is listed by
/// its private copy, because its commit holds only a sealed change.
async fn saved_files(
    repo: &LocalRepository,
    repo_path: &Path,
    branch: &str,
) -> anyhow::Result<BTreeMap<String, FileEntry>> {
    let folder = std::path::absolute(project_folder(repo_path))?;
    let (_, mut files) = head_files_for_branch(repo, branch).await?;
    for pin in repo.list_local_bases().await? {
        if let (Ok(path), Some(state)) = (
            normalize_repo_path(Path::new(&pin.local_path), &folder),
            pin.base_object,
        ) {
            let document = pin.document;
            files.insert(path, FileEntry { document, state });
        }
    }
    for (path, entry) in load_stage(repo_path)?.entries {
        files.insert(
            path,
            FileEntry {
                document: entry.document,
                state: entry.state,
            },
        );
    }
    Ok(files)
}

/// Files on disk whose words differ from what is staged or saved.
pub(crate) async fn edited_files(
    repo: &LocalRepository,
    repo_path: &Path,
    branch: &str,
) -> anyhow::Result<Vec<String>> {
    let folder = project_folder(repo_path);
    let files = saved_files(repo, repo_path, branch).await?;
    let mut edited = Vec::new();
    for (path, entry) in files {
        let file = folder.join(&path);
        if normalize_repo_path(Path::new(&path), &folder).ok().as_ref() != Some(&path)
            || !file.is_file()
        {
            continue;
        }
        // A file that cannot be read (open elsewhere, damaged) is worth a look too.
        let same = match read_file_to_state(&file).await {
            Ok((read, _, _, _)) => {
                let saved = repo.read_state(entry.document, &entry.state).await?;
                crate::content::carry_over(&saved, read) == saved
            }
            Err(_) => false,
        };
        if !same {
            edited.push(path);
        }
    }
    Ok(edited)
}

/// Stage files without printing to stdout (used by the interactive TUI).
pub(crate) async fn stage_files_quiet(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    paths: Vec<PathBuf>,
) -> anyhow::Result<Vec<(String, StagedFile)>> {
    let (repo_path, project, cwd) = resolve_existing_repo(repo_opt, project_opt).await?;
    let mut index = load_stage(&repo_path)?;
    stage_paths_into(&repo_path, project, &cwd, paths, &mut index).await
}

/// Clear all staged files without printing to stdout (used by the interactive TUI).
pub(crate) async fn unstage_all_quiet(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
) -> anyhow::Result<usize> {
    let (repo_path, _project, _cwd) = resolve_existing_repo(repo_opt, project_opt).await?;
    let mut index = load_stage(&repo_path)?;
    let removed = index.entries.len();
    index.entries.clear();
    save_stage(&repo_path, &index)?;
    Ok(removed)
}

/// Commit staged files without printing to stdout (used by the interactive TUI).
pub(crate) async fn commit_staged_quiet(
    repo_opt: Option<PathBuf>,
    project_opt: Option<Uuid>,
    message: String,
) -> anyhow::Result<(String, String, usize)> {
    let msg = message.trim().to_owned();
    ensure!(!msg.is_empty(), "commit message cannot be empty");
    let (repo_path, project, cwd) = resolve_existing_repo(repo_opt, project_opt).await?;
    let mut index = load_stage(&repo_path)?;
    ensure!(
        !index.entries.is_empty(),
        "nothing staged to commit — press `a` to stage a file first"
    );
    let cfg = crate::config::Config::load_for(&cwd)?;
    let branch_name = std::env::var("DYNODOC_BRANCH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or(cfg.branch.clone())
        .unwrap_or_else(|| "main".to_owned());
    let key_path = cfg.resolve_key(None).ok_or_else(|| {
        anyhow!("no signing key configured — sign in (`l`) or run `dynodoc device keygen` first")
    })?;
    let signer = crate::signing::load_signer(&key_path)?;
    let repo = LocalRepository::open(&repo_path, project).await?;
    let (parent_addr, mut files) = head_files_for_branch(&repo, &branch_name).await?;
    let parents: Vec<Address> = parent_addr.iter().cloned().collect();
    let mut use_zk_delta = cfg.local_originals_only.unwrap_or(false);
    if !use_zk_delta {
        for entry in index.entries.values() {
            if repo.get_local_base(entry.document).await?.is_some() {
                use_zk_delta = true;
                break;
            }
        }
    }
    let commit_addr = if use_zk_delta {
        crate::privacy::build_and_store_zk_delta_commit(
            &repo,
            &repo_path,
            project,
            parents,
            &index.entries,
            &msg,
            cfg.allow_compression.unwrap_or(true),
            &*signer,
        )
        .await?
    } else {
        for (path, entry) in &index.entries {
            files.insert(
                path.clone(),
                FileEntry {
                    document: entry.document,
                    state: entry.state.clone(),
                },
            );
        }
        let commit = Commit {
            sealed: None,
            zk_delta: None,
            version: 1,
            project,
            parents,
            files,
            author_key: String::new(),
            authored_at_ms: chrono::Utc::now().timestamp_millis(),
            message: msg,
            recovery: None,
            project_resolutions: Vec::new(),
            relocations: Vec::new(),
            merge_policy: None,
            same_file_resolutions: Vec::new(),
        };
        let signed = SignedCommit::sign(commit, &*signer)?;
        repo.import_commit(&signed).await?
    };
    let current = repo.head(&branch_name).await?;
    match current {
        Some(prev) => {
            ensure!(
                parent_addr.as_ref() == Some(&prev.commit),
                "branch '{branch_name}' moved concurrently; retry the commit"
            );
            repo.compare_and_swap(&branch_name, Some(&prev), &commit_addr)
                .await?;
        }
        None => {
            repo.compare_and_swap(&branch_name, None, &commit_addr)
                .await?;
        }
    }
    let file_count = index.entries.len();
    index.entries.clear();
    save_stage(&repo_path, &index)?;
    repo.close().await;
    let short = commit_addr.as_str()[..commit_addr.as_str().len().min(12)].to_owned();
    Ok((branch_name, short, file_count))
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
    let (repo_path, project, cwd) = resolve_existing_repo(repo_opt, project_opt).await?;
    let mut index = load_stage(&repo_path)?;
    if !paths.is_empty() {
        stage_paths_into(&repo_path, project, &cwd, paths, &mut index).await?;
    }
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
    let parents: Vec<Address> = parent_addr.iter().cloned().collect();
    let mut use_zk_delta = cfg.local_originals_only.unwrap_or(false);
    if !use_zk_delta {
        for entry in index.entries.values() {
            if repo.get_local_base(entry.document).await?.is_some() {
                use_zk_delta = true;
                break;
            }
        }
    }
    let commit_addr = if use_zk_delta {
        crate::privacy::build_and_store_zk_delta_commit(
            &repo,
            &repo_path,
            project,
            parents,
            &index.entries,
            &msg,
            cfg.allow_compression.unwrap_or(true),
            &*signer,
        )
        .await?
    } else {
        for (path, entry) in &index.entries {
            files.insert(
                path.clone(),
                FileEntry {
                    document: entry.document,
                    state: entry.state.clone(),
                },
            );
        }
        let commit = Commit {
            sealed: None,
            zk_delta: None,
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
        repo.import_commit(&signed).await?
    };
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
        let ui = Ui::stdout();
        let short = &commit_addr.as_str()[..commit_addr.as_str().len().min(12)];
        let plural = if file_count == 1 { "" } else { "s" };
        if update_branch {
            println!(
                "{}",
                ui.ok(&format!(
                    "[{} {}] {msg} ({file_count} file{plural})",
                    ui.cyan(&branch_name),
                    ui.bold(short),
                ))
            );
            println!("  {}", ui.next_step("dynodoc sync"));
        } else {
            println!(
                "{}",
                ui.ok(&format!(
                    "Committed {}: {msg} ({file_count} file{plural}, branch unchanged)",
                    ui.bold(short)
                ))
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
        let pull_res = crate::sync::run_reporting(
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
                action: Some(crate::sync::Action::Pull {
                    local_branch: branch.clone(),
                    expected: None,
                    expected_generation: None,
                }),
            },
            json_output,
            false,
        )
        .await;
        std::env::set_current_dir(prev)?;
        match pull_res {
            Ok(()) => pulled = true,
            Err(e) => {
                if !quiet_output && !json_output {
                    let ui_err = Ui::stderr();
                    eprintln!(
                        "{}",
                        ui_err.warn(&format!(
                            "Workspace initialized, but initial pull did not complete: {e}"
                        ))
                    );
                }
            }
        }
    }

    let branch_name = branch
        .or(updated_cfg.branch.clone())
        .unwrap_or_else(|| "main".to_owned());
    let repo = LocalRepository::open(&repo_path, project).await?;
    let (_, files) = head_files_for_branch(&repo, &branch_name).await?;
    let written =
        crate::content::write_documents(&repo, &target_dir, &BTreeMap::new(), &files).await?;
    repo.close().await;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "documents": written.new,
                "dir": target_dir,
                "repo": repo_path,
                "project": project,
                "url": url,
                "pulled": pulled,
                "receipt_authority": remote_has_authority,
            }))?
        );
    } else {
        let ui = Ui::stdout();
        println!(
            "{}",
            ui.ok(&format!(
                "Initialized Dynodoc workspace in {}",
                target_dir.display()
            ))
        );
        println!(
            "{}",
            ui.kv_panel(
                None,
                &[
                    ("project", project.to_string()),
                    ("server", url.clone()),
                    ("pulled", if pulled { "yes".into() } else { "no".into() }),
                    ("documents", written.new.len().to_string()),
                ]
            )
        );
        for line in written.notes() {
            println!("{}", ui.info(&line));
        }
        if !remote_has_authority {
            println!(
                "{}",
                ui.warn(
                    "This server is not set up for sending and receiving files with this tool yet, so nothing was downloaded. Ask the person who runs it to turn on history sync (`engine-admin install-ref-authority`), then run `dynodoc login` again. Until then, use the website."
                )
            );
        }
        println!(
            "  {}",
            ui.next_step(&format!("cd {} && dynodoc status", target_dir.display()))
        );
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

    async fn zip_bytes(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zw = ZipWriter::new(Vec::new());
        for (name, data) in parts {
            zw.start(name, 6).await.unwrap();
            zw.write(data).await.unwrap();
        }
        zw.finish().await.unwrap().0
    }

    fn rows(state: &DocumentState) -> Vec<String> {
        let mut items: Vec<_> = state
            .nodes
            .values()
            .filter(|n| n.node_type == "item")
            .collect();
        items.sort_by(|a, b| a.pos.cmp(&b.pos));
        items
            .into_iter()
            .map(|n| crate::content::block_text(&n.current_fields))
            .collect()
    }

    /// Adding an edited file again records only the edit, and written files read back unchanged.
    #[tokio::test]
    async fn a_file_kept_on_this_computer_keeps_untouched_blocks_and_shows_as_edited() {
        let dir = std::env::temp_dir().join(format!("dynodoc-private-stage-{}", Uuid::new_v4()));
        let repo_path = dir.join(".dynodoc").join("repo.sqlite");
        std::fs::create_dir_all(repo_path.parent().unwrap()).unwrap();
        std::fs::write(
            dir.join(".dynodoc").join("config.toml"),
            "local_originals_only = \"true\"\n",
        )
        .unwrap();
        let project = Uuid::new_v4();
        LocalRepository::open(&repo_path, project)
            .await
            .unwrap()
            .close()
            .await;
        let key_path = dir.join("test.key");
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        crate::private_file::write_new(&key_path, pkcs8.as_ref()).unwrap();
        let md = dir.join("notes.md");
        std::fs::write(&md, "First paragraph.\n\nSecond paragraph.\n").unwrap();

        let mut index = StageIndex::default();
        let add = stage_paths_into(&repo_path, project, &dir, vec![md.clone()], &mut index);
        let first = add.await.unwrap().remove(0).1;
        let signer = crate::signing::load_signer(&key_path).unwrap();
        let repo = LocalRepository::open(&repo_path, project).await.unwrap();
        crate::privacy::build_and_store_zk_delta_commit(
            &repo,
            &repo_path,
            project,
            vec![],
            &index.entries,
            "First",
            true,
            &*signer,
        )
        .await
        .unwrap();
        save_stage(&repo_path, &StageIndex::default()).unwrap();
        assert!(edited_files(&repo, &repo_path, "main")
            .await
            .unwrap()
            .is_empty());

        std::fs::write(&md, "First paragraph.\n\nSecond paragraph, edited.\n").unwrap();
        assert_eq!(
            edited_files(&repo, &repo_path, "main").await.unwrap(),
            ["notes.md"]
        );
        let mut index = StageIndex::default();
        let add = stage_paths_into(&repo_path, project, &dir, vec![md], &mut index);
        let second = add.await.unwrap().remove(0).1;
        assert_eq!(second.document, first.document);
        let before = repo.read_state(first.document, &first.state).await.unwrap();
        let after = repo
            .read_state(second.document, &second.state)
            .await
            .unwrap();
        assert_eq!(
            before.nodes.keys().collect::<Vec<_>>(),
            after.nodes.keys().collect::<Vec<_>>()
        );
        repo.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn adding_a_file_again_keeps_untouched_blocks() {
        let dir = std::env::temp_dir().join(format!("dynodoc-again-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, first, second) in [
            (
                "notes.md",
                "# Plan\n\nOne.\n\nTwo.\n\nThree.\n",
                "# Plan\n\nOne.\n\nNew.\n\nTwo, edited.\n\nThree.\n",
            ),
            (
                "budget.csv",
                "Item,Cost\nPens,4\nPaper,9\n",
                "Item,Cost\nPens,5\nInk,2\nPaper,9\n",
            ),
        ] {
            let file = dir.join(name);
            std::fs::write(&file, first).unwrap();
            let (saved, ..) = read_file_to_state(&file).await.unwrap();
            let (again, ..) = read_file_to_state(&file).await.unwrap();
            assert_eq!(crate::content::carry_over(&saved, again), saved, "{name}");

            std::fs::write(&file, second).unwrap();
            let (read, ..) = read_file_to_state(&file).await.unwrap();
            let expected = rows(&read);
            let merged = crate::content::carry_over(&saved, read);
            assert_eq!(rows(&merged), expected, "{name}");
            let changed = merged
                .nodes
                .iter()
                .filter(|(id, node)| saved.nodes.get(*id) != Some(node))
                .count();
            assert_eq!(changed, 2, "{name}: one edited block and one new block");

            for ending in ["docx", "md", "txt", "csv", "tsv"] {
                if name.ends_with(".csv") != matches!(ending, "csv" | "tsv") {
                    continue;
                }
                let out = dir.join(format!("copy.{ending}"));
                let bytes = crate::content::file_bytes(&out.to_string_lossy(), &merged)
                    .await
                    .unwrap()
                    .unwrap();
                std::fs::write(&out, bytes).unwrap();
                let (copy, ..) = read_file_to_state(&out).await.unwrap();
                assert_eq!(rows(&copy), expected, "{name} as {ending}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn state_labels(state: &DocumentState) -> Vec<String> {
        let mut items: Vec<_> = state
            .nodes
            .values()
            .filter(|n| n.node_type == "item")
            .collect();
        items.sort_by(|a, b| a.pos.cmp(&b.pos));
        items
            .into_iter()
            .filter_map(|n| n.current_fields["label"].as_str().map(str::to_owned))
            .collect()
    }

    #[tokio::test]
    async fn expanded_add_formats_rtf_tsv_csv_html_odt_ods_odp_xlsx_pptx() {
        let dir = std::env::temp_dir().join(format!("dynodoc-formats-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // RTF
        let rtf = dir.join("memo.rtf");
        std::fs::write(
            &rtf,
            r"{\rtf1\ansi{\fonttbl\f0 Arial;}Hello \b Dynodoc\b0!\par Second line with\tab tab.}",
        )
        .unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&rtf).await.unwrap();
        assert_eq!(kind, "document");
        assert_eq!(blocks, 2);
        assert_eq!(
            state_labels(&st),
            ["Hello Dynodoc!", "Second line with\ttab."]
        );

        // CSV with quoted comma
        let csv = dir.join("budget.csv");
        std::fs::write(&csv, "Item,Amount\n\"Widgets, Large\",42\nSprockets,18\n").unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&csv).await.unwrap();
        assert_eq!(kind, "spreadsheet");
        assert_eq!(blocks, 3);
        assert_eq!(
            rows(&st),
            ["Item | Amount", "Widgets, Large | 42", "Sprockets | 18"]
        );

        // TSV
        let tsv = dir.join("metrics.tsv");
        std::fs::write(&tsv, "Metric\tValue\nLatency\t12ms\n").unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&tsv).await.unwrap();
        assert_eq!(kind, "spreadsheet");
        assert_eq!(blocks, 2);
        assert_eq!(rows(&st), ["Metric | Value", "Latency | 12ms"]);

        // HTML (skips script/style/comments, decodes entities)
        let html = dir.join("spec.html");
        std::fs::write(
            &html,
            "<html><head><style>body{color:red}</style></head><body><!-- hidden --><h1>Spec &amp; Plan</h1><script>alert(1)</script><p>Ship &lt;v1&gt; safely.</p></body></html>",
        )
        .unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&html).await.unwrap();
        assert_eq!(kind, "document");
        assert_eq!(blocks, 2);
        assert_eq!(state_labels(&st), ["Spec & Plan", "Ship <v1> safely."]);

        // ODT
        let odt = dir.join("report.odt");
        let odt_xml = br#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0"><office:body><office:text><text:h text:outline-level="1">Quarterly Review</text:h><text:p>Revenue grew 20%.</text:p></office:text></office:body></office:document-content>"#;
        std::fs::write(&odt, zip_bytes(&[("content.xml", odt_xml)]).await).unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&odt).await.unwrap();
        assert_eq!(kind, "document");
        assert_eq!(blocks, 2);
        assert_eq!(state_labels(&st), ["Quarterly Review", "Revenue grew 20%."]);

        // ODS
        let ods = dir.join("sheet.ods");
        let ods_xml = br#"<?xml version="1.0"?><office:document-content xmlns:office="urn:o" xmlns:table="urn:t" xmlns:text="urn:x"><office:body><office:spreadsheet><table:table table:name="Q1"><table:table-row><table:table-cell><text:p>North</text:p></table:table-cell><table:table-cell><text:p>100</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet></office:body></office:document-content>"#;
        std::fs::write(&ods, zip_bytes(&[("content.xml", ods_xml)]).await).unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&ods).await.unwrap();
        assert_eq!(kind, "spreadsheet");
        assert_eq!(blocks, 1);
        assert_eq!(rows(&st), ["North | 100"]);

        // ODP
        let odp = dir.join("deck.odp");
        let odp_xml = br#"<?xml version="1.0"?><office:document-content xmlns:office="urn:o" xmlns:draw="urn:d" xmlns:text="urn:x"><office:body><office:presentation><draw:page draw:name="Intro"><text:p>Welcome aboard</text:p></draw:page></office:presentation></office:body></office:document-content>"#;
        std::fs::write(&odp, zip_bytes(&[("content.xml", odp_xml)]).await).unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&odp).await.unwrap();
        assert_eq!(kind, "presentation");
        assert_eq!(blocks, 2);
        assert_eq!(state_labels(&st), ["Intro", "Welcome aboard"]);

        // XLSX
        let xlsx = dir.join("model.xlsx");
        let wb_xml = br#"<?xml version="1.0"?><workbook><sheets><sheet name="Summary" sheetId="1"/></sheets></workbook>"#;
        let ss_xml =
            br#"<?xml version="1.0"?><sst><si><t>Region</t></si><si><t>EMEA</t></si></sst>"#;
        let s1_xml = br#"<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="inlineStr"><is><t>Sales</t></is></c></row><row r="2"><c r="A2" t="s"><v>1</v></c><c r="B2"><v>500</v></c></row></sheetData></worksheet>"#;
        std::fs::write(
            &xlsx,
            zip_bytes(&[
                ("xl/workbook.xml", wb_xml),
                ("xl/sharedStrings.xml", ss_xml),
                ("xl/worksheets/sheet1.xml", s1_xml),
            ])
            .await,
        )
        .unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&xlsx).await.unwrap();
        assert_eq!(kind, "spreadsheet");
        assert_eq!(blocks, 2);
        assert_eq!(rows(&st), ["Region | Sales", "EMEA | 500"]);
        assert!(st
            .nodes
            .values()
            .any(|n| n.node_type == "section" && n.current_fields["label"] == "Summary"));

        // PPTX
        let pptx = dir.join("pitch.pptx");
        let slide1 = br#"<?xml version="1.0"?><p:sld xmlns:p="urn:p" xmlns:a="urn:a"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Dynodoc Vision</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#;
        std::fs::write(&pptx, zip_bytes(&[("ppt/slides/slide1.xml", slide1)]).await).unwrap();
        let (st, kind, blocks, _) = read_file_to_state(&pptx).await.unwrap();
        assert_eq!(kind, "presentation");
        assert_eq!(blocks, 2);
        assert_eq!(state_labels(&st), ["Slide 1", "Dynodoc Vision"]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
