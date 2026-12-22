//! Document content as people see it: carrying unchanged paragraphs over when a file is added
//! again, readable comparisons, and writing saved documents back out as ordinary files.
use std::{
    collections::BTreeMap,
    io::Write as _,
    path::{Component, Path, PathBuf},
};

use anyhow::Context as _;
use engine_core::{
    materializer::{DocumentState, MaterializedNode},
    ooxml::{docx, zip::ZipWriter},
    repository::{local::LocalRepository, FileEntry},
};
use engine_shared::NodeId;
use serde_json::Value;

/// Largest comparison table built to line up paragraphs; larger edits are paired in order.
const MAX_ALIGN_CELLS: usize = 16_000_000;

fn rich_text(value: &Value, out: &mut String) {
    match value["type"].as_str() {
        Some("text") => out.push_str(value["text"].as_str().unwrap_or("")),
        Some("hardBreak") => out.push('\n'),
        _ => {
            let Some(children) = value["content"].as_array() else {
                return;
            };
            let separator = match value["type"].as_str() {
                Some("paragraph" | "heading") => "",
                Some("tableRow") => " | ",
                _ => "\n",
            };
            for (i, child) in children.iter().enumerate() {
                if i > 0 {
                    out.push_str(separator);
                }
                rich_text(child, out);
            }
        }
    }
}

/// The cells of a spreadsheet row, or `None` when the block is not a row.
fn cells(fields: &Value) -> Option<Vec<String>> {
    let map = fields.as_object()?;
    let mut found: BTreeMap<usize, String> = BTreeMap::new();
    for (key, value) in map {
        if let Some(column) = key.strip_prefix("cell_").and_then(|n| n.parse().ok()) {
            let text = match value {
                Value::String(s) => s.clone(),
                Value::Null => String::new(),
                other => other.to_string(),
            };
            found.insert(column, text);
        }
    }
    let last = found
        .iter()
        .filter(|(column, text)| **column < 1024 && !text.is_empty())
        .map(|(column, _)| *column)
        .max()?;
    Some(
        (0..=last)
            .map(|column| found.remove(&column).unwrap_or_default())
            .collect(),
    )
}

/// The words of one block, without any formatting.
pub(crate) fn block_text(fields: &Value) -> String {
    if let Some(row) = cells(fields) {
        return row.join(" | ");
    }
    if fields["content"].is_object() {
        let mut out = String::new();
        rich_text(&fields["content"], &mut out);
        return out;
    }
    fields["label"].as_str().unwrap_or("").to_owned()
}

fn heading_level(fields: &Value) -> u8 {
    if fields["content"]["type"] == "heading" {
        fields["content"]["attrs"]["level"]
            .as_u64()
            .and_then(|l| u8::try_from(l).ok())
            .unwrap_or(1)
    } else {
        0
    }
}

/// What makes two blocks "the same" when a file is read again: words and heading level.
fn signature(node: &MaterializedNode) -> String {
    let text = block_text(&node.current_fields);
    let words: Vec<&str> = text.split_whitespace().collect();
    format!(
        "{}\u{1}{}\u{1}{}",
        node.node_type,
        heading_level(&node.current_fields),
        words.join(" ")
    )
}

fn is_blank(node: &MaterializedNode) -> bool {
    node.node_type == "item" && block_text(&node.current_fields).trim().is_empty()
}

fn root(state: &DocumentState) -> Option<&MaterializedNode> {
    state
        .nodes
        .values()
        .find(|n| n.parent_id.is_none() && !n.deleted)
}

fn children(state: &DocumentState, parent: &NodeId) -> Vec<MaterializedNode> {
    let mut out: Vec<_> = state
        .nodes
        .values()
        .filter(|n| !n.deleted && n.parent_id.as_ref() == Some(parent))
        .cloned()
        .collect();
    out.sort_by(|a, b| a.pos.cmp(&b.pos).then_with(|| a.id.0.cmp(&b.id.0)));
    out
}

/// Pairs `(old, new)` in order: `Some/Some` is the same or an edited block, `Some/None` a removed
/// one and `None/Some` a new one.
fn align(old: &[String], new: &[String]) -> Vec<(Option<usize>, Option<usize>)> {
    let start = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let end = old[start..]
        .iter()
        .rev()
        .zip(new[start..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (a, b) = (&old[start..old.len() - end], &new[start..new.len() - end]);
    let mut out: Vec<_> = (0..start).map(|i| (Some(i), Some(i))).collect();

    let mut anchors = Vec::new();
    if a.len().saturating_mul(b.len()) <= MAX_ALIGN_CELLS {
        let width = b.len() + 1;
        let mut best = vec![0u32; (a.len() + 1) * width];
        for i in (0..a.len()).rev() {
            for j in (0..b.len()).rev() {
                best[i * width + j] = if a[i] == b[j] {
                    best[(i + 1) * width + j + 1] + 1
                } else {
                    best[(i + 1) * width + j].max(best[i * width + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < a.len() && j < b.len() {
            if a[i] == b[j] {
                anchors.push((i, j));
                i += 1;
                j += 1;
            } else if best[(i + 1) * width + j] >= best[i * width + j + 1] {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    anchors.push((a.len(), b.len()));
    let (mut i, mut j) = (0, 0);
    for (to_i, to_j) in anchors {
        while i < to_i || j < to_j {
            let left = (i < to_i).then_some(i + start);
            let right = (j < to_j).then_some(j + start);
            i += usize::from(left.is_some());
            j += usize::from(right.is_some());
            out.push((left, right));
        }
        if to_i < a.len() {
            out.push((Some(to_i + start), Some(to_j + start)));
            i = to_i + 1;
            j = to_j + 1;
        }
    }
    out.extend((0..end).map(|k| (Some(old.len() - end + k), Some(new.len() - end + k))));
    out
}

/// A position after `low` and, when given, before `high`.
fn position_between(low: &str, high: Option<&str>) -> Option<String> {
    let mut candidate = low.to_owned();
    for _ in 0..8 {
        let next = format!("{candidate}00000001");
        if high.is_none_or(|h| next.as_str() < h) {
            return Some(next);
        }
        candidate.push_str("00000000");
    }
    None
}

/// Give every block a position in list order, keeping the ones already in order.
fn place(nodes: &mut [MaterializedNode], kept: &[bool]) {
    let mut low = String::new();
    for i in 0..nodes.len() {
        if kept[i] && nodes[i].pos > low {
            low.clone_from(&nodes[i].pos);
            continue;
        }
        let high = (i + 1..nodes.len())
            .find(|j| kept[*j])
            .map(|j| nodes[j].pos.clone());
        let Some(pos) = position_between(&low, high.as_deref()) else {
            for (index, node) in nodes.iter_mut().enumerate() {
                node.pos = format!("{:08}", index + 1);
            }
            return;
        };
        nodes[i].pos.clone_from(&pos);
        low = pos;
    }
}

fn edited(old: &MaterializedNode, new: &MaterializedNode) -> MaterializedNode {
    let mut node = old.clone();
    if let (Some(fields), Some(read)) = (
        node.current_fields.as_object_mut(),
        new.current_fields.as_object(),
    ) {
        fields.retain(|key, _| !key.starts_with("cell_"));
        for (key, value) in read {
            fields.insert(key.clone(), value.clone());
        }
    }
    node
}

fn remove_tree(state: &mut DocumentState, id: &NodeId) {
    for child in children(state, id) {
        remove_tree(state, &child.id);
    }
    if let Some(node) = state.nodes.get_mut(id) {
        node.deleted = true;
    }
}

fn merge_children(out: &mut DocumentState, parent: &NodeId, read: &DocumentState, from: &NodeId) {
    let old = children(out, parent);
    let new = children(read, from);
    let signatures = |nodes: &[MaterializedNode]| nodes.iter().map(signature).collect::<Vec<_>>();
    let mut placed = Vec::new();
    let mut kept = Vec::new();
    let mut inner = Vec::new();
    for (a, b) in align(&signatures(&old), &signatures(&new)) {
        match (a.map(|i| &old[i]), b.map(|j| &new[j])) {
            (Some(before), Some(after)) if before.node_type == after.node_type => {
                let node = if signature(before) == signature(after) {
                    before.clone()
                } else {
                    edited(before, after)
                };
                inner.push((node.id.clone(), after.id.clone()));
                placed.push(node);
                kept.push(true);
            }
            (before, after) => {
                if let Some(before) = before {
                    // A picture or an empty line has no words to compare, so keep it.
                    if is_blank(before) {
                        placed.push(before.clone());
                        kept.push(true);
                    } else {
                        remove_tree(out, &before.id);
                    }
                }
                if let Some(after) = after {
                    let mut node = after.clone();
                    node.parent_id = Some(parent.clone());
                    inner.push((node.id.clone(), after.id.clone()));
                    placed.push(node);
                    kept.push(false);
                }
            }
        }
    }
    place(&mut placed, &kept);
    for node in placed {
        out.nodes.insert(node.id.clone(), node);
    }
    for (id, from) in inner {
        if !children(read, &from).is_empty() {
            merge_children(out, &id, read, &from);
        }
    }
}

/// `read` (a file just read from disk) expressed as an edit of `saved`: unchanged blocks keep
/// their identity, formatting and comments, so only real edits show up as changes.
pub(crate) fn carry_over(saved: &DocumentState, read: DocumentState) -> DocumentState {
    let (Some(old_root), Some(new_root)) = (root(saved), root(&read)) else {
        return read;
    };
    let mut out = saved.clone();
    let id = old_root.id.clone();
    merge_children(&mut out, &id, &read, &new_root.id);
    out
}

/// A comparison in words: one line per paragraph or row, without identifiers or JSON.
pub(crate) fn readable_diff(unified: &str) -> String {
    let mut lines: Vec<(char, String)> = Vec::new();
    for line in unified.lines() {
        if line.starts_with("---") || line.starts_with("+++") || line.starts_with('\\') {
            continue;
        }
        if line.starts_with("@@") {
            if !lines.is_empty() {
                lines.push(('.', "…".to_owned()));
            }
            continue;
        }
        let Some(mark) = line.chars().next().filter(|c| matches!(c, '+' | '-' | ' ')) else {
            continue;
        };
        let text = match line.find(": {").map(|at| &line[at + 2..]) {
            Some(json) => match serde_json::from_str::<Value>(json) {
                Ok(fields) => block_text(&fields),
                Err(_) => "(could not be shown)".to_owned(),
            },
            None => "(too long to show)".to_owned(),
        };
        let text = text.trim();
        lines.push((
            mark,
            if text.is_empty() {
                "(empty line)".to_owned()
            } else {
                text.replace('\n', " / ")
            },
        ));
    }
    let words = |mark: char| {
        let mut all: Vec<&str> = lines
            .iter()
            .filter(|(m, _)| *m == mark)
            .map(|(_, t)| t.as_str())
            .collect();
        all.sort_unstable();
        all
    };
    if words('-') == words('+') {
        return "Only formatting, order or other details changed. The words are the same.\n"
            .to_owned();
    }
    let mut out = String::new();
    for (mark, text) in lines {
        match mark {
            '.' => out.push_str("  …\n"),
            _ => out.push_str(&format!("{mark} {text}\n")),
        }
    }
    out
}

struct Line {
    text: String,
    cells: Vec<String>,
    level: u8,
    sheet: bool,
}

fn lines_of(state: &DocumentState) -> Vec<Line> {
    fn walk(state: &DocumentState, id: &NodeId, out: &mut Vec<Line>) {
        for node in children(state, id) {
            let sheet = node.node_type == "section";
            out.push(Line {
                text: if sheet {
                    node.current_fields["label"]
                        .as_str()
                        .unwrap_or("")
                        .to_owned()
                } else {
                    block_text(&node.current_fields)
                },
                cells: cells(&node.current_fields).unwrap_or_default(),
                level: if sheet {
                    2
                } else {
                    heading_level(&node.current_fields)
                },
                sheet,
            });
            walk(state, &node.id, out);
        }
    }
    let mut out = Vec::new();
    if let Some(root) = root(state) {
        walk(state, &root.id, &mut out);
    }
    out
}

fn delimited(lines: &[Line], delimiter: char) -> String {
    let mut out = String::new();
    let sheets = lines.iter().filter(|l| l.sheet).count();
    for line in lines {
        if line.sheet && sheets == 1 {
            continue;
        }
        let row = if line.cells.is_empty() {
            line.text.split(" | ").map(str::to_owned).collect()
        } else {
            line.cells.clone()
        };
        if row.iter().all(String::is_empty) {
            continue;
        }
        let quoted: Vec<String> = row
            .iter()
            .map(|cell| {
                if cell.contains([delimiter, '"', '\n', '\r']) {
                    format!("\"{}\"", cell.replace('"', "\"\""))
                } else {
                    cell.clone()
                }
            })
            .collect();
        out.push_str(&quoted.join(&delimiter.to_string()));
        out.push('\n');
    }
    out
}

/// Whether this tool can write a document with this file ending.
fn can_write(path: &str) -> bool {
    matches!(
        ending(path).as_str(),
        "docx" | "md" | "markdown" | "txt" | "csv" | "tsv"
    )
}

fn ending(path: &str) -> String {
    Path::new(path)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

/// The document as the bytes of an ordinary file, or `None` when its kind cannot be written here.
pub(crate) async fn file_bytes(
    path: &str,
    state: &DocumentState,
) -> anyhow::Result<Option<Vec<u8>>> {
    let lines = lines_of(state);
    Ok(Some(match ending(path).as_str() {
        "docx" => {
            let mut body = docx::DOCUMENT_HEAD.to_owned();
            for line in &lines {
                docx::paragraph_xml(&line.text, line.level, false, &mut body);
            }
            body.push_str(docx::DOCUMENT_TAIL);
            let mut zip = ZipWriter::new(Vec::new());
            for (name, data) in [
                ("[Content_Types].xml", docx::CONTENT_TYPES),
                ("_rels/.rels", docx::PACKAGE_RELS),
                ("word/document.xml", body.as_str()),
            ] {
                zip.start(name, 6).await?;
                zip.write(data.as_bytes()).await?;
            }
            zip.finish().await?.0
        }
        "md" | "markdown" => {
            let blocks: Vec<String> = lines
                .iter()
                .filter(|l| !l.text.trim().is_empty())
                .map(|l| match l.level {
                    0 => l.text.clone(),
                    level => format!("{} {}", "#".repeat(level.into()), l.text),
                })
                .collect();
            format!("{}\n", blocks.join("\n\n")).into_bytes()
        }
        "txt" => {
            let text: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
            format!("{}\n", text.join("\n")).into_bytes()
        }
        "csv" => delimited(&lines, ',').into_bytes(),
        "tsv" => delimited(&lines, '\t').into_bytes(),
        _ => return Ok(None),
    }))
}

/// Where a document of the project belongs on disk; `None` when its name could leave the folder
/// or cannot be a file name here.
fn target(folder: &Path, path: &str) -> Option<PathBuf> {
    let relative = Path::new(path);
    let ordinary = !path.is_empty()
        && !path.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
        && !path.chars().any(char::is_control)
        && relative.components().all(|c| match c {
            Component::Normal(name) => {
                let name = name.to_string_lossy();
                !name.eq_ignore_ascii_case(".dynodoc") && !name.ends_with(['.', ' '])
            }
            _ => false,
        });
    if !ordinary {
        return None;
    }
    // A link inside the folder must not lead a write somewhere else.
    let mut at = folder.to_path_buf();
    for component in relative.components() {
        at.push(component);
        if std::fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            return None;
        }
    }
    Some(at)
}

/// What happened to the project's documents on disk.
#[derive(Debug, Default)]
pub(crate) struct Written {
    pub new: Vec<String>,
    /// The team version changed, but the file already here was left alone.
    pub left: Vec<String>,
    /// Kinds of document this tool cannot write.
    pub unsupported: Vec<String>,
}

impl Written {
    /// What a person needs to know, one sentence each.
    pub(crate) fn notes(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.new.is_empty() {
            out.push(format!("Added to this folder: {}", self.new.join(", ")));
        }
        if !self.left.is_empty() {
            out.push(format!(
                "Changed by someone else, but your copy here was left as it is: {}. To get the new version, move your copy away and run `dynodoc sync` again.",
                self.left.join(", ")
            ));
        }
        if !self.unsupported.is_empty() {
            out.push(format!(
                "Not written here, open on the website instead: {}",
                self.unsupported.join(", ")
            ));
        }
        out
    }
}

/// Write the documents of the current version that are not on disk yet. An existing file is never
/// replaced: `before` is the version the folder had, used to name the files that are now behind.
pub(crate) async fn write_documents(
    repo: &LocalRepository,
    folder: &Path,
    before: &BTreeMap<String, FileEntry>,
    now: &BTreeMap<String, FileEntry>,
) -> anyhow::Result<Written> {
    let mut written = Written::default();
    for (path, entry) in now {
        let Some(file) = target(folder, path).filter(|_| can_write(path)) else {
            written.unsupported.push(path.clone());
            continue;
        };
        if file.exists() {
            if before.get(path).is_none_or(|old| old.state != entry.state) {
                written.left.push(path.clone());
            }
            continue;
        }
        let state = repo.read_state(entry.document, &entry.state).await?;
        let Some(bytes) = file_bytes(path, &state).await? else {
            continue;
        };
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
            .and_then(|mut f| f.write_all(&bytes))
            .with_context(|| format!("writing {}", file.display()))?;
        written.new.push(path.clone());
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn align_pairs_edits_and_finds_insertions() {
        let old = strings(&["a", "b", "c", "d"]);
        assert_eq!(
            align(&old, &strings(&["a", "new", "b", "C", "d"])),
            [
                (Some(0), Some(0)),
                (None, Some(1)),
                (Some(1), Some(2)),
                (Some(2), Some(3)),
                (Some(3), Some(4)),
            ]
        );
        assert_eq!(align(&[], &strings(&["a"])), [(None, Some(0))]);
        assert_eq!(align(&strings(&["a"]), &[]), [(Some(0), None)]);
    }

    #[test]
    fn positions_fit_between_neighbours() {
        for (low, high) in [
            ("", "00000001"),
            ("00000001", "00000002"),
            ("00000001", "0000000100000001"),
        ] {
            let pos = position_between(low, Some(high)).unwrap();
            assert!(low < pos.as_str() && pos.as_str() < high, "{pos}");
        }
        assert_eq!(position_between("", Some("0")), None);
    }

    #[test]
    fn a_comparison_reads_as_words() {
        let line = |text: &str| {
            format!(
                "01J: item pos=1 parent=01A: {}",
                serde_json::json!({"content":{"type":"paragraph","content":[{"type":"text","text":text}]},"label":text})
            )
        };
        let diff = format!(
            "--- a\n+++ b\n@@ -1 +1 @@\n {}\n-{}\n+{}\n",
            line("Same"),
            line("Old: {words}"),
            line("New words")
        );
        assert_eq!(
            readable_diff(&diff),
            "  Same\n- Old: {words}\n+ New words\n"
        );
    }

    #[test]
    fn document_names_cannot_leave_the_folder() {
        let folder = std::env::temp_dir();
        for bad in [
            "../a.md",
            "/a.md",
            "C:/a.md",
            "a/../../b.md",
            ".dynodoc/a.md",
            "a\\b.md",
            "",
        ] {
            assert!(target(&folder, bad).is_none(), "{bad}");
        }
        assert_eq!(
            target(&folder, "notes/a.md"),
            Some(folder.join("notes").join("a.md"))
        );
    }
}
