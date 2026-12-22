//! A local AI helper (MCP over stdio) for private/encrypted files:
//!
//! - By default, strictly read-only: decrypts the file in memory on this computer and answers
//!   read tools (`files`, `outline`, `read`, `find`, `status`). Nothing is written to disk and
//!   nothing goes online except ciphertext fetches.
//! - With opt-in `--allow-drafts`, also accepts `propose` (`propose_local_draft`) which writes
//!   an **uncommitted local draft/delta proposal** on disk strictly for human review and signing.
//!   The AI helper can NEVER commit, sign, approve, or push changes online.
use std::path::PathBuf;

use engine_core::{
    e2ee::delta,
    materializer::{DocumentState, MaterializedNode},
};
use engine_mcp::{Backend, CallContext, Tool, ToolCall, ToolOutput};
use engine_shared::NodeId;
use serde_json::{json, Map, Value};

/// Largest answer in characters, so one call cannot flood the assistant's context.
const MAX_ANSWER: usize = 64 * 1024;
const MAX_LOCAL_DRAFT_OPS: usize = 200;

pub struct SealedBackend {
    pub document: uuid::Uuid,
    pub name: String,
    pub state: DocumentState,
    /// Opt-in flag enabling uncommitted local draft proposals on disk. Off by default.
    pub allow_drafts: bool,
    /// Directory where uncommitted local drafts are written when `allow_drafts` is true.
    pub draft_dir: Option<PathBuf>,
}

fn text_of(fields: &Value) -> String {
    match fields.get("label").or_else(|| fields.get("content")) {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

fn out(text: String) -> ToolOutput {
    let mut text = text;
    if text.len() > MAX_ANSWER {
        let mut cut = MAX_ANSWER;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n[truncated]");
    }
    ToolOutput {
        text,
        is_error: false,
        meta: None,
    }
}

fn refuse(text: &str) -> ToolOutput {
    ToolOutput {
        text: text.into(),
        is_error: true,
        meta: None,
    }
}

fn set_node_text(node: &mut MaterializedNode, new_text: &str) {
    let label: String = new_text.chars().take(120).collect();
    if let Some(obj) = node.current_fields.as_object_mut() {
        obj.insert("label".into(), json!(label));
        if obj.contains_key("content") {
            obj.insert(
                "content".into(),
                json!({
                    "type": "paragraph",
                    "content": if new_text.is_empty() { json!([]) } else { json!([{ "type": "text", "text": new_text }]) }
                }),
            );
        }
    } else {
        node.current_fields = json!({ "label": label });
    }
}

impl SealedBackend {
    /// Read-only constructor preserving existing callers verbatim.
    #[cfg(test)]
    pub fn read_only(document: uuid::Uuid, name: String, state: DocumentState) -> Self {
        Self {
            document,
            name,
            state,
            allow_drafts: false,
            draft_dir: None,
        }
    }

    /// Build and (unless `dry_run`) save an uncommitted local draft proposal on disk.
    /// Strictly local: never commits, signs, approves, or sends anything over the network.
    pub fn propose_local_draft(&self, args: &Map<String, Value>) -> ToolOutput {
        if !self.allow_drafts {
            return refuse(
                "This local AI helper is running in read-only mode. Restart with --allow-drafts to let it save local draft suggestions for your review.",
            );
        }
        let Some(ops) = args.get("ops").and_then(Value::as_array) else {
            return refuse("propose_local_draft needs a non-empty `ops` array");
        };
        if ops.is_empty() || ops.len() > MAX_LOCAL_DRAFT_OPS {
            return refuse("propose_local_draft expects between 1 and 200 operations");
        }
        let draft_name = args
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Local AI draft");
        let dry_run = args
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut proposed = self.state.clone();
        let mut summary_lines = Vec::new();
        for (idx, raw_op) in ops.iter().enumerate() {
            let Some(op) = raw_op.as_object() else {
                return refuse(&format!("operation {idx} must be an object"));
            };
            let kind = op.get("op").and_then(Value::as_str).unwrap_or("");
            match kind {
                "set_text" => {
                    let Some(target) = op.get("ref").and_then(Value::as_str) else {
                        return refuse(&format!("set_text op {idx} needs `ref`"));
                    };
                    let Some(text) = op.get("text").and_then(Value::as_str) else {
                        return refuse(&format!("set_text op {idx} needs `text`"));
                    };
                    let Some(node) = proposed.nodes.get_mut(&NodeId(target.into())) else {
                        return refuse(&format!("block `{target}` was not found"));
                    };
                    let before = text_of(&node.current_fields);
                    set_node_text(node, text);
                    summary_lines.push(format!("~ {target}: \"{before}\" -> \"{text}\""));
                }
                "replace" => {
                    let Some(target) = op.get("ref").and_then(Value::as_str) else {
                        return refuse(&format!("replace op {idx} needs `ref`"));
                    };
                    let Some(find) = op.get("find").and_then(Value::as_str) else {
                        return refuse(&format!("replace op {idx} needs `find`"));
                    };
                    let Some(with) = op.get("with").and_then(Value::as_str) else {
                        return refuse(&format!("replace op {idx} needs `with`"));
                    };
                    let Some(node) = proposed.nodes.get_mut(&NodeId(target.into())) else {
                        return refuse(&format!("block `{target}` was not found"));
                    };
                    let before = text_of(&node.current_fields);
                    if !before.contains(find) {
                        return refuse(&format!("text `{find}` not found in block `{target}`"));
                    }
                    let after = before.replacen(find, with, 1);
                    set_node_text(node, &after);
                    summary_lines.push(format!("~ {target}: \"{before}\" -> \"{after}\""));
                }
                "delete" => {
                    let Some(target) = op.get("ref").and_then(Value::as_str) else {
                        return refuse(&format!("delete op {idx} needs `ref`"));
                    };
                    let Some(node) = proposed.nodes.get_mut(&NodeId(target.into())) else {
                        return refuse(&format!("block `{target}` was not found"));
                    };
                    node.deleted = true;
                    summary_lines.push(format!("- {target} (marked removed)"));
                }
                "insert" => {
                    let text = op.get("text").and_then(Value::as_str).unwrap_or("");
                    let new_id = NodeId(ulid::Ulid::generate().to_string());
                    let parent_id = proposed
                        .nodes
                        .values()
                        .find(|n| n.parent_id.is_none())
                        .map(|n| n.id.clone());
                    let pos = format!("z{:08}", proposed.nodes.len());
                    let label: String = text.chars().take(120).collect();
                    proposed.nodes.insert(
                        new_id.clone(),
                        MaterializedNode {
                            id: new_id.clone(),
                            parent_id,
                            node_type: "item".into(),
                            pos,
                            current_fields: json!({
                                "label": label,
                                "content": {
                                    "type": "paragraph",
                                    "content": if text.is_empty() { json!([]) } else { json!([{ "type": "text", "text": text }]) }
                                }
                            }),
                            var_name: None,
                            deleted: false,
                        },
                    );
                    summary_lines.push(format!("+ {}: \"{text}\"", new_id.0));
                }
                other => {
                    return refuse(&format!(
                        "unsupported local draft operation `{other}` (use set_text, replace, delete, or insert)"
                    ));
                }
            }
        }

        // Compute semantic ULID delta locally using a local preview domain key.
        let local_preview_key = [0x44u8; 32];
        let Ok(doc_delta) = delta::diff(&local_preview_key, &self.state, &proposed) else {
            return refuse("could not compute local draft changes");
        };

        if dry_run {
            return out(format!(
                "Local draft preview (nothing saved, nothing sent online):\n{}",
                summary_lines.join("\n")
            ));
        }

        let Some(ref dir) = self.draft_dir else {
            return refuse("no local draft directory configured");
        };
        if let Err(err) = std::fs::create_dir_all(dir) {
            return refuse(&format!("could not create local draft folder: {err}"));
        }
        let draft_id = ulid::Ulid::generate().to_string();
        let draft_path = dir.join(format!("draft-{draft_id}.json"));
        let proposal = json!({
            "version": 1,
            "draft_id": draft_id,
            "document": self.document,
            "document_name": self.name,
            "title": draft_name,
            "committed": false,
            "pushed": false,
            "approved": false,
            "requires_human_review": true,
            "created_at": chrono::Utc::now().to_rfc3339(),
            "summary": summary_lines,
            "ops": ops,
            "delta": doc_delta,
            "proposed_state": proposed,
        });
        let Ok(bytes) = serde_json::to_vec_pretty(&proposal) else {
            return refuse("could not serialize local draft proposal");
        };
        if let Err(err) = crate::private_file::write_new(&draft_path, &bytes) {
            return refuse(&format!("could not write local draft proposal: {err}"));
        }
        out(format!(
            "Saved local draft proposal `{draft_name}` to {}\n{}\nNote: This draft stays strictly on this computer. Review it yourself, commit, and sign before anything syncs.",
            draft_path.display(),
            summary_lines.join("\n")
        ))
    }

    fn answer(&self, call: &ToolCall) -> ToolOutput {
        let live = || self.state.nodes.values().filter(|n| !n.deleted);
        match call.tool {
            Tool::Files => out(format!(
                "{}\t{}\t(private file, opened on this computer only)",
                self.document, self.name
            )),
            Tool::Outline => out(live()
                .map(|n| {
                    format!(
                        "{}\t{}\t{}",
                        n.id.0,
                        n.node_type,
                        n.parent_id.as_ref().map_or("-", |p| p.0.as_str())
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")),
            Tool::Read => {
                let refs: Vec<&str> = call
                    .args
                    .get("refs")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                out(live()
                    .filter(|n| refs.is_empty() || refs.contains(&n.id.0.as_str()))
                    .map(|n| format!("{}\t{}", n.id.0, text_of(&n.current_fields)))
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
            Tool::Find => {
                let Some(q) = call
                    .args
                    .get("q")
                    .and_then(Value::as_str)
                    .map(str::to_lowercase)
                else {
                    return refuse("find needs q");
                };
                out(live()
                    .filter(|n| text_of(&n.current_fields).to_lowercase().contains(&q))
                    .map(|n| format!("{}\t{}", n.id.0, text_of(&n.current_fields)))
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
            Tool::Status => out(json!({
                "file": self.document,
                "mode": if self.allow_drafts {
                    "local AI helper (local draft suggestions enabled; human must review and sign before syncing)"
                } else {
                    "local AI helper (read only)"
                },
                "allow_drafts": self.allow_drafts,
                "can_push": false,
                "can_approve": false,
            })
            .to_string()),
            Tool::Propose => self.propose_local_draft(&call.args),
            Tool::Submit => refuse(
                "Local AI helper cannot submit, approve, or push changes. Review the saved local draft yourself, then commit and sync.",
            ),
            _ => refuse(
                "This local AI helper only reads your private file on this computer (or saves uncommitted local drafts when --allow-drafts is enabled).",
            ),
        }
    }
}

impl Backend for SealedBackend {
    async fn call(&self, _ctx: CallContext, call: ToolCall) -> ToolOutput {
        tracing::info!(tool = ?call.tool, allow_drafts = self.allow_drafts, "local private-file AI helper call");
        self.answer(&call)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine_core::materializer::MaterializedNode;
    use engine_shared::NodeId;

    fn sample_state() -> DocumentState {
        let mut state = DocumentState::default();
        for (id, text, deleted) in [("A", "Revenue grew 5%.", false), ("B", "Gone", true)] {
            state.nodes.insert(
                NodeId(id.into()),
                MaterializedNode {
                    id: NodeId(id.into()),
                    parent_id: None,
                    node_type: "paragraph".into(),
                    pos: "a".into(),
                    current_fields: json!({"label": text}),
                    var_name: None,
                    deleted,
                },
            );
        }
        state
    }

    #[test]
    fn reads_and_finds_in_the_decrypted_file_and_refuses_writes_by_default() {
        let b = SealedBackend::read_only(uuid::Uuid::nil(), "Budget.docx".into(), sample_state());
        let call = |tool, args: Value| ToolCall {
            tool,
            args: args.as_object().cloned().unwrap_or_default(),
        };
        assert_eq!(
            b.answer(&call(Tool::Find, json!({"q": "revenue"}))).text,
            "A\tRevenue grew 5%."
        );
        assert_eq!(
            b.answer(&call(Tool::Read, json!({}))).text,
            "A\tRevenue grew 5%.",
            "deleted blocks are not read"
        );
        assert!(b.answer(&call(Tool::Propose, json!({}))).is_error);
        assert!(b.answer(&call(Tool::Submit, json!({}))).is_error);
    }

    #[test]
    fn allow_drafts_writes_uncommitted_local_draft_proposal_and_never_submits_or_pushes() {
        let dir = std::env::temp_dir().join(format!("dynodoc-ai-drafts-{}", uuid::Uuid::new_v4()));
        let b = SealedBackend {
            document: uuid::Uuid::from_u128(42),
            name: "Budget.docx".into(),
            state: sample_state(),
            allow_drafts: true,
            draft_dir: Some(dir.clone()),
        };
        let call = |tool, args: Value| ToolCall {
            tool,
            args: args.as_object().cloned().unwrap_or_default(),
        };

        // Dry run previews without writing any file.
        let preview = b.answer(&call(
            Tool::Propose,
            json!({
                "name": "Clarify revenue",
                "dry_run": true,
                "ops": [{"op": "set_text", "ref": "A", "text": "Revenue grew 8% in Q4."}]
            }),
        ));
        assert!(!preview.is_error, "{}", preview.text);
        assert!(preview.text.contains("Revenue grew 8% in Q4."));
        assert!(!dir.exists());

        // Real call writes an uncommitted local draft JSON for human review.
        let saved = b.answer(&call(
            Tool::Propose,
            json!({
                "name": "Clarify revenue",
                "ops": [{"op": "set_text", "ref": "A", "text": "Revenue grew 8% in Q4."}]
            }),
        ));
        assert!(!saved.is_error, "{}", saved.text);
        assert!(saved.text.contains("strictly on this computer"));

        let files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(files.len(), 1);
        let proposal: Value =
            serde_json::from_slice(&std::fs::read(files[0].path()).unwrap()).unwrap();
        assert_eq!(proposal["committed"], false);
        assert_eq!(proposal["pushed"], false);
        assert_eq!(proposal["approved"], false);
        assert_eq!(proposal["requires_human_review"], true);
        assert_eq!(
            proposal["proposed_state"]["nodes"]["A"]["current_fields"]["label"],
            "Revenue grew 8% in Q4."
        );
        assert!(
            !proposal["delta"]["ops"].as_array().unwrap().is_empty(),
            "semantic delta must capture the edit"
        );

        // Submit / auto-push MUST still be hard-refused even when allow_drafts is enabled.
        let submit = b.answer(&call(Tool::Submit, json!({"action": "submit"})));
        assert!(submit.is_error);
        assert!(submit.text.contains("cannot submit, approve, or push"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
