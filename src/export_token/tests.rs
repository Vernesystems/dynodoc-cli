use super::*;
use axum::{
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use chrono::Utc;
use std::collections::HashSet;

fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("dynodoc-export-tests-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fake_device_token() -> String {
    let footer = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(engine_shared::auth_wire::PROJECT_DEVICE_FOOTER_JSON);
    format!("v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.{footer}")
}

async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    (url, server)
}

#[tokio::test]
async fn account_and_device_confusion_rejected() {
    let tmp = scratch_dir();
    let dummy_doc = Uuid::new_v4();

    // 1. Device key file argument is rejected explicitly
    let key_file = tmp.join("device.key");
    std::fs::write(&key_file, b"secret").unwrap();
    let account_token_file = tmp.join("account_token");
    std::fs::write(&account_token_file, "account-token").unwrap();

    let opts_device_key = Options {
        remote: Some("http://127.0.0.1:5548/".into()),
        token_file: Some(account_token_file),
        token_stdin: false,
        key: Some(key_file),
        allow_loopback_http: true,
        action: Action::Status {
            document: dummy_doc,
            export_id: Uuid::new_v4(),
        },
    };
    let err = run(opts_device_key).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("device-only credentials are not accepted"),
        "got: {err}"
    );

    // 2. Project-device token in --token-file is rejected
    let device_token_file = tmp.join("device_token");
    std::fs::write(&device_token_file, fake_device_token()).unwrap();
    let opts_device_token = Options {
        remote: Some("http://127.0.0.1:5548/".into()),
        token_file: Some(device_token_file),
        token_stdin: false,
        key: None,
        allow_loopback_http: true,
        action: Action::Status {
            document: dummy_doc,
            export_id: Uuid::new_v4(),
        },
    };
    let err2 = run(opts_device_token).await.unwrap_err();
    assert!(
        err2.to_string()
            .contains("project-device tokens are rejected"),
        "got: {err2}"
    );

    // 3. No token provided
    let opts_no_token = Options {
        remote: Some("http://127.0.0.1:5548/".into()),
        token_file: None,
        token_stdin: false,
        key: None,
        allow_loopback_http: true,
        action: Action::Status {
            document: dummy_doc,
            export_id: Uuid::new_v4(),
        },
    };
    let err3 = run(opts_no_token).await.unwrap_err();
    assert!(
        err3.to_string().contains("provide account credential"),
        "got: {err3}"
    );

    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn existing_output_refusal_before_network() {
    let tmp = scratch_dir();
    let carrier_file = tmp.join("carrier.json");
    std::fs::write(&carrier_file, b"pre-existing content").unwrap();
    let tok_file = tmp.join("tok");
    std::fs::write(
        &tok_file,
        "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .unwrap();

    let opts = Options {
        remote: Some("http://127.0.0.1:5548/".into()),
        token_file: Some(tok_file),
        token_stdin: false,
        key: None,
        allow_loopback_http: true,
        action: Action::Mint {
            document: Uuid::new_v4(),
            out: carrier_file.clone(),
            revision: Some(1),
            nodes: vec!["node1".into()],
            idempotency_key: None,
        },
    };

    let err = run(opts).await.unwrap_err();
    assert!(
        err.to_string()
            .contains("output file already exists; will not overwrite"),
        "got: {err}"
    );
    assert_eq!(
        std::fs::read(&carrier_file).unwrap(),
        b"pre-existing content"
    );

    let _ = std::fs::remove_dir_all(tmp);
}

#[tokio::test]
async fn mock_http_mint_status_resolve_and_revoke_roundtrip() {
    let doc_id = Uuid::new_v4();
    let export_id = Uuid::new_v4();
    let creator_id = Uuid::new_v4();
    let now = Utc::now();

    let mint_resp = serde_json::json!({
        "format": CARRIER_FORMAT,
        "version": CARRIER_VERSION,
        "export_id": export_id,
        "document_id": doc_id,
        "revision": 3,
        "created_at": now,
        "mappings": [
            {"node_id": "01NODEA", "token": "tok-a"},
            {"node_id": "01NODEB", "token": "tok-b"},
        ],
    });
    let status_resp = serde_json::json!({
        "export_id": export_id,
        "document_id": doc_id,
        "revision": 3,
        "created_by": creator_id,
        "created_at": now,
        "revoked_at": serde_json::Value::Null,
        "token_count": 2,
    });
    let resolve_resp = serde_json::json!({
        "document_id": doc_id,
        "export_id": export_id,
        "items": [
            {"token": "tok-a", "node_id": "01NODEA", "deleted": false, "resolved": true},
            {"token": "tok-b", "node_id": "01NODEB", "deleted": false, "resolved": true},
        ],
    });
    let revoke_resp = serde_json::json!({
        "revoked": true,
        "export_id": export_id,
    });

    let router = Router::new()
        .route(
            &format!("/documents/{doc_id}/export-tokens"),
            post(move || {
                let mint_resp = mint_resp.clone();
                async move { Json(mint_resp) }
            }),
        )
        .route(
            &format!("/documents/{doc_id}/export-tokens/{export_id}"),
            get(move || {
                let status_resp = status_resp.clone();
                async move { Json(status_resp) }
            }),
        )
        .route(
            &format!("/documents/{doc_id}/export-tokens/resolve"),
            post(move || {
                let resolve_resp = resolve_resp.clone();
                async move { Json(resolve_resp) }
            }),
        )
        .route(
            &format!("/documents/{doc_id}/export-tokens/{export_id}/revoke"),
            post(move || {
                let revoke_resp = revoke_resp.clone();
                async move { Json(revoke_resp) }
            }),
        );

    let (url, server) = serve(router).await;
    let tmp = scratch_dir();
    let carrier_out = tmp.join("carrier.json");
    let token = "v4.local.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();

    let tok_file = tmp.join("tok");
    std::fs::write(&tok_file, &token).unwrap();

    run(Options {
        remote: Some(url.clone()),
        token_file: Some(tok_file.clone()),
        token_stdin: false,
        key: None,
        allow_loopback_http: true,
        action: Action::Mint {
            document: doc_id,
            out: carrier_out.clone(),
            revision: Some(3),
            nodes: vec!["01NODEA".into(), "01NODEB".into()],
            idempotency_key: None,
        },
    })
    .await
    .unwrap();

    let carrier: ExportTokensResponse =
        serde_json::from_slice(&std::fs::read(&carrier_out).unwrap()).unwrap();
    let mapped: HashSet<String> = carrier.mappings.iter().map(|m| m.node_id.clone()).collect();
    assert_eq!(carrier.export_id, export_id);
    assert!(mapped.contains("01NODEA") && mapped.contains("01NODEB"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&carrier_out)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    run(Options {
        remote: Some(url.clone()),
        token_file: Some(tok_file.clone()),
        token_stdin: false,
        key: None,
        allow_loopback_http: true,
        action: Action::Status {
            document: doc_id,
            export_id,
        },
    })
    .await
    .unwrap();

    run(Options {
        remote: Some(url.clone()),
        token_file: Some(tok_file.clone()),
        token_stdin: false,
        key: None,
        allow_loopback_http: true,
        action: Action::Resolve {
            document: doc_id,
            carrier: Some(carrier_out),
            export_id: None,
            tokens: vec![],
            legacy_ids: vec![],
        },
    })
    .await
    .unwrap();

    run(Options {
        remote: Some(url),
        token_file: Some(tok_file),
        token_stdin: false,
        key: None,
        allow_loopback_http: true,
        action: Action::Revoke {
            document: doc_id,
            export_id,
            yes: true,
        },
    })
    .await
    .unwrap();

    server.abort();
    let _ = server.await;
    let _ = std::fs::remove_dir_all(tmp);
}
