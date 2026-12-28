//! Exercise the process boundary used by JSON pipelines.

use axum::{routing::post, Json, Router};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::process::Command;

#[tokio::test]
async fn failed_commands_keep_json_on_stdout_and_diagnostics_on_stderr() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let import = json!({"status":"partial", "errors":["invalid record"]});
    let audit = json!({"ok":false,"webhook_ok":false});
    let app = Router::new()
        .route(
            "/api/v5/data/import",
            post({
                let v = import.clone();
                move || async move { Json(v) }
            }),
        )
        .route(
            "/api/v5/audit/export/test",
            post({
                let v = audit.clone();
                move || async move { Json(v) }
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let path = std::env::temp_dir().join(format!("relayx-ctl-{}.json", std::process::id()));
    std::fs::write(&path, r#"{"users":[]}"#).unwrap();
    for (args, response, summary) in [
        (
            vec!["backup", "import", "--input", path.to_str().unwrap()],
            import,
            "backup import incomplete",
        ),
        (
            vec!["audit-export", "test"],
            audit,
            "audit export test failed",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_relayx-ctl"))
            .args(["--json", "--url", &url])
            .args(args)
            .output()
            .await
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap(),
            response
        );
        assert_eq!(
            String::from_utf8(output.stderr).unwrap().trim(),
            format!("Error: {summary}")
        );
    }
    server.abort();
    std::fs::remove_file(path).unwrap();
}
