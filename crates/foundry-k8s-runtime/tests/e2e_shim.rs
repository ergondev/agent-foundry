//! End-to-end subprocess tests for the real `foundry-t3-shim` binary against a
//! local fake Kubernetes REST + WebSocket (`v5.channel.k8s.io`) API server.

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio_tungstenite::tungstenite::Message;

#[derive(Clone, Copy, PartialEq, Eq)]
enum FakeMode {
    CleanExitZero,
    PodVanished404AfterAttach,
    SlowCreatePodThenSigterm,
}

#[derive(Default)]
struct ServerState {
    secrets: BTreeMap<String, Value>,
    pods: BTreeMap<String, Value>,
    deleted_secrets: Vec<String>,
    deleted_pods: Vec<String>,
    pod_create_started: bool,
    attach_completed: bool,
}

async fn spawn_fake_k8s(mode: FakeMode) -> (String, Arc<Mutex<ServerState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let state = Arc::new(Mutex::new(ServerState::default()));
    let state_clone = state.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = state_clone.clone();
            tokio::spawn(async move {
                handle_conn(stream, st, mode).await;
            });
        }
    });

    (format!("http://{addr}"), state)
}

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<ServerState>>, mode: FakeMode) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or_default();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();

    let mut content_len = 0usize;
    let mut is_ws = false;
    let mut ws_key = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                content_len = vl.parse().unwrap_or(0);
            } else if kl == "upgrade" && vl.eq_ignore_ascii_case("websocket") {
                is_ws = true;
            } else if kl == "sec-websocket-key" {
                ws_key = vl.to_string();
            }
        }
    }

    if is_ws {
        handle_ws_attach(stream, &ws_key, state, mode).await;
        return;
    }

    let mut body = buf[header_end..].to_vec();
    while body.len() < content_len {
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);

    let path_only = path.split('?').next().unwrap_or(&path);
    let (status, resp_body) = route_rest(&method, path_only, &body, &state, mode).await;
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        resp_body.len(),
        resp_body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.flush().await;
}

async fn handle_ws_attach(
    mut stream: TcpStream,
    ws_key: &str,
    state: Arc<Mutex<ServerState>>,
    _mode: FakeMode,
) {
    // Perform RFC 6455 handshake with v5.channel.k8s.io subprotocol.
    let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(ws_key.as_bytes());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
    );
    if stream.write_all(resp.as_bytes()).await.is_err() {
        return;
    }
    let mut ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        tokio_tungstenite::tungstenite::protocol::Role::Server,
        None,
    )
    .await;

    // Wait briefly for the 1-byte stdin sync handshake frame.
    let _ = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;

    // Send stdout frame + channel 3 Status Success + close.
    let mut stdout_frame = vec![1u8];
    stdout_frame.extend_from_slice(b"hello-from-pod\n");
    let _ = ws.send(Message::Binary(stdout_frame.into())).await;

    let mut err_frame = vec![3u8];
    err_frame.extend_from_slice(br#"{"metadata":{},"status":"Success"}"#);
    let _ = ws.send(Message::Binary(err_frame.into())).await;
    let _ = ws.send(Message::Close(None)).await;

    if let Ok(mut st) = state.lock() {
        st.attach_completed = true;
    }
}

async fn route_rest(
    method: &str,
    path: &str,
    body: &[u8],
    state: &Arc<Mutex<ServerState>>,
    mode: FakeMode,
) -> (&'static str, String) {
    if method == "POST" && path.ends_with("/secrets") {
        let val: Value = serde_json::from_slice(body).unwrap_or_default();
        let name = val["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        state.lock().unwrap().secrets.insert(name, val.clone());
        return ("201 Created", val.to_string());
    }
    if method == "PATCH" && path.contains("/secrets/") {
        return ("200 OK", json!({"ok": true}).to_string());
    }
    if method == "DELETE" && path.contains("/secrets/") {
        let name = path.rsplit('/').next().unwrap_or_default().to_string();
        state.lock().unwrap().deleted_secrets.push(name);
        return ("200 OK", json!({"status": "Success"}).to_string());
    }
    if method == "POST" && path.ends_with("/pods") {
        let mut val: Value = serde_json::from_slice(body).unwrap_or_default();
        let name = val["metadata"]["name"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        val["metadata"]["uid"] = json!(format!("uid-{name}"));
        val["status"] = json!({"phase": "Running"});
        {
            let mut st = state.lock().unwrap();
            st.pods.insert(name, val.clone());
            st.pod_create_started = true;
        }
        if mode == FakeMode::SlowCreatePodThenSigterm {
            // Delay response so SIGTERM arrives mid-create_pod.
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
        return ("201 Created", val.to_string());
    }
    if method == "GET" && path.contains("/pods/") {
        let name = path.rsplit('/').next().unwrap_or_default().to_string();
        let st = state.lock().unwrap();
        let Some(mut pod) = st.pods.get(&name).cloned() else {
            return ("404 Not Found", json!({"status": "Failure"}).to_string());
        };
        if st.attach_completed {
            match mode {
                FakeMode::CleanExitZero => {
                    pod["status"] = json!({
                        "phase": "Succeeded",
                        "containerStatuses": [{
                            "name": "agent",
                            "state": { "terminated": { "exitCode": 0, "reason": "Completed" } }
                        }]
                    });
                }
                FakeMode::PodVanished404AfterAttach => {
                    return ("404 Not Found", json!({"status": "Failure"}).to_string());
                }
                FakeMode::SlowCreatePodThenSigterm => {}
            }
        }
        return ("200 OK", pod.to_string());
    }
    if method == "DELETE" && path.contains("/pods/") {
        let name = path.rsplit('/').next().unwrap_or_default().to_string();
        state.lock().unwrap().deleted_pods.push(name);
        return ("200 OK", json!({"status": "Success"}).to_string());
    }

    ("404 Not Found", json!({"status": "Failure"}).to_string())
}

fn temp_token_file() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("foundry-e2e-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("token");
    std::fs::write(&path, "test-sa-token").expect("write token");
    path
}

#[tokio::test]
async fn shim_exits_promptly_with_stdin_kept_open_and_cleans_up() {
    let (api_url, state) = spawn_fake_k8s(FakeMode::CleanExitZero).await;
    let token_path = temp_token_file();

    let mut child = Command::new(env!("CARGO_BIN_EXE_foundry-t3-shim"))
        .arg("--input-format")
        .arg("stream-json")
        .env("FOUNDRY_SHIM_PROVIDER", "claude")
        .env("FOUNDRY_K8S_NAMESPACE", "agent-e2e")
        .env("FOUNDRY_K8S_API_URL", &api_url)
        .env("FOUNDRY_K8S_ALLOW_INSECURE_HTTP", "true")
        .env("FOUNDRY_K8S_TOKEN_FILE", &token_path)
        .env("FOUNDRY_AGENT_IMAGE", "ghcr.io/ergondev/agent-runtime:v1")
        .env("ANTHROPIC_API_KEY", "sk-ant-e2e-secret")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shim");

    // Deliberately hold stdin open for the entire duration of the test.
    let _keep_stdin_open = child.stdin.take().expect("stdin piped");
    let start = Instant::now();
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("shim must exit promptly even when stdin stays open")
        .expect("wait");

    assert_eq!(status.code(), Some(0));
    assert!(start.elapsed() < Duration::from_secs(5));

    let st = state.lock().unwrap();
    assert_eq!(st.deleted_pods.len(), 1);
    assert_eq!(st.deleted_secrets.len(), 1);
}

#[tokio::test]
async fn shim_fails_closed_when_pod_vanishes_404_after_attach_success() {
    let (api_url, state) = spawn_fake_k8s(FakeMode::PodVanished404AfterAttach).await;
    let token_path = temp_token_file();

    let mut child = Command::new(env!("CARGO_BIN_EXE_foundry-t3-shim"))
        .arg("--input-format")
        .arg("stream-json")
        .env("FOUNDRY_SHIM_PROVIDER", "claude")
        .env("FOUNDRY_K8S_NAMESPACE", "agent-e2e")
        .env("FOUNDRY_K8S_API_URL", &api_url)
        .env("FOUNDRY_K8S_ALLOW_INSECURE_HTTP", "true")
        .env("FOUNDRY_K8S_TOKEN_FILE", &token_path)
        .env("FOUNDRY_AGENT_IMAGE", "ghcr.io/ergondev/agent-runtime:v1")
        .env("ANTHROPIC_API_KEY", "sk-ant-e2e-secret")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shim");

    let _keep_stdin_open = child.stdin.take();
    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("shim must not hang")
        .expect("wait");

    assert_eq!(
        status.code(),
        Some(1),
        "lost/evicted pod must fail closed (exit 1), never exit 0"
    );
    let st = state.lock().unwrap();
    assert_eq!(st.deleted_secrets.len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn sigterm_during_create_pod_deletes_secret_and_pod_without_hanging() {
    let (api_url, state) = spawn_fake_k8s(FakeMode::SlowCreatePodThenSigterm).await;
    let token_path = temp_token_file();

    let mut child = Command::new(env!("CARGO_BIN_EXE_foundry-t3-shim"))
        .arg("--input-format")
        .arg("stream-json")
        .env("FOUNDRY_SHIM_PROVIDER", "claude")
        .env("FOUNDRY_K8S_NAMESPACE", "agent-e2e")
        .env("FOUNDRY_K8S_API_URL", &api_url)
        .env("FOUNDRY_K8S_ALLOW_INSECURE_HTTP", "true")
        .env("FOUNDRY_K8S_TOKEN_FILE", &token_path)
        .env("FOUNDRY_AGENT_IMAGE", "ghcr.io/ergondev/agent-runtime:v1")
        .env("ANTHROPIC_API_KEY", "sk-ant-e2e-secret")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn shim");

    let _keep_stdin_open = child.stdin.take();
    let pid = child.id().expect("pid");

    // Wait until create_pod has been received by the fake server.
    let wait_deadline = Instant::now() + Duration::from_secs(5);
    while !state.lock().unwrap().pod_create_started {
        assert!(
            Instant::now() < wait_deadline,
            "timed out waiting for create_pod"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Send SIGTERM while create_pod is still in flight and stdin is open.
    let kill_status = Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .await
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .expect("shim must exit promptly after SIGTERM even with open stdin")
        .expect("wait");

    assert_eq!(status.code(), Some(143));

    let st = state.lock().unwrap();
    assert_eq!(
        st.deleted_pods.len(),
        1,
        "owned pod created before SIGTERM must be deleted"
    );
    assert_eq!(
        st.deleted_secrets.len(),
        1,
        "unowned secret created before SIGTERM must be deleted"
    );
}
