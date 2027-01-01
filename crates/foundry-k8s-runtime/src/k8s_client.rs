//! Minimal async Kubernetes REST + WebSocket (`v5.channel.k8s.io`) transport.
//!
//! Supports in-cluster ServiceAccount configuration (`KUBERNETES_SERVICE_HOST`,
//! `/var/run/secrets/kubernetes.io/serviceaccount/{token,ca.crt}`) as well as
//! explicit `FOUNDRY_K8S_*` overrides and an in-memory [`MockK8sTransport`] for tests.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use foundry_session::SessionError;
use futures_util::{SinkExt, StreamExt};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use rustls::RootCertStore;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, connect_async_tls_with_config};

const SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const K8S_WS_SUBPROTOCOL: &str = "v5.channel.k8s.io";

const CHANNEL_STDIN: u8 = 0;
const CHANNEL_STDOUT: u8 = 1;
const CHANNEL_STDERR: u8 = 2;
const CHANNEL_ERROR: u8 = 3;
const CHANNEL_CLOSE: u8 = 255;

use crate::pod_spec::LAUNCH_ID_ANNOTATION;

/// Outcome of an attached interactive Pod execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub exit_code: i32,
    pub failure_reason: Option<String>,
}

/// Pod phase + container termination snapshot read from Kubernetes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodStatusSnapshot {
    pub uid: Option<String>,
    pub phase: String,
    pub container_exit_code: Option<i32>,
    pub reason: Option<String>,
    pub session_id_annotation: Option<String>,
    pub launch_id_annotation: Option<String>,
}

/// Minimal Secret metadata snapshot used for ownership verification before deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMetaSnapshot {
    pub uid: Option<String>,
    pub launch_id_annotation: Option<String>,
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstraction over Kubernetes API calls for testability and live execution.
pub trait K8sTransport: Send + Sync {
    fn create_secret<'a>(
        &'a self,
        namespace: &'a str,
        secret: &'a Value,
    ) -> BoxFuture<'a, Result<SecretMetaSnapshot, SessionError>>;

    fn get_secret<'a>(
        &'a self,
        namespace: &'a str,
        secret_name: &'a str,
    ) -> BoxFuture<'a, Result<SecretMetaSnapshot, SessionError>>;

    fn patch_secret_owner<'a>(
        &'a self,
        namespace: &'a str,
        secret_name: &'a str,
        pod_name: &'a str,
        pod_uid: &'a str,
    ) -> BoxFuture<'a, Result<(), SessionError>>;

    fn delete_secret<'a>(
        &'a self,
        namespace: &'a str,
        secret_name: &'a str,
        uid_precondition: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), SessionError>>;

    fn create_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod: &'a Value,
    ) -> BoxFuture<'a, Result<PodStatusSnapshot, SessionError>>;

    fn get_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
    ) -> BoxFuture<'a, Result<PodStatusSnapshot, SessionError>>;

    fn delete_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
        grace_period_secs: i64,
        uid_precondition: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), SessionError>>;

    fn attach_stdio<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
        container: &'a str,
        send_sync_handshake: bool,
    ) -> BoxFuture<'a, Result<ExecOutcome, SessionError>>;
}

/// Live Kubernetes API client using in-cluster TLS + Bearer token authentication.
pub struct LiveK8sTransport {
    api_base: String,
    token_path: String,
    ca_pem: Option<Vec<u8>>,
    http: reqwest::Client,
}

impl LiveK8sTransport {
    /// Builds a client from in-cluster Kubernetes environment variables and mounted
    /// ServiceAccount credentials (or `FOUNDRY_K8S_*` overrides).
    pub fn from_in_cluster_env() -> Result<Self, SessionError> {
        let allow_insecure_http = env::var("FOUNDRY_K8S_ALLOW_INSECURE_HTTP")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

        let api_base = if let Ok(url) = env::var("FOUNDRY_K8S_API_URL")
            && !url.trim().is_empty()
        {
            url.trim().trim_end_matches('/').to_string()
        } else {
            let host = env::var("KUBERNETES_SERVICE_HOST").map_err(|_| {
                SessionError::Backend(
                    "KUBERNETES_SERVICE_HOST is not set (not running in Kubernetes and FOUNDRY_K8S_API_URL is unset)".to_string(),
                )
            })?;
            let port = env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".to_string());
            let formatted_host = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host
            };
            format!("https://{formatted_host}:{port}")
        };

        let parsed_url = url::Url::parse(&api_base).map_err(|e| {
            SessionError::Backend(format!("invalid Kubernetes API URL `{api_base}`: {e}"))
        })?;
        match parsed_url.scheme() {
            "https" => {}
            "http" if allow_insecure_http => {}
            "http" => {
                return Err(SessionError::Backend(
                    "refusing plaintext http:// Kubernetes API URL (set FOUNDRY_K8S_ALLOW_INSECURE_HTTP=true only for local tests)".to_string(),
                ));
            }
            other => {
                return Err(SessionError::Backend(format!(
                    "unsupported Kubernetes API URL scheme `{other}`"
                )));
            }
        }

        let token_path = env::var("FOUNDRY_K8S_TOKEN_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| SA_TOKEN_PATH.to_string());

        let ca_path = env::var("FOUNDRY_K8S_CA_FILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| SA_CA_PATH.to_string());

        let ca_pem = match fs::read(&ca_path) {
            Ok(bytes) if !bytes.is_empty() => Some(bytes),
            Ok(_) if api_base.starts_with("http://") => None,
            Ok(_) => {
                return Err(SessionError::Backend(format!(
                    "Kubernetes CA certificate file at {ca_path} is empty"
                )));
            }
            Err(_) if api_base.starts_with("http://") => None,
            Err(err) => {
                return Err(SessionError::Backend(format!(
                    "failed to read Kubernetes CA certificate at {ca_path}: {err}"
                )));
            }
        };

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30));

        if let Some(ref pem) = ca_pem {
            let cert = reqwest::Certificate::from_pem(pem).map_err(|e| {
                SessionError::Backend(format!("invalid Kubernetes CA PEM certificate: {e}"))
            })?;
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(cert);
        }

        let http = builder
            .build()
            .map_err(|e| SessionError::Backend(format!("failed to construct HTTP client: {e}")))?;

        Ok(Self {
            api_base,
            token_path,
            ca_pem,
            http,
        })
    }

    fn read_token(&self) -> Result<String, SessionError> {
        let raw = fs::read_to_string(&self.token_path).map_err(|e| {
            SessionError::Backend(format!(
                "failed to read Kubernetes ServiceAccount token at {}: {e}",
                self.token_path
            ))
        })?;
        let token = raw.trim().to_string();
        if token.is_empty() {
            return Err(SessionError::Backend(
                "Kubernetes ServiceAccount token file is empty".to_string(),
            ));
        }
        Ok(token)
    }

    fn auth_headers(&self) -> Result<HeaderMap, SessionError> {
        let token = self.read_token()?;
        let mut headers = HeaderMap::new();
        let val = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| SessionError::Backend(format!("invalid bearer token header: {e}")))?;
        headers.insert(AUTHORIZATION, val);
        Ok(headers)
    }

    fn build_ws_connector(&self) -> Result<Option<Connector>, SessionError> {
        let Some(ref pem) = self.ca_pem else {
            return Ok(None);
        };
        let mut root_store = RootCertStore::empty();
        let mut slice = pem.as_slice();
        let mut added = 0usize;
        for cert_res in rustls_pemfile::certs(&mut slice) {
            let cert = cert_res.map_err(|e| {
                SessionError::Backend(format!("failed parsing Kubernetes CA cert: {e}"))
            })?;
            root_store.add(cert).map_err(|e| {
                SessionError::Backend(format!("failed adding Kubernetes CA cert: {e}"))
            })?;
            added += 1;
        }
        if added == 0 {
            return Err(SessionError::Backend(
                "Kubernetes CA certificate PEM contained no valid certificates".to_string(),
            ));
        }
        #[allow(deprecated)]
        let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                SessionError::Backend(format!("failed configuring TLS protocol versions: {e}"))
            })?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Ok(Some(Connector::Rustls(Arc::new(tls_cfg))))
    }

    fn ws_attach_url(
        &self,
        namespace: &str,
        pod_name: &str,
        container: &str,
    ) -> Result<String, SessionError> {
        validate_k8s_path_segment("namespace", namespace)?;
        validate_k8s_path_segment("pod_name", pod_name)?;
        validate_k8s_path_segment("container", container)?;
        let ws_base = if let Some(rest) = self.api_base.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.api_base.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.api_base.clone()
        };
        Ok(format!(
            "{ws_base}/api/v1/namespaces/{namespace}/pods/{pod_name}/attach?container={container}&stdin=true&stdout=true&stderr=true&tty=false"
        ))
    }
}

fn validate_k8s_path_segment(field: &str, value: &str) -> Result<(), SessionError> {
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || value.contains("..")
    {
        return Err(SessionError::Backend(format!(
            "invalid Kubernetes {field} path segment `{value}`"
        )));
    }
    Ok(())
}

impl K8sTransport for LiveK8sTransport {
    fn create_secret<'a>(
        &'a self,
        namespace: &'a str,
        secret: &'a Value,
    ) -> BoxFuture<'a, Result<SecretMetaSnapshot, SessionError>> {
        Box::pin(async move {
            validate_k8s_path_segment("namespace", namespace)?;
            let url = format!("{}/api/v1/namespaces/{namespace}/secrets", self.api_base);
            let resp = self
                .http
                .post(&url)
                .headers(self.auth_headers()?)
                .json(secret)
                .send()
                .await
                .map_err(|e| SessionError::Backend(format!("K8s create_secret failed: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(SessionError::Backend(format!(
                    "K8s create_secret HTTP {status}: {}",
                    truncate_err(&body)
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| SessionError::Backend(format!("invalid create_secret JSON: {e}")))?;
            Ok(parse_secret_meta(&body))
        })
    }

    fn get_secret<'a>(
        &'a self,
        namespace: &'a str,
        secret_name: &'a str,
    ) -> BoxFuture<'a, Result<SecretMetaSnapshot, SessionError>> {
        Box::pin(async move {
            validate_k8s_path_segment("namespace", namespace)?;
            validate_k8s_path_segment("secret_name", secret_name)?;
            let url = format!(
                "{}/api/v1/namespaces/{namespace}/secrets/{secret_name}",
                self.api_base
            );
            let resp = self
                .http
                .get(&url)
                .headers(self.auth_headers()?)
                .send()
                .await
                .map_err(|e| SessionError::Backend(format!("K8s get_secret failed: {e}")))?;
            if resp.status().as_u16() == 404 {
                return Err(SessionError::NotFound(secret_name.to_string()));
            }
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(SessionError::Backend(format!(
                    "K8s get_secret HTTP {status}: {}",
                    truncate_err(&body)
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| SessionError::Backend(format!("invalid get_secret JSON: {e}")))?;
            Ok(parse_secret_meta(&body))
        })
    }

    fn patch_secret_owner<'a>(
        &'a self,
        namespace: &'a str,
        secret_name: &'a str,
        pod_name: &'a str,
        pod_uid: &'a str,
    ) -> BoxFuture<'a, Result<(), SessionError>> {
        Box::pin(async move {
            validate_k8s_path_segment("namespace", namespace)?;
            validate_k8s_path_segment("secret_name", secret_name)?;
            validate_k8s_path_segment("pod_name", pod_name)?;
            let url = format!(
                "{}/api/v1/namespaces/{namespace}/secrets/{secret_name}",
                self.api_base
            );
            let patch = json!({
                "metadata": {
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": pod_name,
                        "uid": pod_uid,
                        "controller": true,
                        "blockOwnerDeletion": false
                    }]
                }
            });
            let mut headers = self.auth_headers()?;
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/strategic-merge-patch+json"),
            );
            let resp = self
                .http
                .patch(&url)
                .headers(headers)
                .json(&patch)
                .send()
                .await
                .map_err(|e| {
                    SessionError::Backend(format!("K8s patch_secret_owner failed: {e}"))
                })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(SessionError::Backend(format!(
                    "K8s patch_secret_owner HTTP {status}: {}",
                    truncate_err(&body)
                )));
            }
            Ok(())
        })
    }

    fn delete_secret<'a>(
        &'a self,
        namespace: &'a str,
        secret_name: &'a str,
        uid_precondition: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), SessionError>> {
        Box::pin(async move {
            validate_k8s_path_segment("namespace", namespace)?;
            validate_k8s_path_segment("secret_name", secret_name)?;
            let url = format!(
                "{}/api/v1/namespaces/{namespace}/secrets/{secret_name}",
                self.api_base
            );
            let mut req = self.http.delete(&url).headers(self.auth_headers()?);
            if let Some(uid) = uid_precondition {
                req = req.json(&json!({
                    "apiVersion": "v1",
                    "kind": "DeleteOptions",
                    "preconditions": { "uid": uid }
                }));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| SessionError::Backend(format!("K8s delete_secret failed: {e}")))?;
            let code = resp.status().as_u16();
            if !resp.status().is_success()
                && code != 404
                && !(uid_precondition.is_some() && matches!(code, 409 | 412))
            {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(SessionError::Backend(format!(
                    "K8s delete_secret HTTP {status}: {}",
                    truncate_err(&body)
                )));
            }
            Ok(())
        })
    }

    fn create_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod: &'a Value,
    ) -> BoxFuture<'a, Result<PodStatusSnapshot, SessionError>> {
        Box::pin(async move {
            validate_k8s_path_segment("namespace", namespace)?;
            let url = format!("{}/api/v1/namespaces/{namespace}/pods", self.api_base);
            let resp = self
                .http
                .post(&url)
                .headers(self.auth_headers()?)
                .json(pod)
                .send()
                .await
                .map_err(|e| SessionError::Backend(format!("K8s create_pod failed: {e}")))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(SessionError::Backend(format!(
                    "K8s create_pod HTTP {status}: {}",
                    truncate_err(&body)
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| SessionError::Backend(format!("invalid create_pod JSON: {e}")))?;
            Ok(parse_pod_snapshot(&body))
        })
    }

    fn get_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
    ) -> BoxFuture<'a, Result<PodStatusSnapshot, SessionError>> {
        Box::pin(async move {
            validate_k8s_path_segment("namespace", namespace)?;
            validate_k8s_path_segment("pod_name", pod_name)?;
            let url = format!(
                "{}/api/v1/namespaces/{namespace}/pods/{pod_name}",
                self.api_base
            );
            let resp = self
                .http
                .get(&url)
                .headers(self.auth_headers()?)
                .send()
                .await
                .map_err(|e| SessionError::Backend(format!("K8s get_pod failed: {e}")))?;
            if resp.status().as_u16() == 404 {
                return Err(SessionError::NotFound(pod_name.to_string()));
            }
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(SessionError::Backend(format!(
                    "K8s get_pod HTTP {status}: {}",
                    truncate_err(&body)
                )));
            }
            let body: Value = resp
                .json()
                .await
                .map_err(|e| SessionError::Backend(format!("invalid get_pod JSON: {e}")))?;
            Ok(parse_pod_snapshot(&body))
        })
    }

    fn delete_pod<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
        grace_period_secs: i64,
        uid_precondition: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), SessionError>> {
        Box::pin(async move {
            validate_k8s_path_segment("namespace", namespace)?;
            validate_k8s_path_segment("pod_name", pod_name)?;
            let url = format!(
                "{}/api/v1/namespaces/{namespace}/pods/{pod_name}?gracePeriodSeconds={grace_period_secs}",
                self.api_base
            );
            let mut req = self.http.delete(&url).headers(self.auth_headers()?);
            if let Some(uid) = uid_precondition {
                req = req.json(&json!({
                    "apiVersion": "v1",
                    "kind": "DeleteOptions",
                    "gracePeriodSeconds": grace_period_secs,
                    "preconditions": { "uid": uid }
                }));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| SessionError::Backend(format!("K8s delete_pod failed: {e}")))?;
            let code = resp.status().as_u16();
            if !resp.status().is_success()
                && code != 404
                && !(uid_precondition.is_some() && matches!(code, 409 | 412))
            {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                return Err(SessionError::Backend(format!(
                    "K8s delete_pod HTTP {status}: {}",
                    truncate_err(&body)
                )));
            }
            Ok(())
        })
    }

    fn attach_stdio<'a>(
        &'a self,
        namespace: &'a str,
        pod_name: &'a str,
        container: &'a str,
        send_sync_handshake: bool,
    ) -> BoxFuture<'a, Result<ExecOutcome, SessionError>> {
        Box::pin(async move {
            let url = self.ws_attach_url(namespace, pod_name, container)?;
            let token = self.read_token()?;
            let mut req = url
                .into_client_request()
                .map_err(|e| SessionError::Backend(format!("invalid ws attach request: {e}")))?;
            req.headers_mut().insert(
                "Authorization",
                HeaderValue::from_str(&format!("Bearer {token}"))
                    .map_err(|e| SessionError::Backend(format!("invalid auth header: {e}")))?,
            );
            req.headers_mut().insert(
                "Sec-WebSocket-Protocol",
                HeaderValue::from_static(K8S_WS_SUBPROTOCOL),
            );

            let connector = self.build_ws_connector()?;
            let (ws_stream, _resp) = connect_async_tls_with_config(req, None, false, connector)
                .await
                .map_err(|e| SessionError::Backend(format!("K8s attach WebSocket failed: {e}")))?;

            let (mut ws_write, mut ws_read) = ws_stream.split();
            let (tx, mut rx) = mpsc::channel::<Message>(64);

            // Send the 1-byte newline handshake first so containers wrapped with
            // `IFS= read -r _ || exit 75; exec "$@"` start only after attach is ready
            // and exit non-zero (EX_TEMPFAIL) if stdin hits EOF before the handshake arrives.
            if send_sync_handshake {
                let _ = tx
                    .send(Message::Binary(vec![CHANNEL_STDIN, b'\n'].into()))
                    .await;
            }

            let writer_task = tokio::spawn(async move {
                while let Some(msg) = rx.recv().await {
                    if ws_write.send(msg).await.is_err() {
                        break;
                    }
                }
            });

            let stdin_tx = tx.clone();
            let stdin_task = tokio::spawn(async move {
                let mut stdin = tokio::io::stdin();
                let mut buf = vec![0u8; 8192];
                loop {
                    match stdin.read(&mut buf).await {
                        Ok(0) => {
                            let _ = stdin_tx
                                .send(Message::Binary(vec![CHANNEL_CLOSE, CHANNEL_STDIN].into()))
                                .await;
                            break;
                        }
                        Ok(n) => {
                            let mut frame = Vec::with_capacity(n + 1);
                            frame.push(CHANNEL_STDIN);
                            frame.extend_from_slice(&buf[..n]);
                            if stdin_tx.send(Message::Binary(frame.into())).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });

            let mut stdout = tokio::io::stdout();
            let mut stderr = tokio::io::stderr();
            let mut error_reason: Option<String> = None;
            let mut channel_exit_code: Option<i32> = None;

            while let Some(msg_res) = ws_read.next().await {
                match msg_res {
                    Ok(Message::Binary(data)) if !data.is_empty() => {
                        let ch = data[0];
                        let payload = &data[1..];
                        match ch {
                            CHANNEL_STDOUT => {
                                let _ = stdout.write_all(payload).await;
                                let _ = stdout.flush().await;
                            }
                            CHANNEL_STDERR => {
                                let _ = stderr.write_all(payload).await;
                                let _ = stderr.flush().await;
                            }
                            CHANNEL_ERROR => {
                                let txt = String::from_utf8_lossy(payload).trim().to_string();
                                if let Some((code, reason)) = parse_k8s_status_error(&txt) {
                                    channel_exit_code = code;
                                    if reason.is_some() {
                                        error_reason = reason;
                                    }
                                } else if !txt.is_empty() {
                                    error_reason = Some(txt);
                                }
                            }
                            _ => {}
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        let _ = tx.send(Message::Pong(payload)).await;
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => {}
                    Err(e) => {
                        error_reason = Some(format!("attach stream error: {e}"));
                        break;
                    }
                }
            }

            stdin_task.abort();
            drop(tx);
            let _ = writer_task.await;
            let _ = stdout.flush().await;
            let _ = stderr.flush().await;

            // Poll Pod status briefly for final container exitCode.
            // Never report exit_code 0 unless we observe container exitCode == 0 or phase == Succeeded.
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                match self.get_pod(namespace, pod_name).await {
                    Ok(snap) => {
                        if let Some(code) = snap.container_exit_code {
                            let effective_code = if snap.phase == "Failed" && code == 0 {
                                1
                            } else {
                                code
                            };
                            return Ok(ExecOutcome {
                                exit_code: effective_code,
                                failure_reason: if effective_code == 0 {
                                    None
                                } else {
                                    snap.reason.or(error_reason)
                                },
                            });
                        }
                        if matches!(snap.phase.as_str(), "Succeeded" | "Failed") {
                            let code = if snap.phase == "Succeeded" {
                                0
                            } else {
                                channel_exit_code.filter(|&c| c != 0).unwrap_or(1)
                            };
                            return Ok(ExecOutcome {
                                exit_code: code,
                                failure_reason: if code == 0 {
                                    None
                                } else {
                                    snap.reason.or(error_reason)
                                },
                            });
                        }
                    }
                    Err(SessionError::NotFound(_)) => {
                        return Ok(ExecOutcome {
                            exit_code: channel_exit_code.filter(|&c| c != 0).unwrap_or(1),
                            failure_reason: Some(error_reason.unwrap_or_else(|| {
                                "agent pod disappeared before exit status could be observed"
                                    .to_string()
                            })),
                        });
                    }
                    Err(_) => {}
                }
                if Instant::now() >= deadline {
                    // Fail closed: never return 0 if we could not observe terminal Pod status.
                    return Ok(ExecOutcome {
                        exit_code: channel_exit_code.filter(|&c| c != 0).unwrap_or(1),
                        failure_reason: Some(error_reason.unwrap_or_else(|| {
                            "timed out waiting for container exit status after attach closed"
                                .to_string()
                        })),
                    });
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
    }
}

/// Parses a Kubernetes `v1.Status` JSON payload received on `CHANNEL_ERROR`.
/// On `/attach`, `status: "Success"` only indicates the attach stream closed cleanly,
/// NOT that the container exited 0, so it returns `Some((None, None))`.
pub(crate) fn parse_k8s_status_error(raw: &str) -> Option<(Option<i32>, Option<String>)> {
    let val: Value = serde_json::from_str(raw).ok()?;
    let status = val.get("status").and_then(Value::as_str)?;
    if status == "Success" {
        return Some((None, None));
    }
    let mut exit_code = None;
    if let Some(causes) = val
        .get("details")
        .and_then(|d| d.get("causes"))
        .and_then(Value::as_array)
    {
        for cause in causes {
            if cause.get("reason").and_then(Value::as_str) == Some("ExitCode")
                && let Some(msg) = cause.get("message").and_then(Value::as_str)
                && let Ok(code) = msg.trim().parse::<i32>()
            {
                exit_code = Some(code);
                break;
            }
        }
    }
    let reason = val
        .get("message")
        .and_then(Value::as_str)
        .or_else(|| val.get("reason").and_then(Value::as_str))
        .map(ToString::to_string);
    Some((exit_code.or(Some(1)), reason))
}

pub(crate) fn parse_pod_snapshot(pod: &Value) -> PodStatusSnapshot {
    let uid = pod["metadata"]["uid"].as_str().map(ToString::to_string);
    let phase = pod["status"]["phase"]
        .as_str()
        .unwrap_or("Pending")
        .to_string();

    let mut exit_code = None;
    let mut reason = pod["status"]["reason"].as_str().map(ToString::to_string);

    if let Some(statuses) = pod["status"]["containerStatuses"].as_array() {
        let target = statuses
            .iter()
            .find(|s| s.get("name").and_then(Value::as_str) == Some("agent"))
            .or_else(|| statuses.first());
        if let Some(first) = target {
            if let Some(term) = first["state"]["terminated"].as_object() {
                exit_code = term
                    .get("exitCode")
                    .and_then(Value::as_i64)
                    .map(|c| c as i32);
                if let Some(r) = term.get("reason").and_then(Value::as_str) {
                    reason = Some(r.to_string());
                }
            } else if let Some(wait) = first["state"]["waiting"].as_object()
                && let Some(r) = wait.get("reason").and_then(Value::as_str)
            {
                reason = Some(r.to_string());
            }
        }
    }

    let session_id_annotation =
        pod["metadata"]["annotations"]["agent-foundry.ergondev.io/session-id"]
            .as_str()
            .map(ToString::to_string);
    let launch_id_annotation = pod["metadata"]["annotations"][LAUNCH_ID_ANNOTATION]
        .as_str()
        .map(ToString::to_string);

    PodStatusSnapshot {
        uid,
        phase,
        container_exit_code: exit_code,
        reason,
        session_id_annotation,
        launch_id_annotation,
    }
}

pub(crate) fn parse_secret_meta(secret: &Value) -> SecretMetaSnapshot {
    let uid = secret["metadata"]["uid"].as_str().map(ToString::to_string);
    let launch_id_annotation = secret["metadata"]["annotations"][LAUNCH_ID_ANNOTATION]
        .as_str()
        .map(ToString::to_string);
    SecretMetaSnapshot {
        uid,
        launch_id_annotation,
    }
}

fn truncate_err(body: &str) -> String {
    const MAX_CHARS: usize = 256;
    let mut chars = body.chars();
    let prefix: String = chars.by_ref().take(MAX_CHARS).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

/// Deterministic in-memory [`K8sTransport`] for unit and integration testing.
#[derive(Default)]
pub struct MockK8sTransport {
    state: Mutex<MockState>,
}

#[derive(Default)]
struct MockState {
    pods: BTreeMap<String, Value>,
    secrets: BTreeMap<String, Value>,
    owner_patches: Vec<(String, String, String)>,
    deleted_pods: Vec<String>,
    deleted_secrets: Vec<String>,
    attach_exit_code: i32,
    fail_patch_secret_owner: bool,
    last_handshake_flag: Option<bool>,
}

impl MockK8sTransport {
    pub fn with_exit_code(code: i32) -> Self {
        let state = MockState {
            attach_exit_code: code,
            ..Default::default()
        };
        Self {
            state: Mutex::new(state),
        }
    }

    pub fn set_fail_patch_secret_owner(&self, fail: bool) {
        if let Ok(mut st) = self.state.lock() {
            st.fail_patch_secret_owner = fail;
        }
    }

    pub fn created_pod(&self, name: &str) -> Option<Value> {
        self.state.lock().ok()?.pods.get(name).cloned()
    }

    pub fn created_secret(&self, name: &str) -> Option<Value> {
        self.state.lock().ok()?.secrets.get(name).cloned()
    }

    pub fn deleted_pods(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.deleted_pods.clone())
            .unwrap_or_default()
    }

    pub fn deleted_secrets(&self) -> Vec<String> {
        self.state
            .lock()
            .map(|s| s.deleted_secrets.clone())
            .unwrap_or_default()
    }

    pub fn owner_patches(&self) -> Vec<(String, String, String)> {
        self.state
            .lock()
            .map(|s| s.owner_patches.clone())
            .unwrap_or_default()
    }

    pub fn last_handshake_flag(&self) -> Option<bool> {
        self.state.lock().ok()?.last_handshake_flag
    }
}

impl K8sTransport for MockK8sTransport {
    fn create_secret<'a>(
        &'a self,
        _namespace: &'a str,
        secret: &'a Value,
    ) -> BoxFuture<'a, Result<SecretMetaSnapshot, SessionError>> {
        Box::pin(async move {
            let name = secret["metadata"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let launch_id_annotation = secret["metadata"]["annotations"][LAUNCH_ID_ANNOTATION]
                .as_str()
                .map(ToString::to_string);
            let uid = format!("uid-sec-{name}");
            let mut stored = secret.clone();
            stored["metadata"]["uid"] = json!(uid);
            let mut st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            st.secrets.insert(name, stored);
            Ok(SecretMetaSnapshot {
                uid: Some(uid),
                launch_id_annotation,
            })
        })
    }

    fn get_secret<'a>(
        &'a self,
        _namespace: &'a str,
        secret_name: &'a str,
    ) -> BoxFuture<'a, Result<SecretMetaSnapshot, SessionError>> {
        Box::pin(async move {
            let st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            let Some(secret) = st.secrets.get(secret_name) else {
                return Err(SessionError::NotFound(secret_name.to_string()));
            };
            Ok(parse_secret_meta(secret))
        })
    }

    fn patch_secret_owner<'a>(
        &'a self,
        _namespace: &'a str,
        secret_name: &'a str,
        pod_name: &'a str,
        pod_uid: &'a str,
    ) -> BoxFuture<'a, Result<(), SessionError>> {
        Box::pin(async move {
            let mut st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            if st.fail_patch_secret_owner {
                return Err(SessionError::Backend(
                    "simulated patch_secret_owner RBAC failure".to_string(),
                ));
            }
            st.owner_patches.push((
                secret_name.to_string(),
                pod_name.to_string(),
                pod_uid.to_string(),
            ));
            Ok(())
        })
    }

    fn delete_secret<'a>(
        &'a self,
        _namespace: &'a str,
        secret_name: &'a str,
        uid_precondition: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), SessionError>> {
        Box::pin(async move {
            let mut st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            if let Some(req_uid) = uid_precondition
                && let Some(sec) = st.secrets.get(secret_name)
                && sec["metadata"]["uid"].as_str() != Some(req_uid)
            {
                return Ok(());
            }
            st.deleted_secrets.push(secret_name.to_string());
            Ok(())
        })
    }

    fn create_pod<'a>(
        &'a self,
        _namespace: &'a str,
        pod: &'a Value,
    ) -> BoxFuture<'a, Result<PodStatusSnapshot, SessionError>> {
        Box::pin(async move {
            let name = pod["metadata"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let session_id_annotation =
                pod["metadata"]["annotations"]["agent-foundry.ergondev.io/session-id"]
                    .as_str()
                    .map(ToString::to_string);
            let launch_id_annotation = pod["metadata"]["annotations"][LAUNCH_ID_ANNOTATION]
                .as_str()
                .map(ToString::to_string);
            let mut st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            st.pods.insert(name.clone(), pod.clone());
            Ok(PodStatusSnapshot {
                uid: Some(format!("uid-{name}")),
                phase: "Running".to_string(),
                container_exit_code: None,
                reason: None,
                session_id_annotation,
                launch_id_annotation,
            })
        })
    }

    fn get_pod<'a>(
        &'a self,
        _namespace: &'a str,
        pod_name: &'a str,
    ) -> BoxFuture<'a, Result<PodStatusSnapshot, SessionError>> {
        Box::pin(async move {
            let st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            let Some(pod) = st.pods.get(pod_name) else {
                return Err(SessionError::NotFound(pod_name.to_string()));
            };
            let session_id_annotation =
                pod["metadata"]["annotations"]["agent-foundry.ergondev.io/session-id"]
                    .as_str()
                    .map(ToString::to_string);
            let launch_id_annotation = pod["metadata"]["annotations"][LAUNCH_ID_ANNOTATION]
                .as_str()
                .map(ToString::to_string);
            if st.deleted_pods.iter().any(|p| p == pod_name) {
                return Ok(PodStatusSnapshot {
                    uid: Some(format!("uid-{pod_name}")),
                    phase: "Succeeded".to_string(),
                    container_exit_code: Some(st.attach_exit_code),
                    reason: Some("Terminated".to_string()),
                    session_id_annotation,
                    launch_id_annotation,
                });
            }
            Ok(PodStatusSnapshot {
                uid: Some(format!("uid-{pod_name}")),
                phase: "Running".to_string(),
                container_exit_code: None,
                reason: None,
                session_id_annotation,
                launch_id_annotation,
            })
        })
    }

    fn delete_pod<'a>(
        &'a self,
        _namespace: &'a str,
        pod_name: &'a str,
        _grace_period_secs: i64,
        uid_precondition: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), SessionError>> {
        Box::pin(async move {
            let mut st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            if let Some(req_uid) = uid_precondition
                && req_uid != format!("uid-{pod_name}")
            {
                return Ok(());
            }
            st.deleted_pods.push(pod_name.to_string());
            Ok(())
        })
    }

    fn attach_stdio<'a>(
        &'a self,
        _namespace: &'a str,
        _pod_name: &'a str,
        _container: &'a str,
        send_sync_handshake: bool,
    ) -> BoxFuture<'a, Result<ExecOutcome, SessionError>> {
        Box::pin(async move {
            let mut st = self
                .state
                .lock()
                .map_err(|_| SessionError::Backend("mock lock poisoned".to_string()))?;
            st.last_handshake_flag = Some(send_sync_handshake);
            let code = st.attach_exit_code;
            Ok(ExecOutcome {
                exit_code: code,
                failure_reason: if code == 0 {
                    None
                } else {
                    Some(format!("exited with {code}"))
                },
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_k8s_status_error_channel() {
        let ok = r#"{"metadata":{},"status":"Success"}"#;
        // On /attach, channel 3 Success means stream closed, NOT container exit 0.
        assert_eq!(parse_k8s_status_error(ok), Some((None, None)));

        let fail = r#"{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"42"}]}}"#;
        let (code, reason) = parse_k8s_status_error(fail).unwrap();
        assert_eq!(code, Some(42));
        assert!(reason.unwrap().contains("non-zero exit code"));
    }

    #[test]
    fn truncate_err_handles_multibyte_utf8() {
        let long = "é".repeat(300);
        let truncated = truncate_err(&long);
        assert!(truncated.ends_with("..."));
        assert_eq!(truncated.chars().count(), 259);
    }

    #[test]
    fn rejects_traversal_in_k8s_path_segments() {
        assert!(validate_k8s_path_segment("namespace", "agent-dev").is_ok());
        assert!(validate_k8s_path_segment("namespace", "../kube-system").is_err());
        assert!(validate_k8s_path_segment("pod_name", "pod?foo=bar").is_err());
    }
}
