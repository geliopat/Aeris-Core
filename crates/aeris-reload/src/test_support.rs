//! Test-only helpers shared across the crate's unit tests (stage 8 п.4).
//!
//! The scripted HTTP/1.1 server below mirrors the one landed with slice R3
//! (HTTP vehicle tests); it is shared here so the provider (R4) and geo
//! (R4) tests do not duplicate it. Sequential single-threaded semantics:
//! each accepted connection serves one scripted response (then closes —
//! parity tests do not depend on connection reuse) and records the request.

use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One scripted response: status line, extra headers, body, optional
/// delay before writing (timeout tests).
#[derive(Debug, Clone)]
pub struct Scripted {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub delay: Option<Duration>,
}

impl Scripted {
    pub fn ok(body: &[u8]) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.to_vec(),
            delay: None,
        }
    }

    pub fn status(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
            delay: None,
        }
    }

    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = Some(delay);
        self
    }

    pub fn with_body(mut self, body: &[u8]) -> Self {
        self.body = body.to_vec();
        self
    }
}

/// One recorded request (head only: method, target, headers).
#[derive(Debug, Clone)]
pub struct Recorded {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

/// Spawn a sequential scripted server; returns `(url, recorded, handle)`.
/// The URL always points at path `/resource` on an ephemeral localhost
/// port. The handle aborts the server when dropped/aborted by the test.
pub async fn spawn_server(
    script: Vec<Scripted>,
) -> (
    String,
    Arc<Mutex<Vec<Recorded>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let script = Arc::new(Mutex::new(script));
    let rec = Arc::clone(&recorded);
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _peer)) = listener.accept().await {
            let entry = {
                let mut script = script.lock().unwrap();
                if script.is_empty() {
                    None
                } else {
                    Some(script.remove(0))
                }
            };
            let Some(entry) = entry else { break };
            // Read the request head (up to the blank line).
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut stream, &mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let text = String::from_utf8_lossy(&buf).into_owned();
            let mut lines = text.split("\r\n");
            let mut recorded_req = Recorded {
                method: String::new(),
                target: String::new(),
                headers: Vec::new(),
            };
            if let Some(head) = lines.next() {
                let mut parts = head.split(' ');
                recorded_req.method = parts.next().unwrap_or_default().to_string();
                recorded_req.target = parts.next().unwrap_or_default().to_string();
            }
            for line in lines {
                if line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    recorded_req
                        .headers
                        .push((name.trim().to_string(), value.trim().to_string()));
                }
            }
            rec.lock().unwrap().push(recorded_req);
            // Optional delay (timeout tests), then the response.
            if let Some(delay) = entry.delay {
                tokio::time::sleep(delay).await;
            }
            let mut response = format!("HTTP/1.1 {} OK\r\n", entry.status);
            for (name, value) in &entry.headers {
                response.push_str(&format!("{name}: {value}\r\n"));
            }
            response.push_str(&format!("Content-Length: {}\r\n\r\n", entry.body.len()));
            let mut out = response.into_bytes();
            out.extend_from_slice(&entry.body);
            let _ = tokio::io::AsyncWriteExt::write_all(&mut stream, &out).await;
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        }
    });
    (
        format!("http://127.0.0.1:{port}/resource"),
        recorded,
        handle,
    )
}

/// Case-insensitive header lookup over a recorded request.
pub fn header_of(recorded: &Recorded, name: &str) -> Option<String> {
    recorded
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// Unique temp path under the system temp dir (namespace + tag + pid +
/// counter). `namespace` identifies the calling test module.
pub fn temp_path(namespace: &str, tag: &str, extension: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "aeris-reload-{namespace}-{tag}-{}-{n}.{extension}",
        std::process::id()
    ))
}
