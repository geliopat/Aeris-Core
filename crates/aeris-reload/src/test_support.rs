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
                    // Defensive arm (J-class, D-54): a graceful peer close
                    // surfaces as `Ok(0)` above; `Err` fires only on
                    // socket-level faults (e.g. a reset mid-read), which
                    // cannot be produced deterministically in a portable
                    // test harness.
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Connect by the scripted server URL (shape `http://127.0.0.1:PORT/…`).
    async fn connect_to_scripted_url(url: &str) -> tokio::net::TcpStream {
        let without_scheme = url.strip_prefix("http://").expect("scripted URLs are http");
        let authority = without_scheme
            .split('/')
            .next()
            .expect("non-empty authority");
        let port = authority
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .expect("URL carries the ephemeral port");
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap()
    }

    // D-54 deep coverage of the scripted server's own control flow: the
    // empty-script break, the peer-close break, and the malformed header
    // line skip.

    #[tokio::test]
    async fn empty_script_breaks_accept_loop() {
        // A connection arriving with an exhausted script ends the loop
        // (the break path); the task then completes normally.
        let (url, recorded, handle) = spawn_server(vec![]).await;
        let mut stream = connect_to_scripted_url(&url).await;
        stream
            .write_all(b"GET /resource HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        // The server drops the stream after breaking → EOF. Windows sends
        // RST instead of FIN when the socket closes with unread received
        // data (the break happens before the head read) — either outcome
        // proves the stream was dropped.
        let mut buf = Vec::new();
        let read_res = stream.read_to_end(&mut buf).await;
        assert!(buf.is_empty());
        if let Err(e) = &read_res {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
        }
        handle.await.unwrap();
        assert!(recorded.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn client_close_before_head_breaks() {
        // A peer that closes without sending a head: the read loop breaks
        // on Ok(0) and the (empty) request is still recorded.
        let (url, recorded, handle) = spawn_server(vec![Scripted::ok(b"x")]).await;
        let stream = connect_to_scripted_url(&url).await;
        drop(stream);
        // Give the server a moment to observe the close.
        for _ in 0..100 {
            if !recorded.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let rec = recorded.lock().unwrap();
        assert_eq!(rec.len(), 1);
        assert_eq!(rec[0].method, "");
        assert_eq!(rec[0].target, "");
        drop(rec);
        // The server task is back at accept() — abort it.
        handle.abort();
    }

    #[tokio::test]
    async fn partial_head_writes_keep_reading() {
        // A head arriving in multiple writes: the read loop continues
        // until the blank line lands (multi-chunk acceptance).
        let (url, recorded, handle) = spawn_server(vec![Scripted::ok(b"ok")]).await;
        let mut stream = connect_to_scripted_url(&url).await;
        stream.write_all(b"GET /x HTTP/1.1\r\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        stream.write_all(b"Host: x\r\n\r\n").await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let rec = recorded.lock().unwrap();
        assert_eq!(rec[0].method, "GET");
        assert_eq!(rec[0].target, "/x");
        drop(rec);
        handle.abort();
    }

    #[tokio::test]
    async fn header_line_without_colon_skipped() {
        // A header line without ':' is skipped silently (parity: the
        // scripted server tolerates malformed heads).
        let (url, recorded, handle) = spawn_server(vec![Scripted::ok(b"resp")]).await;
        let mut stream = connect_to_scripted_url(&url).await;
        stream
            .write_all(b"GET /x HTTP/1.1\r\nBadHeaderLine\r\nX-Real: 1\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let rec = recorded.lock().unwrap();
        assert_eq!(rec[0].method, "GET");
        assert_eq!(rec[0].target, "/x");
        assert_eq!(rec[0].headers.len(), 1);
        assert_eq!(rec[0].headers[0], ("X-Real".to_string(), "1".to_string()));
        drop(rec);
        handle.abort();
    }
}
