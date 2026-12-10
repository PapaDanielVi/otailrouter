//! Unix domain socket IPC used by the `status`, `token regenerate` and control
//! subcommands to talk to a running daemon.
//!
//! The protocol is one JSON request per connection followed by one JSON
//! response, newline terminated. It is intentionally tiny: the daemons expose a
//! small read-mostly surface and the CLI never streams.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// A request sent by the CLI to a daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Request {
    /// Fetch a point-in-time status snapshot.
    Status,
    /// Lightweight liveness probe of the IPC socket itself.
    Ping,
    /// Ask the server to reload the token from disk and evict the active peer.
    ReloadToken,
}

/// A snapshot of daemon state, rendered by `status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatusReport {
    /// Either `server` or `exit`.
    pub role: String,
    /// High level state such as `listening`, `handshaking`, `active` or `reconnecting`.
    pub state: String,
    /// Seconds since the daemon started.
    pub uptime_secs: u64,
    /// Fingerprint of the current ephemeral certificate (server only).
    pub cert_fingerprint: Option<String>,
    /// Unix timestamp of when the certificate was minted (server only).
    pub cert_generated_at_unix: Option<u64>,
    /// TUN interface name in use.
    pub tun_iface: Option<String>,
    /// Connected peer address, if any.
    pub peer: Option<String>,
    /// Most recent round-trip time in milliseconds.
    pub rtt_ms: Option<f64>,
    /// Number of reconnects since start (exit only).
    pub reconnect_count: u64,
    /// Cumulative bytes sent into the tunnel.
    pub tx_bytes: u64,
    /// Cumulative bytes received from the tunnel.
    pub rx_bytes: u64,
    /// Cumulative packets sent into the tunnel.
    pub tx_packets: u64,
    /// Cumulative packets received from the tunnel.
    pub rx_packets: u64,
    /// Packets dropped on the hot path.
    pub dropped_packets: u64,
    /// Instantaneous upload throughput in bits per second.
    pub tx_bps: f64,
    /// Instantaneous download throughput in bits per second.
    pub rx_bps: f64,
    /// Remote server endpoint (exit only).
    pub server_endpoint: Option<String>,
    /// Short, non-secret token hint (server only).
    pub token_hint: Option<String>,
    /// Free-form note, for example the last disconnect reason.
    pub note: Option<String>,
}

impl StatusReport {
    /// Returns the report with the role field set.
    pub fn with_role(mut self, role: &str) -> Self {
        self.role = role.to_string();
        self
    }
}

/// The daemon's reply to a [`Request`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    /// Whether the request succeeded.
    pub ok: bool,
    /// Human readable error when `ok` is false.
    pub error: Option<String>,
    /// Status payload, present for [`Request::Status`].
    pub status: Option<StatusReport>,
}

impl Response {
    /// Builds a successful response carrying `status`.
    pub fn status(report: StatusReport) -> Self {
        Self {
            ok: true,
            error: None,
            status: Some(report),
        }
    }

    /// Builds a successful acknowledgement without a payload.
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            status: None,
        }
    }

    /// Builds a failure response.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(message.into()),
            status: None,
        }
    }
}

impl Request {
    /// Returns the socket path for the given role.
    ///
    /// The directory defaults to `/run/otailrouter` and can be overridden with
    /// `OTAILROUTER_RUN_DIR` for unprivileged local testing.
    pub fn default_socket(role: &str) -> std::path::PathBuf {
        let dir =
            std::env::var("OTAILROUTER_RUN_DIR").unwrap_or_else(|_| "/run/otailrouter".into());
        Path::new(&dir).join(format!("{role}.sock"))
    }
}

#[cfg(unix)]
mod unix_impl {
    use std::path::Path;
    use std::sync::Arc;

    use anyhow::{Context, Result};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    use super::{Request, Response};

    /// Removes a stale socket file and binds a fresh listener at `path`.
    pub async fn bind(path: &Path) -> Result<UnixListener> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("failed to create run directory {}", dir.display()))?;
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        UnixListener::bind(path)
            .with_context(|| format!("failed to bind IPC socket {}", path.display()))
    }

    /// Performs a one-shot request/response round trip.
    pub async fn query(path: &Path, request: &Request) -> Result<Response> {
        let mut stream = UnixStream::connect(path)
            .await
            .with_context(|| format!("failed to connect to {}", path.display()))?;
        let payload = serde_json::to_vec(request)?;
        stream.write_all(&payload).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;

        let mut line = String::new();
        {
            let mut reader = BufReader::new(&mut stream);
            let read = reader.read_line(&mut line).await?;
            if read == 0 {
                anyhow::bail!("daemon closed the IPC connection without a response");
            }
        }
        Ok(serde_json::from_str(line.trim_end())?)
    }

    /// Serves a single request from `stream` using `handler`.
    pub async fn handle_connection<H>(mut stream: UnixStream, handler: Arc<H>) -> Result<()>
    where
        H: Fn(Request) -> Response + Send + Sync + 'static,
    {
        let mut line = String::new();
        {
            let mut reader = BufReader::new(&mut stream);
            let read = reader.read_line(&mut line).await?;
            if read == 0 {
                return Ok(());
            }
        }
        let request: Request = serde_json::from_str(line.trim_end()).unwrap_or(Request::Ping);
        let response = handler(request);
        let payload = serde_json::to_vec(&response)?;
        stream.write_all(&payload).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await?;
        Ok(())
    }
}

#[cfg(unix)]
pub use unix_impl::{bind, handle_connection, query};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_constructors_set_expected_fields() {
        assert!(Response::ok().ok);
        assert!(!Response::error("boom").ok);
        assert_eq!(Response::error("boom").error.as_deref(), Some("boom"));
        let report = StatusReport::default().with_role("exit");
        let response = Response::status(report);
        assert_eq!(response.status.unwrap().role, "exit");
    }

    #[test]
    fn default_socket_uses_role_name() {
        let path = Request::default_socket("server");
        assert!(path.to_string_lossy().ends_with("server.sock"));
    }

    #[tokio::test]
    async fn ipc_roundtrip_over_unix_socket() {
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("otr-ipc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.sock");
        let listener = bind(&path).await.unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let handler = Arc::new(|request: Request| match request {
                Request::Status => Response::status(StatusReport::default().with_role("server")),
                _ => Response::ok(),
            });
            handle_connection(stream, handler).await.unwrap();
        });

        let response = query(&path, &Request::Status).await.unwrap();
        assert!(response.ok);
        assert_eq!(response.status.unwrap().role, "server");

        server.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
