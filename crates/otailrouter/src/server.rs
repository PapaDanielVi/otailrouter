//! Server daemon: accepts a single exit node, authenticates it and forwards
//! datagrams between the local TUN device and the QUIC connection.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use quinn::Connection;

use otr_crypto::{generate_self_signed, server_config, CertBundle, TokenRecord, TokenStore};
use otr_ipc::{Request, Response};
use otr_net::{configure_tun, AsyncTun};
use otr_proto::EXPORTER_LABEL;
#[cfg(target_os = "linux")]
use otr_proto::SO_MARK;

use crate::config::ServerConfig;
use crate::handshake::{authenticate_server, ServerAuth};
use crate::{control, telemetry::Telemetry, tunnel};

// Re-exported so status queries know which exporter label is in play; keeps the
// constant referenced and documents the binding used by `handshake`.
const _: &[u8] = EXPORTER_LABEL;

struct ActiveSession {
    conn: Connection,
    peer: String,
    revoked: Arc<AtomicBool>,
}

struct ServerState {
    config: ServerConfig,
    cert: CertBundle,
    cert_generated_at_unix: u64,
    token: RwLock<TokenRecord>,
    active: Mutex<Option<ActiveSession>>,
    telemetry: Arc<Telemetry>,
}

/// Installs the VPS default-gateway redirect for as long as the server runs and
/// restores the original routing table when it is dropped.
struct GatewayRedirect {
    mark: u32,
    rule_pref: u32,
    table: u32,
    state_file: PathBuf,
}

impl GatewayRedirect {
    fn enable(iface: &str, state_file: PathBuf) -> Result<Self> {
        let mark = otr_proto::SO_MARK;
        let rule_pref = otr_proto::POLICY_RULE_PREF;
        let table = otr_proto::POLICY_TABLE;
        otr_net::enable_gateway_redirect(iface, mark, rule_pref, table)
            .with_context(|| format!("failed to redirect the VPS default gateway into {iface}"))?;
        write_redirect_marker(&state_file)?;
        log::info!(
            "redirected the VPS default route into {iface}; marked QUIC traffic keeps using the physical uplink"
        );
        Ok(Self {
            mark,
            rule_pref,
            table,
            state_file,
        })
    }
}

impl Drop for GatewayRedirect {
    fn drop(&mut self) {
        match otr_net::disable_gateway_redirect(self.mark, self.rule_pref, self.table) {
            Ok(()) => log::info!("restored the VPS default routing table"),
            Err(err) => log::warn!("failed to restore the VPS default routing table: {err:#}"),
        }
        let _ = std::fs::remove_file(&self.state_file);
    }
}

fn redirect_state_path(socket_path: &Path) -> PathBuf {
    socket_path.with_file_name("redirect.state")
}

fn write_redirect_marker(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(path, b"gateway-redirect active\n")
        .with_context(|| format!("failed to write {}", path.display()))
}

/// Removes redirect rules left behind by a previous run that did not shut down
/// cleanly, for example a crash under `panic = "abort"`.
fn clear_stale_redirect(config: &ServerConfig) {
    let state = redirect_state_path(&config.socket_path);
    if state.exists() {
        log::warn!("found leftover gateway redirect state; restoring the default route");
        let _ = otr_net::disable_gateway_redirect(
            otr_proto::SO_MARK,
            otr_proto::POLICY_RULE_PREF,
            otr_proto::POLICY_TABLE,
        );
        let _ = std::fs::remove_file(&state);
    }
}

/// Runs the server until the process is asked to stop.
pub async fn run(config: ServerConfig) -> Result<()> {
    if config.redirect_gateway && !cfg!(target_os = "linux") {
        return Err(anyhow!("redirect_gateway requires Linux"));
    }
    clear_stale_redirect(&config);

    let store = TokenStore::new(config.token_file.clone());
    let token = store.load_or_create()?;
    log::info!("join token ready at {}", store.path().display());

    let cert = generate_self_signed()?;
    let cert_generated_at_unix = unix_now();
    log::info!(
        "generated ephemeral TLS certificate, SHA-256 fingerprint {}",
        cert.fingerprint
    );

    let telemetry = Telemetry::new("server");
    tokio::spawn(
        telemetry
            .clone()
            .run_ticker(Duration::from_secs(config.telemetry_interval_secs.max(1))),
    );

    let state = Arc::new(ServerState {
        config: config.clone(),
        cert: cert.clone(),
        cert_generated_at_unix,
        token: RwLock::new(token),
        active: Mutex::new(None),
        telemetry: telemetry.clone(),
    });

    let tun = Arc::new(
        AsyncTun::create(&config.iface, config.mtu).with_context(|| {
            format!(
                "failed to create the TUN interface {}; note this requires Linux and CAP_NET_ADMIN",
                config.iface
            )
        })?,
    );
    configure_tun(&config.iface, &config.cidr, config.mtu)?;
    log::info!(
        "TUN {} is up with {} (MTU {})",
        config.iface,
        config.cidr,
        config.mtu
    );

    let server_cfg = server_config(&cert)?;
    let endpoint = build_endpoint(&config, server_cfg)?;
    log::info!("listening for exit nodes on {}", config.listen);

    // Enable the default-gateway redirect only after the marked UDP socket is
    // bound, so the server's own QUIC traffic can never loop through the tunnel.
    let _redirect = if config.redirect_gateway {
        Some(GatewayRedirect::enable(
            &config.iface,
            redirect_state_path(&config.socket_path),
        )?)
    } else {
        None
    };

    spawn_ipc(state.clone(), config.socket_path.clone());
    telemetry.set_state("listening");

    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        let tun = tun.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_incoming(state, tun, incoming).await {
                log::warn!("connection handler failed: {err:#}");
            }
        });
    }

    Ok(())
}

async fn handle_incoming(
    state: Arc<ServerState>,
    tun: Arc<AsyncTun>,
    incoming: quinn::Incoming,
) -> Result<()> {
    let peer = incoming.remote_address();
    log::info!("incoming QUIC connection from {peer}");

    let connecting = match incoming.accept() {
        Ok(connecting) => connecting,
        Err(err) => {
            log::warn!("rejected handshake from {peer}: {err}");
            return Ok(());
        }
    };
    let conn = match connecting.await {
        Ok(conn) => conn,
        Err(err) => {
            log::warn!("TLS 1.3 handshake with {peer} failed: {err}");
            return Ok(());
        }
    };
    log::info!("TLS 1.3 handshake complete with {peer}");

    let token_secret = {
        let guard = state
            .token
            .read()
            .map_err(|_| anyhow!("token lock poisoned"))?;
        guard.secret().context("stored token is corrupt")?
    };

    let auth = match authenticate_server(
        &conn,
        &token_secret,
        &state.config.exit_tun_ip,
        &state.config.server_tun_ip,
        state.config.mtu,
    )
    .await
    {
        Ok(auth) => auth,
        Err(err) => {
            log::warn!("token authentication failed for {peer}: {err}");
            conn.close(1u32.into(), b"authentication failed");
            return Ok(());
        }
    };
    log::info!("exit node {peer} authenticated");

    state.telemetry.set_peer(Some(peer.to_string()));
    state.telemetry.set_state("active");

    let revoked = Arc::new(AtomicBool::new(false));
    {
        let mut active = state
            .active
            .lock()
            .map_err(|_| anyhow!("session lock poisoned"))?;
        if let Some(previous) = active.take() {
            log::warn!(
                "evicting the existing exit session {} in favour of {peer}",
                previous.peer
            );
            previous.revoked.store(true, Ordering::Relaxed);
            previous
                .conn
                .close(0u32.into(), b"evicted by a newer session");
        }
        *active = Some(ActiveSession {
            conn: conn.clone(),
            peer: peer.to_string(),
            revoked: revoked.clone(),
        });
    }

    let result = run_session(state.clone(), conn.clone(), tun, auth, revoked).await;

    {
        let mut active = state
            .active
            .lock()
            .map_err(|_| anyhow!("session lock poisoned"))?;
        let is_current = active
            .as_ref()
            .map(|session| session.conn.stable_id() == conn.stable_id())
            .unwrap_or(false);
        if is_current {
            *active = None;
            state.telemetry.set_peer(None);
            state.telemetry.set_state("listening");
        }
    }

    match &result {
        Ok(()) => log::info!("session with {peer} closed cleanly"),
        Err(err) => {
            state.telemetry.set_note(format!("session ended: {err}"));
            log::warn!("session with {peer} ended: {err}");
        }
    }
    conn.close(0u32.into(), b"session ended");
    result
}

async fn run_session(
    state: Arc<ServerState>,
    conn: Connection,
    tun: Arc<AsyncTun>,
    auth: ServerAuth,
    revoked: Arc<AtomicBool>,
) -> Result<()> {
    let _ = (auth.client_nonce, auth.server_nonce);
    let control = control::run_control(auth.send, auth.recv, state.telemetry.clone(), revoked);
    let forwarding = tunnel::run(conn, tun, state.telemetry.counters());
    tokio::select! {
        result = control => result,
        result = forwarding => result,
    }
}

fn build_endpoint(
    config: &ServerConfig,
    server_cfg: quinn::ServerConfig,
) -> Result<quinn::Endpoint> {
    let addr: SocketAddr = config
        .listen
        .parse()
        .with_context(|| format!("invalid listen address {}", config.listen))?;

    #[cfg(target_os = "linux")]
    {
        let require_mark = config.redirect_gateway;
        match bind_marked_socket(addr, SO_MARK) {
            Ok(socket) => {
                let runtime = quinn::default_runtime()
                    .ok_or_else(|| anyhow!("no async runtime available for the endpoint"))?;
                match quinn::Endpoint::new(
                    quinn::EndpointConfig::default(),
                    Some(server_cfg.clone()),
                    socket,
                    runtime,
                ) {
                    Ok(endpoint) => {
                        log::info!("bound the server UDP socket with SO_MARK 0x{SO_MARK:x}");
                        return Ok(endpoint);
                    }
                    Err(err) => {
                        if require_mark {
                            return Err(anyhow!(
                                "cannot enable gateway redirection without a marked UDP socket: {err}"
                            ));
                        }
                        log::warn!(
                            "marked endpoint construction failed ({err}); retrying unmarked"
                        );
                    }
                }
            }
            Err(err) => {
                if require_mark {
                    return Err(err).context(
                        "cannot enable gateway redirection: failed to set SO_MARK on the UDP socket",
                    );
                }
                log::warn!(
                    "could not set SO_MARK on the server socket ({err}); using default socket"
                );
            }
        }
    }

    quinn::Endpoint::server(server_cfg, addr).context("failed to bind the QUIC server endpoint")
}

#[cfg(target_os = "linux")]
fn bind_marked_socket(addr: SocketAddr, mark: u32) -> Result<std::net::UdpSocket> {
    use std::os::fd::AsRawFd;

    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .context("failed to create the UDP socket")?;
    socket.set_reuse_address(true)?;
    otr_net::route::set_so_mark(socket.as_raw_fd(), mark)?;
    socket
        .bind(&addr.into())
        .with_context(|| format!("failed to bind the UDP socket to {addr}"))?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

fn spawn_ipc(state: Arc<ServerState>, path: PathBuf) {
    tokio::spawn(async move {
        let listener = match otr_ipc::bind(&path).await {
            Ok(listener) => listener,
            Err(err) => {
                log::error!("failed to bind status socket {}: {err}", path.display());
                return;
            }
        };
        log::info!("status IPC listening on {}", path.display());
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let state = state.clone();
                    tokio::spawn(async move {
                        let handler = Arc::new(move |request: Request| handle_ipc(&state, request));
                        if let Err(err) = otr_ipc::handle_connection(stream, handler).await {
                            log::debug!("status IPC connection error: {err}");
                        }
                    });
                }
                Err(err) => log::warn!("status IPC accept failed: {err}"),
            }
        }
    });
}

fn handle_ipc(state: &ServerState, request: Request) -> Response {
    match request {
        Request::Ping => Response::ok(),
        Request::Status => {
            let token_hint = state.token.read().map(|token| token.hint()).ok();
            let report = state.telemetry.snapshot(
                Some(state.config.iface.clone()),
                Some(state.cert.fingerprint.clone()),
                Some(state.cert_generated_at_unix),
                None,
                token_hint,
            );
            Response::status(report)
        }
        Request::ReloadToken => match TokenStore::new(state.config.token_file.clone()).load() {
            Ok(record) => {
                if let Ok(mut guard) = state.token.write() {
                    *guard = record;
                }
                if let Ok(active) = state.active.lock() {
                    if let Some(session) = active.as_ref() {
                        session.revoked.store(true, Ordering::Relaxed);
                    }
                }
                log::warn!("token reloaded from disk; the active exit node will be disconnected");
                Response::ok()
            }
            Err(err) => Response::error(format!("failed to reload token: {err}")),
        },
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
