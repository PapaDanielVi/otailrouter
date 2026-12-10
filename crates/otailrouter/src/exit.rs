//! Exit-node daemon: dials the server, completes the handshake, configures NAT
//! and forwards packets between the local TUN device and the tunnel, reconnecting
//! with exponential backoff whenever the link drops.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context, Result};
use quinn::Connection;

use otr_crypto::{client_config, secret_from_token};
use otr_ipc::{Request, Response};
use otr_net::{
    apply_egress_nat, configure_tun, egress_default_iface, enable_ip_forwarding,
    teardown_egress_nat, AsyncTun,
};

use crate::config::ExitConfig;
use crate::handshake::{authenticate_client, ClientAuth};
use crate::{control, telemetry::Telemetry, tunnel};

/// Point-to-point prefix length used for the tunnel subnet.
const TUN_PREFIX: u8 = 30;

struct ExitState {
    config: ExitConfig,
    telemetry: Arc<Telemetry>,
}

/// Runs the exit daemon until the process is asked to stop.
pub async fn run(config: ExitConfig) -> Result<()> {
    let secret = secret_from_token(&config.token)
        .context("the configured join token is invalid; run `otailrouter join` again")?;

    let telemetry = Telemetry::new("exit");
    tokio::spawn(
        telemetry
            .clone()
            .run_ticker(Duration::from_secs(config.telemetry_interval_secs.max(1))),
    );

    let tun = Arc::new(
        AsyncTun::create(&config.iface, config.mtu).with_context(|| {
            format!(
                "failed to create the TUN interface {}; note this requires Linux and CAP_NET_ADMIN",
                config.iface
            )
        })?,
    );
    log::info!("TUN {} created", config.iface);

    if let Err(err) = enable_ip_forwarding(true, false) {
        log::warn!("could not enable IP forwarding: {err}");
    }

    let state = Arc::new(ExitState {
        config: config.clone(),
        telemetry: telemetry.clone(),
    });
    spawn_ipc(state.clone(), config.socket_path.clone());

    let quic_client = client_config()?;
    reconnect_loop(state, secret, tun, quic_client).await
}

async fn reconnect_loop(
    state: Arc<ExitState>,
    secret: [u8; 32],
    tun: Arc<AsyncTun>,
    quic_client: quinn::ClientConfig,
) -> Result<()> {
    let config = &state.config;
    let telemetry = &state.telemetry;
    let mut backoff: u64 = 1;
    let mut reconnects: u64 = 0;

    loop {
        telemetry.set_state("resolving");
        log::info!("Resolving {}", config.server);
        let addr = match resolve(&config.server).await {
            Ok(addr) => addr,
            Err(err) => {
                log::warn!("failed to resolve {}: {err}", config.server);
                backoff = sleep_backoff(backoff, &mut reconnects, telemetry).await;
                continue;
            }
        };

        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let mut endpoint = match quinn::Endpoint::client(bind_addr) {
            Ok(endpoint) => endpoint,
            Err(err) => {
                log::warn!("failed to create the QUIC endpoint: {err}");
                backoff = sleep_backoff(backoff, &mut reconnects, telemetry).await;
                continue;
            }
        };
        endpoint.set_default_client_config(quic_client.clone());

        telemetry.set_state("dialing");
        log::info!("Dialing {} ({addr})", config.server);
        let connecting = match endpoint.connect(addr, "otailrouter") {
            Ok(connecting) => connecting,
            Err(err) => {
                log::warn!("failed to start the QUIC connection: {err}");
                endpoint.close(0u32.into(), b"dial failed");
                backoff = sleep_backoff(backoff, &mut reconnects, telemetry).await;
                continue;
            }
        };

        let conn = match connecting.await {
            Ok(conn) => conn,
            Err(err) => {
                log::warn!("dial to {} failed: {err}", config.server);
                endpoint.close(0u32.into(), b"dial failed");
                backoff = sleep_backoff(backoff, &mut reconnects, telemetry).await;
                continue;
            }
        };
        log::info!("TLS 1.3 handshake complete with {}", config.server);

        telemetry.set_state("handshaking");
        let auth = match authenticate_client(&conn, &secret).await {
            Ok(auth) => auth,
            Err(err) => {
                log::warn!("token authentication failed: {err}");
                conn.close(1u32.into(), b"authentication failed");
                endpoint.close(0u32.into(), b"authentication failed");
                backoff = sleep_backoff(backoff, &mut reconnects, telemetry).await;
                continue;
            }
        };
        log::info!(
            "token authentication succeeded; tunnel active with address {}",
            auth.assigned_tun_ip
        );

        let cidr = format!("{}/{}", auth.assigned_tun_ip, TUN_PREFIX);
        if let Err(err) = configure_tun(&config.iface, &cidr, auth.mtu) {
            log::warn!("failed to configure {} with {cidr}: {err}", config.iface);
        }
        let forwarded_net = subnet_cidr(&auth.assigned_tun_ip, TUN_PREFIX);
        match resolve_egress(config) {
            Some(egress) => match apply_egress_nat(&egress, &config.iface, &forwarded_net) {
                Ok(()) => log::info!("NAT enabled: masquerading {forwarded_net} out of {egress}"),
                Err(err) => log::warn!("failed to apply NAT on {egress}: {err}"),
            },
            None => log::warn!("no egress interface available; skipping NAT setup"),
        }

        telemetry.set_state("active");
        telemetry.set_peer(Some(config.server.clone()));
        backoff = 1;

        let outcome = run_session(conn.clone(), tun.clone(), auth, telemetry.clone()).await;
        let _ = teardown_egress_nat();
        telemetry.set_peer(None);
        match &outcome {
            Ok(()) => log::info!("tunnel closed cleanly"),
            Err(err) => {
                telemetry.set_note(format!("tunnel ended: {err}"));
                log::warn!("tunnel ended: {err}");
            }
        }
        conn.close(0u32.into(), b"reconnecting");
        endpoint.close(0u32.into(), b"reconnecting");

        backoff = sleep_backoff(backoff, &mut reconnects, telemetry).await;
    }
}

async fn run_session(
    conn: Connection,
    tun: Arc<AsyncTun>,
    auth: ClientAuth,
    telemetry: Arc<Telemetry>,
) -> Result<()> {
    let revoke = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let control = control::run_control(auth.send, auth.recv, telemetry.clone(), revoke);
    let forwarding = tunnel::run(conn, tun, telemetry.counters());
    tokio::select! {
        result = control => result,
        result = forwarding => result,
    }
}

async fn resolve(server: &str) -> Result<SocketAddr> {
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let mut addrs = tokio::net::lookup_host(server)
        .await
        .with_context(|| format!("failed to resolve {server}"))?;
    addrs
        .next()
        .ok_or_else(|| anyhow!("{server} resolved to no addresses"))
}

fn resolve_egress(config: &ExitConfig) -> Option<String> {
    let configured = config
        .egress_iface
        .as_deref()
        .filter(|name| !name.is_empty() && !name.eq_ignore_ascii_case("auto"))
        .map(str::to_string);
    configured.or_else(|| match egress_default_iface() {
        Ok(iface) => Some(iface),
        Err(err) => {
            log::warn!("could not auto-detect the egress interface: {err}");
            None
        }
    })
}

fn subnet_cidr(ip: &str, prefix: u8) -> String {
    match ip.parse::<Ipv4Addr>() {
        Ok(addr) => {
            let bits = u32::from(addr);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            format!("{}/{}", Ipv4Addr::from(bits & mask), prefix)
        }
        Err(_) => format!("{ip}/{prefix}"),
    }
}

async fn sleep_backoff(backoff: u64, reconnects: &mut u64, telemetry: &Arc<Telemetry>) -> u64 {
    *reconnects += 1;
    telemetry.set_reconnect_count(*reconnects);
    telemetry.set_state("reconnecting");
    let jitter = jitter_seconds();
    let delay = Duration::from_secs(backoff) + jitter;
    log::info!(
        "reconnecting in {:.2}s (reconnect #{})",
        delay.as_secs_f64(),
        reconnects
    );
    tokio::time::sleep(delay).await;
    (backoff * 2).min(30)
}

fn jitter_seconds() -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    Duration::from_millis((nanos % 1_000) as u64)
}

fn spawn_ipc(state: Arc<ExitState>, path: PathBuf) {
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

fn handle_ipc(state: &ExitState, request: Request) -> Response {
    match request {
        Request::Ping => Response::ok(),
        Request::Status => {
            let report = state.telemetry.snapshot(
                Some(state.config.iface.clone()),
                None,
                None,
                Some(state.config.server.clone()),
                None,
            );
            Response::status(report)
        }
        Request::ReloadToken => {
            Response::error("token reload is only supported by the server daemon")
        }
    }
}
