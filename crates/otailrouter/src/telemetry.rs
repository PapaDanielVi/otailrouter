//! Lock-free traffic counters and a background bandwidth estimator.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use otr_ipc::StatusReport;
use otr_proto::TrafficStats;

/// Hot-path counters updated with relaxed atomics.
#[derive(Debug, Default)]
pub struct TrafficCounters {
    /// Bytes forwarded from TUN into the tunnel.
    pub tx_bytes: AtomicU64,
    /// Bytes forwarded from the tunnel into TUN.
    pub rx_bytes: AtomicU64,
    /// Packets forwarded from TUN into the tunnel.
    pub tx_packets: AtomicU64,
    /// Packets forwarded from the tunnel into TUN.
    pub rx_packets: AtomicU64,
    /// Dropped packets.
    pub dropped_packets: AtomicU64,
}

impl TrafficCounters {
    /// Records a packet sent into the tunnel.
    pub fn record_tx(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.tx_packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a packet received from the tunnel.
    pub fn record_rx(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.rx_packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a dropped packet.
    pub fn record_drop(&self) {
        self.dropped_packets.fetch_add(1, Ordering::Relaxed);
    }

    /// Takes a consistent-enough point-in-time snapshot.
    pub fn snapshot(&self) -> TrafficStats {
        TrafficStats {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
            dropped_packets: self.dropped_packets.load(Ordering::Relaxed),
        }
    }
}

/// Shared runtime telemetry for one daemon role.
pub struct Telemetry {
    role: &'static str,
    started: Instant,
    counters: Arc<TrafficCounters>,
    prev_tx_bytes: AtomicU64,
    prev_rx_bytes: AtomicU64,
    tx_bps: AtomicU64,
    rx_bps: AtomicU64,
    rtt_micros: AtomicU64,
    reconnect_count: AtomicU64,
    state: RwLock<String>,
    peer: RwLock<Option<String>>,
    note: RwLock<Option<String>>,
}

impl Telemetry {
    /// Creates telemetry for the given role (`server` or `exit`).
    pub fn new(role: &'static str) -> Arc<Self> {
        Arc::new(Self {
            role,
            started: Instant::now(),
            counters: Arc::new(TrafficCounters::default()),
            prev_tx_bytes: AtomicU64::new(0),
            prev_rx_bytes: AtomicU64::new(0),
            tx_bps: AtomicU64::new(0),
            rx_bps: AtomicU64::new(0),
            rtt_micros: AtomicU64::new(0),
            reconnect_count: AtomicU64::new(0),
            state: RwLock::new("starting".to_string()),
            peer: RwLock::new(None),
            note: RwLock::new(None),
        })
    }

    /// Returns the shared counters.
    pub fn counters(&self) -> Arc<TrafficCounters> {
        self.counters.clone()
    }

    /// Updates the coarse connection state string.
    pub fn set_state(&self, state: impl Into<String>) {
        if let Ok(mut guard) = self.state.write() {
            *guard = state.into();
        }
    }

    /// Updates the connected peer description.
    pub fn set_peer(&self, peer: Option<String>) {
        if let Ok(mut guard) = self.peer.write() {
            *guard = peer;
        }
    }

    /// Sets a free-form note such as the last disconnect reason.
    pub fn set_note(&self, note: impl Into<String>) {
        if let Ok(mut guard) = self.note.write() {
            *guard = Some(note.into());
        }
    }

    /// Records the latest RTT in milliseconds.
    pub fn set_rtt_ms(&self, rtt_ms: f64) {
        self.rtt_micros
            .store((rtt_ms * 1_000.0) as u64, Ordering::Relaxed);
    }

    /// Records a reconnect event.
    pub fn set_reconnect_count(&self, count: u64) {
        self.reconnect_count.store(count, Ordering::Relaxed);
    }

    /// Builds a status report from the current state.
    pub fn snapshot(
        &self,
        tun_iface: Option<String>,
        cert_fingerprint: Option<String>,
        cert_generated_at_unix: Option<u64>,
        server_endpoint: Option<String>,
        token_hint: Option<String>,
    ) -> StatusReport {
        let counters = self.counters.snapshot();
        let state = self.state.read().map(|s| s.clone()).unwrap_or_default();
        let peer = self.peer.read().ok().and_then(|p| p.clone());
        let note = self.note.read().ok().and_then(|n| n.clone());
        let rtt_micros = self.rtt_micros.load(Ordering::Relaxed);

        StatusReport {
            role: self.role.to_string(),
            state,
            uptime_secs: self.started.elapsed().as_secs(),
            cert_fingerprint,
            cert_generated_at_unix,
            tun_iface,
            peer,
            rtt_ms: if rtt_micros > 0 {
                Some(rtt_micros as f64 / 1_000.0)
            } else {
                None
            },
            reconnect_count: self.reconnect_count.load(Ordering::Relaxed),
            tx_bytes: counters.tx_bytes,
            rx_bytes: counters.rx_bytes,
            tx_packets: counters.tx_packets,
            rx_packets: counters.rx_packets,
            dropped_packets: counters.dropped_packets,
            tx_bps: self.tx_bps.load(Ordering::Relaxed) as f64,
            rx_bps: self.rx_bps.load(Ordering::Relaxed) as f64,
            server_endpoint,
            token_hint,
            note,
        }
    }

    /// Runs the 1-second bandwidth estimator until cancelled.
    pub async fn run_ticker(self: Arc<Self>, log_interval: Duration) {
        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        let mut elapsed = Duration::ZERO;
        loop {
            ticker.tick().await;
            let counters = self.counters.snapshot();
            let prev_tx = self
                .prev_tx_bytes
                .swap(counters.tx_bytes, Ordering::Relaxed);
            let prev_rx = self
                .prev_rx_bytes
                .swap(counters.rx_bytes, Ordering::Relaxed);
            let tx_bps = counters.tx_bytes.saturating_sub(prev_tx) * 8;
            let rx_bps = counters.rx_bytes.saturating_sub(prev_rx) * 8;
            self.tx_bps.store(tx_bps, Ordering::Relaxed);
            self.rx_bps.store(rx_bps, Ordering::Relaxed);

            elapsed += Duration::from_secs(1);
            if !log_interval.is_zero() && elapsed >= log_interval {
                elapsed = Duration::ZERO;
                log::info!(
                    "{} telemetry: tx={:.2} Mbps rx={:.2} Mbps total_tx={} total_rx={} drops={}",
                    self.role,
                    tx_bps as f64 / 1_000_000.0,
                    rx_bps as f64 / 1_000_000.0,
                    counters.tx_bytes,
                    counters.rx_bytes,
                    counters.dropped_packets
                );
            }
        }
    }
}
