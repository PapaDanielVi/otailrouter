//! Zero-copy-oriented bidirectional packet forwarding between a TUN device and
//! QUIC datagrams.
//!
//! Two tasks run per tunnel: one drains the TUN interface into the QUIC socket,
//! the other drains the QUIC socket into the TUN interface. Buffer reuse keeps
//! steady-state packet forwarding free of transient allocations beyond the
//! `Bytes` handed to `send_datagram`.

use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use quinn::Connection;

use otr_net::AsyncTun;

use crate::telemetry::TrafficCounters;

/// Reusable read buffer sized to comfortably fit a 1380-byte MTU plus slack.
const PACKET_BUFFER: usize = 2048;

/// Runs the forwarding loop until the connection or device fails.
pub async fn run(
    conn: Connection,
    tun: Arc<AsyncTun>,
    counters: Arc<TrafficCounters>,
) -> Result<()> {
    let mut tun_task = tokio::spawn(tun_to_quic(conn.clone(), tun.clone(), counters.clone()));
    let mut quic_task = tokio::spawn(quic_to_tun(conn.clone(), tun.clone(), counters.clone()));

    let outcome = tokio::select! {
        joined = &mut tun_task => joined,
        joined = &mut quic_task => joined,
    };
    tun_task.abort();
    quic_task.abort();

    match outcome {
        Ok(result) => result,
        Err(join_error) => Err(anyhow!("packet loop task failed: {join_error}")),
    }
}

async fn tun_to_quic(
    conn: Connection,
    tun: Arc<AsyncTun>,
    counters: Arc<TrafficCounters>,
) -> Result<()> {
    let mut buffer = vec![0u8; PACKET_BUFFER];
    let datagram_limit = conn.max_datagram_size().unwrap_or(usize::MAX);
    loop {
        let read = tun
            .recv(&mut buffer)
            .await
            .context("failed to read a packet from the TUN device")?;
        if read == 0 {
            continue;
        }
        if read > datagram_limit {
            counters.record_drop();
            continue;
        }
        counters.record_tx(read);
        let payload = Bytes::copy_from_slice(&buffer[..read]);
        match conn.send_datagram(payload) {
            Ok(()) => {}
            Err(quinn::SendDatagramError::TooLarge) => counters.record_drop(),
            Err(quinn::SendDatagramError::UnsupportedByPeer) => {
                return Err(anyhow!("peer does not support QUIC datagrams"))
            }
            Err(quinn::SendDatagramError::Disabled) => {
                return Err(anyhow!("QUIC datagram support is disabled"))
            }
            Err(quinn::SendDatagramError::ConnectionLost(err)) => {
                return Err(anyhow!("connection lost while sending: {err}"))
            }
        }
    }
}

async fn quic_to_tun(
    conn: Connection,
    tun: Arc<AsyncTun>,
    counters: Arc<TrafficCounters>,
) -> Result<()> {
    loop {
        let datagram = conn
            .read_datagram()
            .await
            .map_err(|err| anyhow!("failed to read a datagram: {err}"))?;
        if datagram.is_empty() {
            continue;
        }
        counters.record_rx(datagram.len());
        let mut offset = 0;
        while offset < datagram.len() {
            let written = tun
                .send(&datagram[offset..])
                .await
                .context("failed to write a packet to the TUN device")?;
            if written == 0 {
                counters.record_drop();
                break;
            }
            offset += written;
        }
    }
}
