//! Control-stream liveness loop.
//!
//! Both peers run the same symmetric loop: they emit pings on a fixed cadence,
//! answer the peer's pings with pongs, measure RTT from pong echoes and bail out
//! after too many unanswered pings. A shared [`AtomicBool`] lets the server ask
//! the loop to send a `TokenRevoked` frame before tearing the session down.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use quinn::{RecvStream, SendStream};

use otr_proto::{read_frame, write_frame, ControlFrame, MAX_MISSED_PONGS, PING_INTERVAL};

use crate::telemetry::Telemetry;

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Runs the control loop until the peer goes away, the stream errors, or a
/// revocation is requested.
pub async fn run_control(
    mut send: SendStream,
    mut recv: RecvStream,
    telemetry: Arc<Telemetry>,
    revoke: Arc<AtomicBool>,
) -> Result<()> {
    let mut ticker = tokio::time::interval(PING_INTERVAL);
    let mut seq: u64 = 0;
    let mut last_acked: u64 = 0;

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if revoke.load(Ordering::Relaxed) {
                    let _ = write_frame(&mut send, &ControlFrame::TokenRevoked).await;
                    return Ok(());
                }
                seq += 1;
                write_frame(
                    &mut send,
                    &ControlFrame::Ping { seq, tx_timestamp_ns: now_nanos() },
                )
                .await
                .context("failed to send a control ping")?;

                if seq - last_acked > MAX_MISSED_PONGS {
                    bail!("peer missed {MAX_MISSED_PONGS} consecutive pings");
                }
            }
            frame = read_frame(&mut recv) => {
                match frame.context("control stream closed")? {
                    ControlFrame::Pong { seq: acked, echo_tx_ns } => {
                        last_acked = last_acked.max(acked);
                        let rtt_ns = now_nanos().saturating_sub(echo_tx_ns);
                        telemetry.set_rtt_ms(rtt_ns as f64 / 1_000_000.0);
                    }
                    ControlFrame::Ping { seq: peer_seq, tx_timestamp_ns } => {
                        write_frame(
                            &mut send,
                            &ControlFrame::Pong { seq: peer_seq, echo_tx_ns: tx_timestamp_ns },
                        )
                        .await
                        .context("failed to reply to a control ping")?;
                    }
                    ControlFrame::TokenRevoked => {
                        log::warn!("peer signalled that the token was revoked");
                        return Ok(());
                    }
                    other => {
                        log::debug!("ignoring unexpected control frame: {other:?}");
                    }
                }
            }
        }
    }
}
