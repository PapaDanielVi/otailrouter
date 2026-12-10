//! Wire protocol for the otailrouter control stream.
//!
//! The control stream carries length-prefixed, self-describing frames while raw
//! Layer-3 packets travel out of band as QUIC datagrams (RFC 9221). Frames are
//! encoded with `serde_json` behind a big-endian `u16` length prefix so both the
//! tunnel daemons and external tooling can inspect them during debugging.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// ALPN protocol identifier negotiated during the QUIC/TLS 1.3 handshake.
pub const ALPN: &[u8] = b"otailrouter/1";

/// RFC 5705 / TLS 1.3 exporter label used to derive channel binding material.
pub const EXPORTER_LABEL: &[u8] = b"otailrouter-auth-v1";

/// Length in bytes of the channel binding and HMAC proofs.
pub const SECRET_LEN: usize = 32;

/// Human readable token prefix. Tokens look like `otr_<base64url>`.
pub const TOKEN_PREFIX: &str = "otr_";

/// Default UDP port the server listens on.
pub const DEFAULT_PORT: u16 = 4433;

/// Default TUN device name used on both ends.
pub const DEFAULT_IFACE: &str = "otail0";

/// Default MTU sized to leave headroom for IPv4/IPv6 + UDP + QUIC headers.
pub const DEFAULT_MTU: u16 = 1380;

/// Default server-side tunnel address.
pub const DEFAULT_SERVER_TUN_IP: &str = "10.200.0.1";

/// Default exit-side tunnel address.
pub const DEFAULT_EXIT_TUN_IP: &str = "10.200.0.2";

/// Default point-to-point subnet for the tunnel.
pub const DEFAULT_CIDR: &str = "10.200.0.1/30";

/// Firewall mark applied to the server's QUIC UDP socket to break routing loops.
pub const SO_MARK: u32 = 0x4f54;

/// Priority of the policy routing rule that bypasses the tunnel.
pub const POLICY_RULE_PREF: u32 = 100;

/// Routing table used for the tunnel default route helper.
pub const POLICY_TABLE: u32 = 200;

/// Interval between control-stream pings.
pub const PING_INTERVAL: Duration = Duration::from_secs(3);

/// Number of consecutive missed pongs before a peer is declared dead.
pub const MAX_MISSED_PONGS: u64 = 3;

/// Default interval for periodic telemetry log lines.
pub const TELEMETRY_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// The maximum encoded frame payload accepted by [`read_frame`].
pub const MAX_FRAME_LEN: usize = u16::MAX as usize;

/// Reason carried by an [`ControlFrame::AuthReject`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectReason {
    /// The token presented by the exit node did not match the active token.
    BadToken,
    /// The server is already serving a different exit node and refused this one.
    SlotOccupied,
    /// The frame or handshake shape was unexpected.
    ProtocolError,
    /// The server is shutting down.
    ShuttingDown,
}

/// A single control-stream frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlFrame {
    /// Sent by the exit node to prove possession of the shared token.
    AuthHello {
        /// Random per-connection nonce.
        client_nonce: [u8; SECRET_LEN],
        /// `HMAC(token, "client" || channel_binding || client_nonce)`.
        proof: [u8; SECRET_LEN],
    },
    /// Sent by the server after a successful [`ControlFrame::AuthHello`].
    AuthAck {
        /// Random server nonce mixed into the server proof.
        server_nonce: [u8; SECRET_LEN],
        /// `HMAC(token, "server" || channel_binding || client_nonce || server_nonce)`.
        proof: [u8; SECRET_LEN],
        /// Tunnel IP the exit node must assign to its TUN device.
        assigned_tun_ip: String,
        /// Tunnel IP of the server's TUN device.
        server_tun_ip: String,
        /// MTU the exit node should use.
        mtu: u16,
    },
    /// Sent by the server when authentication fails.
    AuthReject {
        /// Machine readable rejection cause.
        reason: RejectReason,
    },
    /// Liveness probe.
    Ping {
        /// Monotonic sequence number.
        seq: u64,
        /// Sender wall clock in nanoseconds.
        tx_timestamp_ns: u64,
    },
    /// Liveness reply.
    Pong {
        /// Sequence number being acknowledged.
        seq: u64,
        /// Echo of the original `tx_timestamp_ns`.
        echo_tx_ns: u64,
    },
    /// Sent before closing when the developer regenerates the token.
    TokenRevoked,
}

/// Error raised while framing control messages.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Underlying I/O failure while reading or writing the stream.
    #[error("control stream I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The frame payload could not be encoded or decoded.
    #[error("control frame encoding error: {0}")]
    Codec(#[from] serde_json::Error),
    /// The frame claimed a length larger than [`MAX_FRAME_LEN`].
    #[error("control frame of {0} bytes exceeds the maximum of {1}")]
    TooLarge(usize, usize),
}

/// Writes a single length-prefixed frame to `writer`.
pub async fn write_frame<W>(writer: &mut W, frame: &ControlFrame) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
{
    let payload = serde_json::to_vec(frame)?;
    if payload.len() > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(payload.len(), MAX_FRAME_LEN));
    }
    writer
        .write_all(&(payload.len() as u16).to_be_bytes())
        .await?;
    writer.write_all(&payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single length-prefixed frame from `reader`.
pub async fn read_frame<R>(reader: &mut R) -> Result<ControlFrame, FrameError>
where
    R: AsyncRead + Unpin,
{
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(serde_json::from_slice(&payload)?)
}

/// Point-in-time traffic counters shared between the hot path and telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStats {
    /// Total bytes forwarded from TUN into the tunnel.
    pub tx_bytes: u64,
    /// Total bytes forwarded from the tunnel into TUN.
    pub rx_bytes: u64,
    /// Total packets forwarded from TUN into the tunnel.
    pub tx_packets: u64,
    /// Total packets forwarded from the tunnel into TUN.
    pub rx_packets: u64,
    /// Datagrams dropped because they were too large or the link was saturated.
    pub dropped_packets: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frame_roundtrip() {
        let frame = ControlFrame::Ping {
            seq: 42,
            tx_timestamp_ns: 1_234,
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &frame).await.unwrap();
        let decoded = read_frame(&mut &buf[..]).await.unwrap();
        assert_eq!(frame, decoded);
    }

    #[tokio::test]
    async fn auth_frame_roundtrip() {
        let frame = ControlFrame::AuthAck {
            server_nonce: [7u8; SECRET_LEN],
            proof: [9u8; SECRET_LEN],
            assigned_tun_ip: DEFAULT_EXIT_TUN_IP.to_string(),
            server_tun_ip: DEFAULT_SERVER_TUN_IP.to_string(),
            mtu: DEFAULT_MTU,
        };
        let mut buf = Vec::new();
        write_frame(&mut buf, &frame).await.unwrap();
        let decoded = read_frame(&mut &buf[..]).await.unwrap();
        assert_eq!(frame, decoded);
    }
}
