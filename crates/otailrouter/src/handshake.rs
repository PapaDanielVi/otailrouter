//! Control-stream mutual authentication.
//!
//! Both peers derive a channel binding from the live TLS 1.3 handshake and then
//! exchange HMAC-SHA256 proofs keyed by the shared token. A party that does not
//! hold the token, including a TLS-terminating MITM with a swapped certificate,
//! cannot produce a valid proof because its channel binding differs.

use anyhow::{bail, Context, Result};
use quinn::{Connection, RecvStream, SendStream};

use otr_crypto::{client_proof, proofs_match, random_nonce, server_proof};
use otr_proto::{read_frame, write_frame, ControlFrame, RejectReason, EXPORTER_LABEL, SECRET_LEN};

/// Outcome of a successful server-side authentication.
pub struct ServerAuth {
    /// Client nonce offered in the handshake.
    pub client_nonce: [u8; SECRET_LEN],
    /// Server nonce returned in the ack.
    pub server_nonce: [u8; SECRET_LEN],
    /// Control stream send half.
    pub send: SendStream,
    /// Control stream receive half.
    pub recv: RecvStream,
}

/// Outcome of a successful client-side authentication.
pub struct ClientAuth {
    /// Tunnel IP the exit node must adopt.
    pub assigned_tun_ip: String,
    /// Tunnel IP of the server end.
    #[allow(dead_code)]
    pub server_tun_ip: String,
    /// Negotiated MTU.
    pub mtu: u16,
    /// Control stream send half.
    pub send: SendStream,
    /// Control stream receive half.
    pub recv: RecvStream,
}

fn channel_binding(conn: &Connection) -> Result<[u8; SECRET_LEN]> {
    let mut binding = [0u8; SECRET_LEN];
    conn.export_keying_material(&mut binding, EXPORTER_LABEL, b"")
        .map_err(|_| anyhow::anyhow!("failed to derive the TLS exporter channel binding"))?;
    Ok(binding)
}

/// Server side of the handshake. Accepts the control stream, verifies the client
/// proof against `token` and replies with the server proof.
pub async fn authenticate_server(
    conn: &Connection,
    token: &[u8; SECRET_LEN],
    assigned_tun_ip: &str,
    server_tun_ip: &str,
    mtu: u16,
) -> Result<ServerAuth> {
    let (mut send, mut recv) = conn
        .accept_bi()
        .await
        .context("failed to accept the control stream")?;

    let hello = read_frame(&mut recv)
        .await
        .context("failed to read the auth hello")?;
    let (client_nonce, proof) = match hello {
        ControlFrame::AuthHello {
            client_nonce,
            proof,
        } => (client_nonce, proof),
        other => {
            let _ = write_frame(
                &mut send,
                &ControlFrame::AuthReject {
                    reason: RejectReason::ProtocolError,
                },
            )
            .await;
            bail!("expected AuthHello, got {other:?}");
        }
    };

    let binding = channel_binding(conn)?;
    let expected = client_proof(token, &binding, &client_nonce);
    if !proofs_match(&expected, &proof) {
        let _ = write_frame(
            &mut send,
            &ControlFrame::AuthReject {
                reason: RejectReason::BadToken,
            },
        )
        .await;
        bail!("exit node presented an invalid token proof");
    }

    let server_nonce = random_nonce();
    let server_proof = server_proof(token, &binding, &client_nonce, &server_nonce);
    write_frame(
        &mut send,
        &ControlFrame::AuthAck {
            server_nonce,
            proof: server_proof,
            assigned_tun_ip: assigned_tun_ip.to_string(),
            server_tun_ip: server_tun_ip.to_string(),
            mtu,
        },
    )
    .await
    .context("failed to send the auth ack")?;

    Ok(ServerAuth {
        client_nonce,
        server_nonce,
        send,
        recv,
    })
}

/// Client side of the handshake. Opens the control stream, sends its proof and
/// verifies the server proof before returning the assigned tunnel parameters.
pub async fn authenticate_client(
    conn: &Connection,
    token: &[u8; SECRET_LEN],
) -> Result<ClientAuth> {
    let binding = channel_binding(conn)?;
    let client_nonce = random_nonce();
    let proof = client_proof(token, &binding, &client_nonce);

    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .context("failed to open the control stream")?;
    write_frame(
        &mut send,
        &ControlFrame::AuthHello {
            client_nonce,
            proof,
        },
    )
    .await
    .context("failed to send the auth hello")?;

    let reply = read_frame(&mut recv)
        .await
        .context("failed to read the auth reply")?;
    match reply {
        ControlFrame::AuthAck {
            server_nonce,
            proof: server_proof_value,
            assigned_tun_ip,
            server_tun_ip,
            mtu,
        } => {
            let expected = server_proof(token, &binding, &client_nonce, &server_nonce);
            if !proofs_match(&expected, &server_proof_value) {
                bail!(
                    "server failed to prove possession of the token; refusing to trust this session"
                );
            }
            Ok(ClientAuth {
                assigned_tun_ip,
                server_tun_ip,
                mtu,
                send,
                recv,
            })
        }
        ControlFrame::AuthReject { reason } => {
            bail!("server rejected authentication: {reason:?}")
        }
        other => bail!("expected AuthAck, got {other:?}"),
    }
}
