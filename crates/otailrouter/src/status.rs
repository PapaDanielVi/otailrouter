//! Rendering for the `status` subcommands.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;

use otr_ipc::{query, Request, StatusReport};

/// Queries the daemon IPC socket, optionally refreshing once per second.
pub async fn run(role: &str, socket: Option<PathBuf>, json: bool, watch: bool) -> Result<()> {
    let path = socket.unwrap_or_else(|| Request::default_socket(role));
    loop {
        match query(&path, &Request::Status).await {
            Ok(response) => {
                if !response.ok {
                    eprintln!("error: {}", response.error.unwrap_or_default());
                    return Ok(());
                }
                if let Some(status) = response.status {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&status)?);
                    } else {
                        print_report(&status);
                    }
                }
            }
            Err(err) => {
                eprintln!("failed to query {}: {err}", path.display());
                if !watch {
                    return Err(err);
                }
            }
        }
        if !watch {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    Ok(())
}

fn print_report(report: &StatusReport) {
    println!("role:        {}", report.role);
    println!("state:       {}", report.state);
    println!("uptime:      {}", format_duration(report.uptime_secs));
    if let Some(iface) = &report.tun_iface {
        println!("tun:         {iface}");
    }
    if let Some(endpoint) = &report.server_endpoint {
        println!("server:      {endpoint}");
    }
    if let Some(peer) = &report.peer {
        println!("peer:        {peer}");
    }
    if let Some(rtt) = report.rtt_ms {
        println!("rtt:         {rtt:.1} ms");
    }
    if let Some(fingerprint) = &report.cert_fingerprint {
        println!("cert sha256: {fingerprint}");
    }
    if let Some(hint) = &report.token_hint {
        println!("token:       {hint}");
    }
    if let Some(note) = &report.note {
        println!("note:        {note}");
    }
    println!(
        "throughput:  up {:.2} Mbps / down {:.2} Mbps",
        report.tx_bps / 1_000_000.0,
        report.rx_bps / 1_000_000.0
    );
    println!(
        "totals:      tx {} ({} pkt) / rx {} ({} pkt) / dropped {}",
        format_bytes(report.tx_bytes),
        report.tx_packets,
        format_bytes(report.rx_bytes),
        report.rx_packets,
        report.dropped_packets
    );
    if report.reconnect_count > 0 {
        println!("reconnects:  {}", report.reconnect_count);
    }
}

fn format_duration(secs: u64) -> String {
    let hours = secs / 3_600;
    let minutes = (secs % 3_600) / 60;
    let seconds = secs % 60;
    if hours > 0 {
        format!("{hours}h {minutes}m {seconds}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds}s")
    } else {
        format!("{seconds}s")
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.2} {}", UNITS[unit])
}
