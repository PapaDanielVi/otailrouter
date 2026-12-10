//! Networking helpers for otailrouter: TUN devices, routing and NAT.
//!
//! The crate is split by responsibility:
//! - [`tun`] owns asynchronous packet I/O on the TUN interface.
//! - [`route`] configures addresses, forwarding and loop-prevention rules.
//! - [`nat`] manages the isolated nftables table used on the exit node.

use std::io::Write;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

pub mod nat;
pub mod route;
pub mod tun;

pub use nat::{apply_egress_nat, teardown_egress_nat};
pub use route::{
    add_policy_routing, configure_tun, disable_gateway_redirect, egress_default_iface,
    enable_gateway_redirect, enable_ip_forwarding, forwarding_state,
};
pub use tun::AsyncTun;

/// Runs an external command, returning an error if it exits non-zero.
pub fn run_command(program: &str, args: &[&str]) -> Result<()> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `{program}`"))?;
    if !output.status.success() {
        bail!(
            "command `{program} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Runs an external command and captures its standard output as a string.
pub fn capture_command(program: &str, args: &[&str]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute `{program}`"))?;
    if !output.status.success() {
        bail!(
            "command `{program} {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Feeds an nftables script to `nft -f -` on stdin.
pub fn run_nft_script(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to spawn `nft`; is nftables installed?")?;
    {
        let stdin = child.stdin.as_mut().context("nft stdin unavailable")?;
        stdin
            .write_all(script.as_bytes())
            .context("failed to write the nftables script")?;
    }
    let output = child
        .wait_with_output()
        .context("failed to wait for `nft`")?;
    if !output.status.success() {
        bail!(
            "`nft` rejected the ruleset: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}
