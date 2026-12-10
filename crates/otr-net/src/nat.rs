//! Exit-node NAT / masquerade management.
//!
//! A dedicated `inet otailrouter` table keeps every rule we add isolated from the
//! operator's existing firewall. Tear-down is a single atomic `delete table`, so
//! a crash or SIGTERM can never strand half-applied rules on the host.

#[cfg(target_os = "linux")]
mod platform {
    use anyhow::{Context, Result};

    use crate::run_nft_script;

    /// Name of the isolated nftables table used for all tunnel rules.
    pub const NFT_TABLE: &str = "inet otailrouter";

    /// Installs masquerade plus forwarding rules and MSS clamping for `egress`.
    pub fn apply_egress_nat(egress_iface: &str, tun_iface: &str, cidr: &str) -> Result<()> {
        // Recreate from scratch so repeated connects are idempotent.
        let _ = run_nft_script(&format!("delete table {NFT_TABLE}"));

        let script = format!(
            r#"table inet otailrouter {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        oifname "{egress_iface}" ip saddr {cidr} masquerade
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{tun_iface}" oifname "{egress_iface}" accept
        iifname "{egress_iface}" oifname "{tun_iface}" ct state established,related accept
        tcp flags syn tcp option maxseg size set rt mtu
    }}
}}
"#
        );
        run_nft_script(&script).with_context(|| {
            format!("failed to install nftables NAT rules for egress {egress_iface}")
        })?;
        Ok(())
    }

    /// Removes the isolated nftables table. Safe to call when it does not exist.
    pub fn teardown_egress_nat() -> Result<()> {
        let _ = run_nft_script(&format!("delete table {NFT_TABLE}"));
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use anyhow::{bail, Result};

    /// Name of the isolated nftables table used for all tunnel rules.
    pub const NFT_TABLE: &str = "inet otailrouter";

    /// NAT is only supported on Linux.
    pub fn apply_egress_nat(_egress_iface: &str, _tun_iface: &str, _cidr: &str) -> Result<()> {
        bail!("nftables NAT is only supported on Linux")
    }

    /// NAT teardown is only supported on Linux.
    pub fn teardown_egress_nat() -> Result<()> {
        bail!("nftables NAT is only supported on Linux")
    }
}

pub use platform::*;
