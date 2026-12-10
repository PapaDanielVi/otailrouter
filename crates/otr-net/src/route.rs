//! Routing, interface configuration and loop-prevention helpers.
//!
//! The Linux implementation shells out to `ip`; this keeps the crate free of a
//! netlink dependency while remaining scriptable and easy to audit. The macOS
//! build returns `Unsupported` because the tunnel daemons only target Linux.

#[cfg(target_os = "linux")]
mod platform {
    use anyhow::{bail, Context, Result};

    use crate::{capture_command, run_command};

    /// Applies an address, MTU and up-state to a freshly created TUN device.
    pub fn configure_tun(iface: &str, cidr: &str, mtu: u16) -> Result<()> {
        run_command("ip", &["addr", "replace", cidr, "dev", iface])
            .with_context(|| format!("failed to assign {cidr} to {iface}"))?;
        run_command(
            "ip",
            &["link", "set", "dev", iface, "up", "mtu", &mtu.to_string()],
        )
        .with_context(|| format!("failed to bring {iface} up with MTU {mtu}"))?;
        Ok(())
    }

    /// Enables IPv4 and/or IPv6 forwarding via sysctl.
    pub fn enable_ip_forwarding(ipv4: bool, ipv6: bool) -> Result<()> {
        if ipv4 {
            std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n")
                .context("failed to enable IPv4 forwarding")?;
        }
        if ipv6 {
            // Best effort: IPv6 forwarding may be compiled out on some kernels.
            let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", b"1\n");
        }
        Ok(())
    }

    /// Installs the `fwmark` policy rule that keeps the server's own QUIC
    /// traffic out of the tunnel when the VPS default route points at `otail0`.
    pub fn add_policy_routing(mark: u32, iface: &str, rule_pref: u32, table: u32) -> Result<()> {
        let mark_hex = format!("0x{mark:x}");
        // Ignore "already exists" style failures so the helper is idempotent.
        let _ = run_command(
            "ip",
            &[
                "rule",
                "add",
                "fwmark",
                &mark_hex,
                "lookup",
                "main",
                "pref",
                &rule_pref.to_string(),
            ],
        );
        let _ = run_command(
            "ip",
            &[
                "route",
                "add",
                "default",
                "dev",
                iface,
                "table",
                &table.to_string(),
            ],
        );
        Ok(())
    }

    /// Routes the host's default traffic into `iface` while keeping packets that
    /// carry `mark` on the physical uplink.
    ///
    /// Two policy rules are installed: a high-priority rule that sends marked
    /// packets to the `main` table (the real default gateway), and a lower
    /// priority catch-all rule that sends everything else to `table`, whose only
    /// route points at `iface`. The `main` table is never touched, so the change
    /// is fully reversible by deleting the two rules and flushing `table`.
    pub fn enable_gateway_redirect(
        iface: &str,
        mark: u32,
        rule_pref: u32,
        table: u32,
    ) -> Result<()> {
        // Start from a clean slate so repeated calls stay idempotent.
        let _ = disable_gateway_redirect(mark, rule_pref, table);

        let mark_hex = format!("0x{mark:x}");
        let redirect_pref = rule_pref + 100;

        // Marked server packets keep using the physical uplink (loop prevention).
        run_command(
            "ip",
            &[
                "rule",
                "add",
                "fwmark",
                &mark_hex,
                "lookup",
                "main",
                "pref",
                &rule_pref.to_string(),
            ],
        )
        .with_context(|| format!("failed to add the fwmark {mark_hex} bypass rule"))?;

        // The tunnel default route lives in its own isolated table.
        run_command(
            "ip",
            &[
                "route",
                "replace",
                "default",
                "dev",
                iface,
                "table",
                &table.to_string(),
            ],
        )
        .with_context(|| format!("failed to add the tunnel default route in table {table}"))?;

        // Everything else falls into the tunnel.
        run_command(
            "ip",
            &[
                "rule",
                "add",
                "from",
                "all",
                "lookup",
                &table.to_string(),
                "pref",
                &redirect_pref.to_string(),
            ],
        )
        .with_context(|| format!("failed to add the redirect rule for table {table}"))?;

        Ok(())
    }

    /// Removes the rules and route installed by [`enable_gateway_redirect`].
    pub fn disable_gateway_redirect(mark: u32, rule_pref: u32, table: u32) -> Result<()> {
        let mark_hex = format!("0x{mark:x}");
        let redirect_pref = rule_pref + 100;

        // Best effort: each step is safe to repeat even if a rule is absent.
        let _ = run_command(
            "ip",
            &[
                "rule",
                "del",
                "fwmark",
                &mark_hex,
                "lookup",
                "main",
                "pref",
                &rule_pref.to_string(),
            ],
        );
        let _ = run_command(
            "ip",
            &[
                "rule",
                "del",
                "from",
                "all",
                "lookup",
                &table.to_string(),
                "pref",
                &redirect_pref.to_string(),
            ],
        );
        let _ = run_command("ip", &["route", "flush", "table", &table.to_string()]);
        Ok(())
    }

    /// Returns the interface carrying the current IPv4 default route.
    pub fn egress_default_iface() -> Result<String> {
        let output = capture_command("ip", &["route", "show", "default"])?;
        parse_default_iface(&output)
            .ok_or_else(|| anyhow::anyhow!("could not detect a default egress interface"))
    }

    fn parse_default_iface(output: &str) -> Option<String> {
        for line in output.lines() {
            let mut tokens = line.split_whitespace();
            while let Some(token) = tokens.next() {
                if token == "dev" {
                    return tokens.next().map(str::to_string);
                }
            }
        }
        None
    }

    /// Sets `SO_MARK` on a socket so its packets can bypass the tunnel route.
    pub fn set_so_mark(fd: std::os::fd::RawFd, mark: u32) -> Result<()> {
        let value = mark as libc::c_int;
        // SAFETY: setsockopt on a valid descriptor with a correctly sized value.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &value as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            bail!("failed to set SO_MARK: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Enables `accept_local` style settings are intentionally left to the
    /// operator; this only reports the active forwarding state for diagnostics.
    pub fn forwarding_state() -> Result<(bool, bool)> {
        let v4 = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        let v6 = std::fs::read_to_string("/proc/sys/net/ipv6/conf/all/forwarding")
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        Ok((v4, v6))
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use anyhow::{bail, Result};

    /// TUN configuration is only supported on Linux.
    pub fn configure_tun(_iface: &str, _cidr: &str, _mtu: u16) -> Result<()> {
        bail!("interface configuration is only supported on Linux")
    }

    /// Forwarding is only supported on Linux.
    pub fn enable_ip_forwarding(_ipv4: bool, _ipv6: bool) -> Result<()> {
        bail!("IP forwarding is only supported on Linux")
    }

    /// Policy routing is only supported on Linux.
    pub fn add_policy_routing(
        _mark: u32,
        _iface: &str,
        _rule_pref: u32,
        _table: u32,
    ) -> Result<()> {
        bail!("policy routing is only supported on Linux")
    }

    /// Gateway redirection is only supported on Linux.
    pub fn enable_gateway_redirect(
        _iface: &str,
        _mark: u32,
        _rule_pref: u32,
        _table: u32,
    ) -> Result<()> {
        bail!("gateway redirection is only supported on Linux")
    }

    /// Gateway redirection cleanup is only supported on Linux.
    pub fn disable_gateway_redirect(_mark: u32, _rule_pref: u32, _table: u32) -> Result<()> {
        bail!("gateway redirection is only supported on Linux")
    }

    /// Default interface detection is only supported on Linux.
    pub fn egress_default_iface() -> Result<String> {
        bail!("default interface detection is only supported on Linux")
    }

    /// Forwarding state inspection is only supported on Linux.
    pub fn forwarding_state() -> Result<(bool, bool)> {
        bail!("forwarding state inspection is only supported on Linux")
    }
}

pub use platform::*;
