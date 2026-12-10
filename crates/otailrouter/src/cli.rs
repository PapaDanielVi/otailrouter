//! Command line surface for the `otailrouter` binary.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Top-level CLI.
#[derive(Debug, Parser)]
#[command(
    name = "otailrouter",
    version,
    about = "Layer-3 IP tunnel over TLS 1.3 / QUIC"
)]
pub struct Cli {
    /// Log level override (`error`, `warn`, `info`, `debug`, `trace`).
    #[arg(long, global = true, env = "OTAILROUTER_LOG")]
    pub log: Option<String>,

    /// The subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Server daemon and management commands.
    #[command(subcommand)]
    Server(ServerCommand),
    /// Exit-node daemon and management commands.
    #[command(subcommand)]
    Exit(ExitCommand),
    /// One-shot setup that writes the exit config and optionally installs it.
    Join(JoinArgs),
}

/// Server subcommands.
#[derive(Debug, Subcommand)]
pub enum ServerCommand {
    /// Start the server daemon.
    Start(ServerStartArgs),
    /// Inspect or rotate the join token.
    #[command(subcommand)]
    Token(TokenCommand),
    /// Query a running server over its IPC socket.
    Status(StatusArgs),
    /// Install and start the systemd unit.
    InstallService(ServiceArgs),
    /// Stop and remove the systemd unit.
    UninstallService,
    /// Apply the loop-prevention policy routing helper.
    RouteApply(RouteApplyArgs),
}

/// Token subcommands.
#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Display the current token and a ready-to-copy join command.
    Show(TokenArgs),
    /// Mint a new token, persist it and evict the active exit node.
    Regenerate(TokenArgs),
}

/// Exit subcommands.
#[derive(Debug, Subcommand)]
pub enum ExitCommand {
    /// Start the exit daemon.
    Start(ExitStartArgs),
    /// Query a running exit daemon over its IPC socket.
    Status(StatusArgs),
    /// Stop the service and clean up state.
    Leave(LeaveArgs),
    /// Install and start the systemd unit.
    InstallService(ServiceArgs),
    /// Stop and remove the systemd unit.
    UninstallService,
}

/// Arguments for `server start`.
#[derive(Debug, Args)]
pub struct ServerStartArgs {
    /// Path to the server config file.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Override the UDP listen address.
    #[arg(long)]
    pub listen: Option<String>,
    /// Override the TUN interface name.
    #[arg(long)]
    pub iface: Option<String>,
    /// Override the tunnel subnet.
    #[arg(long)]
    pub cidr: Option<String>,
    /// Override the interface MTU.
    #[arg(long)]
    pub mtu: Option<u16>,
    /// Redirect the VPS default gateway into the tunnel so all VPS traffic
    /// egresses through the exit node. Restored automatically on shutdown.
    #[arg(long)]
    pub redirect_gateway: bool,
}

/// Arguments for token operations.
#[derive(Debug, Args)]
pub struct TokenArgs {
    /// Path to the server config file, used to locate the token file.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Explicit token file override.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
}

/// Arguments for `status` commands.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Emit the raw JSON report.
    #[arg(long)]
    pub json: bool,
    /// Refresh once per second until interrupted.
    #[arg(long)]
    pub watch: bool,
    /// Explicit IPC socket path override.
    #[arg(long)]
    pub socket: Option<PathBuf>,
}

/// Arguments for `server route-apply`.
#[derive(Debug, Args)]
pub struct RouteApplyArgs {
    /// Firewall mark to install the policy rule for.
    #[arg(long, default_value_t = otr_proto::SO_MARK)]
    pub mark: u32,
    /// Tunnel interface name.
    #[arg(long, default_value = otr_proto::DEFAULT_IFACE)]
    pub iface: String,
}

/// Arguments for service install commands.
#[derive(Debug, Args)]
pub struct ServiceArgs {
    /// Path to the installed binary.
    #[arg(long, default_value = "/usr/local/bin/otailrouter")]
    pub binary: PathBuf,
    /// Path to the config file referenced by the unit.
    #[arg(long)]
    pub config: Option<PathBuf>,
}

/// Arguments for `join`.
#[derive(Debug, Args)]
pub struct JoinArgs {
    /// Server endpoint, `host:port`.
    pub server: String,
    /// Join token presented to the server.
    #[arg(long)]
    pub token: String,
    /// Egress interface override for NAT.
    #[arg(long)]
    pub egress_iface: Option<String>,
    /// Write config and install/start the systemd unit.
    #[arg(long)]
    pub install_service: bool,
    /// Where to write the exit config.
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Path to the installed binary for service installation.
    #[arg(long, default_value = "/usr/local/bin/otailrouter")]
    pub binary: PathBuf,
}

/// Arguments for `exit start`.
#[derive(Debug, Args)]
pub struct ExitStartArgs {
    /// Path to the exit config file.
    #[arg(long)]
    pub config: Option<PathBuf>,
}

/// Arguments for `exit leave`.
#[derive(Debug, Args)]
pub struct LeaveArgs {
    /// Path to the exit config file.
    #[arg(long)]
    pub config: Option<PathBuf>,
}
