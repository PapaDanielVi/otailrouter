//! `otailrouter` entry point: CLI parsing, logging setup and command dispatch.

mod cli;
mod config;
mod control;
mod exit;
mod handshake;
mod logging;
mod server;
mod service;
mod status;
mod telemetry;
mod tunnel;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

use crate::cli::{
    Cli, Command, ExitCommand, ExitStartArgs, JoinArgs, LeaveArgs, ServerCommand, ServerStartArgs,
    ServiceArgs, StatusArgs, TokenArgs, TokenCommand,
};
use otr_crypto::{secret_from_token, TokenStore};
use otr_ipc::{query, Request};

fn main() -> Result<()> {
    let cli = Cli::parse();
    logging::init(cli.log.as_deref());

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build the async runtime")?;
    runtime.block_on(run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Server(command) => run_server(command).await,
        Command::Exit(command) => run_exit(command).await,
        Command::Join(args) => run_join(args).await,
    }
}

async fn run_server(command: ServerCommand) -> Result<()> {
    match command {
        ServerCommand::Start(args) => run_server_start(args).await,
        ServerCommand::Token(TokenCommand::Show(args)) => token_show(args),
        ServerCommand::Token(TokenCommand::Regenerate(args)) => token_regenerate(args).await,
        ServerCommand::Status(args) => {
            status::run("server", args.socket, args.json, args.watch).await
        }
        ServerCommand::InstallService(args) => install_server_service(args),
        ServerCommand::UninstallService => service::uninstall_server(),
        ServerCommand::RouteApply(args) => {
            otr_net::add_policy_routing(
                args.mark,
                &args.iface,
                otr_proto::POLICY_RULE_PREF,
                otr_proto::POLICY_TABLE,
            )?;
            println!(
                "Installed fwmark 0x{:x} policy routing via {}.",
                args.mark, args.iface
            );
            Ok(())
        }
    }
}

async fn run_server_start(args: ServerStartArgs) -> Result<()> {
    let path = args.config.unwrap_or_else(config::default_server_path);
    let mut server_config = config::load_server(&path)?;
    if let Some(listen) = args.listen {
        server_config.listen = listen;
    }
    if let Some(iface) = args.iface {
        server_config.iface = iface;
    }
    if let Some(cidr) = args.cidr {
        server_config.cidr = cidr;
    }
    if let Some(mtu) = args.mtu {
        server_config.mtu = mtu;
    }
    if args.redirect_gateway {
        server_config.redirect_gateway = true;
    }

    tokio::select! {
        result = server::run(server_config) => result,
        _ = shutdown_signal() => {
            log::info!("received shutdown signal; stopping the server");
            Ok(())
        }
    }
}

async fn run_exit(command: ExitCommand) -> Result<()> {
    match command {
        ExitCommand::Start(args) => run_exit_start(args).await,
        ExitCommand::Status(args) => status::run("exit", args.socket, args.json, args.watch).await,
        ExitCommand::Leave(args) => run_leave(args),
        ExitCommand::InstallService(args) => install_exit_service(args),
        ExitCommand::UninstallService => service::uninstall_exit(),
    }
}

async fn run_exit_start(args: ExitStartArgs) -> Result<()> {
    let path = args.config.unwrap_or_else(config::default_exit_path);
    let exit_config = config::load_exit(&path)?;
    tokio::select! {
        result = exit::run(exit_config) => result,
        _ = shutdown_signal() => {
            log::info!("received shutdown signal; tearing down NAT and exiting");
            let _ = otr_net::teardown_egress_nat();
            Ok(())
        }
    }
}

async fn run_join(args: JoinArgs) -> Result<()> {
    secret_from_token(&args.token)
        .context("the provided token is not a valid otailrouter token")?;

    let config_path = args.config.unwrap_or_else(config::default_exit_path);
    let exit_config = config::ExitConfig {
        server: args.server.clone(),
        token: args.token.clone(),
        egress_iface: args.egress_iface.clone(),
        ..config::ExitConfig::default()
    };
    config::save_exit(&config_path, &exit_config)?;
    log::info!("wrote exit configuration to {}", config_path.display());

    if args.install_service {
        service::install_exit(&args.binary, &config_path)?;
        println!("Installed and started the otailrouter exit service.");
        Ok(())
    } else {
        tokio::select! {
            result = exit::run(exit_config) => result,
            _ = shutdown_signal() => {
                log::info!("received shutdown signal; tearing down NAT and exiting");
                let _ = otr_net::teardown_egress_nat();
                Ok(())
            }
        }
    }
}

fn token_show(args: TokenArgs) -> Result<()> {
    let token_file = resolve_token_file(&args);
    let store = TokenStore::new(token_file);
    let record = store.load_or_create()?;
    println!("token: {}", record.token);
    println!("sha256: {}", record.token_hash);
    println!();
    println!("ready-to-copy join command:");
    println!(
        "  otailrouter join <SERVER_IP>:{} --token {}",
        otr_proto::DEFAULT_PORT,
        record.token
    );
    Ok(())
}

async fn token_regenerate(args: TokenArgs) -> Result<()> {
    let token_file = resolve_token_file(&args);
    let store = TokenStore::new(token_file.clone());
    let record = store.regenerate()?;
    println!("token: {}", record.token);
    println!("sha256: {}", record.token_hash);

    // Best effort: ask a running server to reload and evict the current peer.
    let socket = args
        .config
        .clone()
        .unwrap_or_else(config::default_server_path);
    if let Ok(server_config) = config::load_server(&socket) {
        if server_config.socket_path.exists() {
            match query(&server_config.socket_path, &Request::ReloadToken).await {
                Ok(response) if response.ok => {
                    println!("active exit node notified and disconnected.");
                }
                Ok(response) => {
                    eprintln!(
                        "warning: reload failed: {}",
                        response.error.unwrap_or_default()
                    );
                }
                Err(err) => eprintln!("warning: could not notify the running server: {err}"),
            }
        }
    }
    Ok(())
}

fn resolve_token_file(args: &TokenArgs) -> PathBuf {
    if let Some(path) = &args.token_file {
        return path.clone();
    }
    let config_path = args
        .config
        .clone()
        .unwrap_or_else(config::default_server_path);
    config::load_server(&config_path)
        .map(|cfg| cfg.token_file)
        .unwrap_or_else(|_| TokenStore::default_path())
}

fn install_server_service(args: ServiceArgs) -> Result<()> {
    let config_path = args.config.unwrap_or_else(config::default_server_path);
    if !config_path.exists() {
        config::save_server(&config_path, &config::ServerConfig::default())?;
        log::info!("wrote a default server config to {}", config_path.display());
    }
    service::install_server(&args.binary, &config_path)
}

fn install_exit_service(args: ServiceArgs) -> Result<()> {
    let config_path = args.config.unwrap_or_else(config::default_exit_path);
    if !config_path.exists() {
        anyhow::bail!(
            "no exit config at {}; run `otailrouter join` first",
            config_path.display()
        );
    }
    service::install_exit(&args.binary, &config_path)
}

fn run_leave(args: LeaveArgs) -> Result<()> {
    let config_path = args.config.unwrap_or_else(config::default_exit_path);
    let _ = service::uninstall_exit();
    let _ = otr_net::teardown_egress_nat();
    if config_path.exists() {
        std::fs::remove_file(&config_path)
            .with_context(|| format!("failed to remove {}", config_path.display()))?;
    }
    println!(
        "Left the tunnel, removed NAT rules and deleted {}.",
        config_path.display()
    );
    Ok(())
}

#[allow(dead_code)]
fn unused_status_args(_args: StatusArgs) {}

/// Resolves when the process receives SIGINT (Ctrl-C) or, on Unix, SIGTERM.
///
/// systemd sends SIGTERM on `systemctl stop`, so listening for it lets the
/// daemons restore routing and NAT state instead of leaving it stranded.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
