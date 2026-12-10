//! systemd integration: embedded unit templates plus install/uninstall helpers.

use std::path::Path;

use anyhow::Result;

/// Embedded reference server unit.
pub const SERVER_UNIT_TEMPLATE: &str =
    include_str!("../../../packaging/systemd/otailrouter-server.service");

/// Embedded reference exit unit.
pub const EXIT_UNIT_TEMPLATE: &str =
    include_str!("../../../packaging/systemd/otailrouter-exit.service");

const SERVER_UNIT_PATH: &str = "/etc/systemd/system/otailrouter-server.service";
const EXIT_UNIT_PATH: &str = "/etc/systemd/system/otailrouter-exit.service";

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn render(template: &str, binary: &Path, config: &Path) -> String {
    template
        .replace("@BINARY@", &binary.display().to_string())
        .replace("@CONFIG@", &config.display().to_string())
}

/// Installs and starts the server unit.
pub fn install_server(binary: &Path, config: &Path) -> Result<()> {
    install_unit(
        SERVER_UNIT_PATH,
        SERVER_UNIT_TEMPLATE,
        binary,
        config,
        "otailrouter-server",
    )
}

/// Installs and starts the exit unit.
pub fn install_exit(binary: &Path, config: &Path) -> Result<()> {
    install_unit(
        EXIT_UNIT_PATH,
        EXIT_UNIT_TEMPLATE,
        binary,
        config,
        "otailrouter-exit",
    )
}

/// Stops and removes the server unit.
pub fn uninstall_server() -> Result<()> {
    uninstall_unit(SERVER_UNIT_PATH, "otailrouter-server")
}

/// Stops and removes the exit unit.
pub fn uninstall_exit() -> Result<()> {
    uninstall_unit(EXIT_UNIT_PATH, "otailrouter-exit")
}

#[cfg(target_os = "linux")]
fn install_unit(
    unit_path: &str,
    template: &str,
    binary: &Path,
    config: &Path,
    unit: &str,
) -> Result<()> {
    use anyhow::Context;

    use otr_net::run_command;

    let contents = render(template, binary, config);
    std::fs::write(unit_path, contents)
        .with_context(|| format!("failed to write unit file {unit_path}"))?;
    run_command("systemctl", &["daemon-reload"])?;
    run_command("systemctl", &["enable", "--now", unit])?;
    log::info!("installed and started {unit}");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn install_unit(
    _unit_path: &str,
    _template: &str,
    _binary: &Path,
    _config: &Path,
    _unit: &str,
) -> Result<()> {
    anyhow::bail!("systemd service installation is only supported on Linux")
}

#[cfg(target_os = "linux")]
fn uninstall_unit(unit_path: &str, unit: &str) -> Result<()> {
    use anyhow::Context;

    use otr_net::run_command;

    let _ = run_command("systemctl", &["disable", "--now", unit]);
    if Path::new(unit_path).exists() {
        std::fs::remove_file(unit_path)
            .with_context(|| format!("failed to remove unit file {unit_path}"))?;
    }
    let _ = run_command("systemctl", &["daemon-reload"]);
    log::info!("removed {unit}");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn uninstall_unit(_unit_path: &str, _unit: &str) -> Result<()> {
    anyhow::bail!("systemd service removal is only supported on Linux")
}
