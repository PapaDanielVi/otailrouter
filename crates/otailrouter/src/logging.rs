//! Minimal structured logger.
//!
//! The daemons run under systemd and want single-line, timestamped entries on
//! stderr that journald can collect. We implement a tiny static `log::Log` sink
//! rather than pulling a full subscriber stack, which keeps the binary small.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use log::{Level, LevelFilter, Log, Metadata, Record};

/// Threshold as a `Level` discriminant; `0` disables logging entirely.
static MAX_LEVEL: AtomicU8 = AtomicU8::new(3);

static LOGGER: StderrLogger = StderrLogger;

struct StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let threshold = MAX_LEVEL.load(Ordering::Relaxed);
        threshold != 0 && (metadata.level() as u8) <= threshold
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        eprintln!(
            "[{} {:<5} {}] {}",
            timestamp(),
            record.level(),
            record.target(),
            record.args()
        );
    }

    fn flush(&self) {}
}

fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let secs_of_day = secs % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60,
        secs_of_day % 60
    )
}

/// Installs the global logger, honouring `--log` / `RUST_LOG` style overrides.
pub fn init(level_arg: Option<&str>) {
    let level = level_arg
        .and_then(parse_level)
        .or_else(|| {
            std::env::var("OTAILROUTER_LOG")
                .ok()
                .and_then(|v| parse_level(&v))
        })
        .unwrap_or(LevelFilter::Info);
    MAX_LEVEL.store(level_to_u8(level), Ordering::Relaxed);
    log::set_max_level(level);
    if log::set_logger(&LOGGER).is_err() {
        // A logger was already installed (for example by a test harness).
    }
}

fn level_to_u8(level: LevelFilter) -> u8 {
    match level {
        LevelFilter::Off => 0,
        LevelFilter::Error => Level::Error as u8,
        LevelFilter::Warn => Level::Warn as u8,
        LevelFilter::Info => Level::Info as u8,
        LevelFilter::Debug => Level::Debug as u8,
        LevelFilter::Trace => Level::Trace as u8,
    }
}

fn parse_level(value: &str) -> Option<LevelFilter> {
    match value.trim().to_ascii_lowercase().as_str() {
        "off" => Some(LevelFilter::Off),
        "error" => Some(LevelFilter::Error),
        "warn" | "warning" => Some(LevelFilter::Warn),
        "info" => Some(LevelFilter::Info),
        "debug" => Some(LevelFilter::Debug),
        "trace" => Some(LevelFilter::Trace),
        _ => None,
    }
}
