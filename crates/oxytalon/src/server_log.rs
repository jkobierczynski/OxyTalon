//! This process's log: on stderr (`daemon.log` for a daemon), and a daemon's
//! also in its Logger.

use std::fmt::{Debug, Write};
use std::io::IsTerminal;

use oxytalon_core::activity::{self, Level};
use tracing::field::{Field, Visit};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

pub(crate) fn init(daemon: bool) {
    if daemon {
        activity::keep_log();
    }
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_env("OXYTALON_LOG").unwrap_or_else(|_| "info".into()))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::stderr().is_terminal()),
        )
        .with(daemon.then_some(ToLogger))
        .init();
}

struct ToLogger;

impl<S: tracing::Subscriber> Layer<S> for ToLogger {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let meta = event.metadata();
        let level = match *meta.level() {
            tracing::Level::ERROR => Level::Error,
            tracing::Level::WARN => Level::Warning,
            tracing::Level::INFO => Level::Info,
            _ => return,
        };
        let mut t = Text::default();
        event.record(&mut t);
        activity::log_line(
            level,
            part(meta.target()),
            &format!("{}{}", t.message, t.fields),
        );
    }
}

/// `oxytalon_proxy::server` is the part `proxy`.
fn part(target: &str) -> &str {
    let name = target.split("::").next().unwrap_or(target);
    name.strip_prefix("oxytalon_").unwrap_or(name)
}

#[derive(Default)]
struct Text {
    message: String,
    fields: String,
}

impl Visit for Text {
    fn record_str(&mut self, f: &Field, value: &str) {
        self.record_debug(f, &format_args!("{value}"));
    }

    fn record_debug(&mut self, f: &Field, value: &dyn Debug) {
        let _ = match f.name() {
            "message" => write!(self.message, "{value:?}"),
            name => write!(self.fields, " {name}={value:?}"),
        };
    }
}
