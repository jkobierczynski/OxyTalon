//! This process's log: on stderr (`daemon.log` for a daemon), and a daemon's
//! also in its Logger.

use std::fmt::{Debug, Write};
use std::io::IsTerminal;

use oxytalon_core::activity::{self, Level};
use tracing::field::{Field, Visit};
use tracing_subscriber::fmt::format::{self, Format, Writer};
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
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
                .with_ansi(std::io::stderr().is_terminal())
                .event_format(Lines {
                    all: format::format(),
                    in_file: daemon && !std::io::stderr().is_terminal(),
                }),
        )
        .with(daemon.then_some(ToLogger))
        .init();
    if daemon {
        let usual = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |p| {
            if !activity::is_text_kept_out() {
                return usual(p);
            }
            let at = p.location().map(ToString::to_string).unwrap_or_default();
            let text = p.payload_as_str().unwrap_or_default();
            tracing::error!("panicked at {at}: {text}");
        }));
    }
}

/// The lines on stderr. In a file, those of an encrypted project say when and
/// where only: the Logger has their text.
struct Lines {
    all: Format,
    in_file: bool,
}

impl<S, N> FormatEvent<S, N> for Lines
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut w: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        if !self.in_file || !activity::is_text_kept_out() {
            return self.all.format_event(ctx, w, event);
        }
        let m = event.metadata();
        SystemTime.format_time(&mut w)?;
        writeln!(
            w,
            " {:>5} {}:{}",
            m.level(),
            m.target(),
            m.line().unwrap_or_default()
        )
    }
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
