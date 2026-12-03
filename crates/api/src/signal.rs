//! What stops a daemon from outside, besides a Shutdown call.

/// Ctrl-C or SIGTERM.
#[cfg(unix)]
pub(crate) async fn stop() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
}

/// Ctrl-C, Ctrl-Break or the console window closing. A daemon started by the
/// CLI has no console and gets none of these; `oxytalon stop` stops it. A
/// handler that cannot be installed never fires (rather than stopping the
/// daemon at once).
#[cfg(windows)]
pub(crate) async fn stop() {
    use tokio::signal::windows;
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    let ctrl_break = async {
        if let Ok(mut s) = windows::ctrl_break()
            && s.recv().await.is_some()
        {
            return;
        }
        std::future::pending::<()>().await
    };
    let ctrl_close = async {
        if let Ok(mut s) = windows::ctrl_close()
            && s.recv().await.is_some()
        {
            return;
        }
        std::future::pending::<()>().await
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = ctrl_break => {}
        _ = ctrl_close => {}
    }
}
