//! Who holds the engine's database connections, and for how long.
//!
//! Almost everything goes through the writing connection (`Engine::store`)
//! or the reading one (`Engine::reader`), each behind a mutex. A caller
//! that keeps one for long (a slow query, heavy work while holding it)
//! makes every other caller wait, and the daemon looks hung. A watchdog
//! thread logs the holder's source location once a lock has been held
//! for [`SLOW`], and again every [`REPEAT`] while it still is, so such a
//! stall names its cause in the daemon log.

use std::ops::{Deref, DerefMut};
use std::panic::Location;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

/// Held this long, a lock is logged.
pub const SLOW: Duration = Duration::from_secs(5);
/// Logged again this often while it is still held.
const REPEAT: Duration = Duration::from_secs(30);
/// How often the watchdog looks.
const TICK: Duration = Duration::from_secs(1);

/// The current holder of one lock.
#[derive(Default)]
pub(crate) struct Holder {
    now: Mutex<Option<Hold>>,
}

#[derive(Clone, Copy)]
struct Hold {
    since: Instant,
    at: &'static Location<'static>,
    /// Bumped per acquisition, so a log line is about one hold.
    n: u64,
}

impl Holder {
    fn set(&self, at: &'static Location<'static>) {
        let mut h = self.now.lock().unwrap_or_else(|p| p.into_inner());
        let n = h.map_or(0, |h| h.n) + 1;
        *h = Some(Hold {
            since: Instant::now(),
            at,
            n,
        });
    }

    fn clear(&self) {
        if let Some(h) = self.now.lock().unwrap_or_else(|p| p.into_inner()).as_mut() {
            // Keep the counter; forget the hold.
            h.since = Instant::now() + Duration::from_secs(365 * 86_400);
        }
    }

    /// (held for, where) when held for at least `min`.
    fn held(&self, min: Duration) -> Option<(Duration, &'static Location<'static>, u64)> {
        let h = (*self.now.lock().unwrap_or_else(|p| p.into_inner()))?;
        let d = Instant::now().checked_duration_since(h.since)?;
        (d >= min).then_some((d, h.at, h.n))
    }
}

/// A lock guard that tells its [`Holder`] when it is released.
pub(crate) struct Held<'a, T> {
    guard: MutexGuard<'a, T>,
    holder: &'a Holder,
}

impl<'a, T> Held<'a, T> {
    #[track_caller]
    pub(crate) fn lock(m: &'a Mutex<T>, holder: &'a Holder) -> Self {
        let at = Location::caller();
        // A panic while holding the lock leaves SQLite consistent
        // (transactions roll back), so a poisoned lock is safe to reuse.
        let guard = m.lock().unwrap_or_else(|p| p.into_inner());
        holder.set(at);
        Held { guard, holder }
    }
}

impl<T> Deref for Held<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.guard
    }
}

impl<T> DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.guard
    }
}

impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        self.holder.clear();
    }
}

/// The holders the watchdog looks at, by name.
pub(crate) trait Watched: Send + Sync + 'static {
    fn holders(&self) -> [(&'static str, &Holder); 2];
}

/// Start the watchdog thread; it ends with the engine.
pub(crate) fn start<E: Watched>(engine: &Arc<E>) {
    let weak: Weak<E> = Arc::downgrade(engine);
    let _ = std::thread::Builder::new()
        .name("oxytalon-lockwatch".into())
        .spawn(move || {
            let mut logged: [(u64, Option<Instant>); 2] = [(0, None); 2];
            loop {
                std::thread::sleep(TICK);
                let Some(e) = weak.upgrade() else { return };
                for (i, (name, h)) in e.holders().into_iter().enumerate() {
                    let Some((d, at, n)) = h.held(SLOW) else {
                        continue;
                    };
                    let due = logged[i].0 != n || logged[i].1.is_none_or(|t| t.elapsed() >= REPEAT);
                    if due {
                        tracing::warn!(
                            lock = name,
                            held_s = d.as_secs(),
                            at = %format!("{}:{}", at.file(), at.line()),
                            "a database lock is held for long; other work waits for it"
                        );
                        logged[i] = (n, Some(Instant::now()));
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hold_is_reported_with_its_place_until_released() {
        let m = Mutex::new(1);
        let h = Holder::default();
        assert!(h.held(Duration::ZERO).is_none());
        let g = Held::lock(&m, &h);
        let (_, at, n) = h.held(Duration::ZERO).unwrap();
        assert!(at.file().ends_with("lockwatch.rs"));
        assert_eq!(n, 1);
        assert!(h.held(Duration::from_secs(60)).is_none());
        drop(g);
        assert!(h.held(Duration::ZERO).is_none());
        let _g = Held::lock(&m, &h);
        assert_eq!(h.held(Duration::ZERO).unwrap().2, 2);
    }
}
