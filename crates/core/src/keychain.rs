//! The operating system's keychain, as a place for one short text: the key
//! that stored secrets are encrypted with ([`crate::keys`]).
//!
//! Windows' Credential Manager, the macOS keychain, and on Linux whatever
//! serves the Secret Service (GNOME Keyring, KWallet, KeePassXC). A keychain
//! may ask the person something before it answers, so every call says whether
//! it may: **a daemon never makes a question appear by itself.** A keychain
//! that would have to ask then answers [`Refused::Locked`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Duration;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// The entry OxyTalon keeps its key in, one per account.
pub const ENTRY: &str = "OxyTalon secret key";

/// How long a keychain that asks nothing has to answer.
const QUIET: Duration = Duration::from_secs(5);
/// How long a person has to answer a keychain's question.
const ASKING: Duration = Duration::from_secs(120);

/// Why a keychain gave or took nothing. Each has the reason, as the end of a
/// sentence about the keychain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// There is none here.
    Absent(String),
    /// There is one, and only the person can open it.
    Locked(String),
    Failed(String),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent(w) | Self::Locked(w) | Self::Failed(w) => f.write_str(w),
        }
    }
}

/// One entry of a keychain. `ask`: the person is there and may be asked.
pub trait Keychain: Send + Sync {
    /// Its name for people, with the entry's.
    fn place(&self) -> String;
    /// `None`: it answered, and there is no such entry.
    fn read(&self, ask: bool) -> Result<Option<String>, Refused>;
    fn write(&self, text: &str, ask: bool) -> Result<(), Refused>;
    fn delete(&self) -> Result<(), Refused>;
}

/// This system's keychain, with every call on a thread of its own: some of
/// them block for as long as a question is on the screen, whatever they were
/// told.
pub fn system(entry: &str) -> Arc<dyn Keychain> {
    Arc::new(Timed {
        inner: Arc::new(native(entry)),
        busy: Arc::default(),
    })
}

#[cfg(target_os = "linux")]
fn native(entry: &str) -> linux::SecretService {
    linux::SecretService::new(entry)
}

#[cfg(target_os = "macos")]
fn native(entry: &str) -> macos::LoginKeychain {
    macos::LoginKeychain::new(entry)
}

#[cfg(windows)]
fn native(entry: &str) -> windows::CredentialManager {
    windows::CredentialManager::new(entry)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn native(_: &str) -> None {
    None
}

/// A system without a keychain that OxyTalon knows.
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
struct None;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl Keychain for None {
    fn place(&self) -> String {
        "a keychain".into()
    }
    fn read(&self, _: bool) -> Result<Option<String>, Refused> {
        Err(Refused::Absent("OxyTalon knows none on this system".into()))
    }
    fn write(&self, _: &str, _: bool) -> Result<(), Refused> {
        self.read(false).map(|_| ())
    }
    fn delete(&self) -> Result<(), Refused> {
        self.read(false).map(|_| ())
    }
}

struct Timed<K> {
    inner: Arc<K>,
    /// A call is still waiting: at most one does, so that a keychain that
    /// hangs does not collect threads, and one question is asked at a time.
    busy: Arc<AtomicBool>,
}

impl<K: Keychain + 'static> Timed<K> {
    fn call<T: Send + 'static>(
        &self,
        ask: bool,
        f: impl FnOnce(&K) -> Result<T, Refused> + Send + 'static,
    ) -> Result<T, Refused> {
        self.within(if ask { ASKING } else { QUIET }, f)
    }

    fn within<T: Send + 'static>(
        &self,
        wait: Duration,
        f: impl FnOnce(&K) -> Result<T, Refused> + Send + 'static,
    ) -> Result<T, Refused> {
        /// Given back also when the call panics.
        struct Busy(Arc<AtomicBool>);
        impl Drop for Busy {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        if self.busy.swap(true, Ordering::AcqRel) {
            return Err(Refused::Failed(
                "it has not answered an earlier question yet".into(),
            ));
        }
        let busy = Busy(self.busy.clone());
        let (tx, rx) = mpsc::sync_channel(1);
        let inner = self.inner.clone();
        std::thread::Builder::new()
            .name("oxytalon-keychain".into())
            .spawn(move || {
                let r = f(&inner);
                drop(busy);
                let _ = tx.send(r);
            })
            .map_err(|e| Refused::Failed(format!("cannot ask it: {e}")))?;
        rx.recv_timeout(wait).unwrap_or_else(|_| {
            Err(Refused::Failed(format!(
                "it did not answer within {} seconds",
                wait.as_secs()
            )))
        })
    }
}

impl<K: Keychain + 'static> Keychain for Timed<K> {
    fn place(&self) -> String {
        self.inner.place()
    }
    fn read(&self, ask: bool) -> Result<Option<String>, Refused> {
        self.call(ask, move |k| k.read(ask))
    }
    fn write(&self, text: &str, ask: bool) -> Result<(), Refused> {
        let text = text.to_string();
        self.call(ask, move |k| k.write(&text, ask))
    }
    fn delete(&self) -> Result<(), Refused> {
        self.call(false, |k| k.delete())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Set for CI, where a keychain must answer.
    pub(super) fn required() -> bool {
        std::env::var_os("OXYTALON_REQUIRE_KEYCHAIN").is_some_and(|v| !v.is_empty())
    }

    struct Slow(Duration);

    impl Keychain for Slow {
        fn place(&self) -> String {
            "slow".into()
        }
        fn read(&self, _: bool) -> Result<Option<String>, Refused> {
            std::thread::sleep(self.0);
            Ok(Some("late".into()))
        }
        fn write(&self, _: &str, _: bool) -> Result<(), Refused> {
            panic!("a keychain library that panics")
        }
        fn delete(&self) -> Result<(), Refused> {
            Ok(())
        }
    }

    #[test]
    fn a_keychain_that_hangs_holds_nobody_up() {
        let k = Timed {
            inner: Arc::new(Slow(Duration::from_millis(300))),
            busy: Arc::default(),
        };
        let late = k.within(Duration::from_millis(20), |k| k.read(false));
        assert!(matches!(late, Err(Refused::Failed(w)) if w.contains("did not answer")));
        // The call still runs: no second one is started beside it.
        assert!(matches!(k.delete(), Err(Refused::Failed(w)) if w.contains("earlier")));
        while k.busy.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(k.read(false), Ok(Some("late".into())));
        assert!(k.write("x", false).is_err());
        assert_eq!(k.delete(), Ok(()));
    }

    /// The real keychain of this system, with an entry of the test's own.
    /// Skipped where none answers, unless `OXYTALON_REQUIRE_KEYCHAIN` is set,
    /// which CI does.
    #[test]
    fn the_systems_keychain_keeps_an_entry() {
        let k = system(&format!("OxyTalon test {}", std::process::id()));
        let required = required();
        match k.read(false) {
            Err(e) if !required => {
                eprintln!("skipped: {}: {e}", k.place());
                return;
            }
            r => assert_eq!(r, Ok(None), "{}", k.place()),
        }
        for text in ["oxytalon-key-v1 AAAA", "another and a longer one: é"] {
            k.write(text, false).unwrap();
            assert_eq!(k.read(false), Ok(Some(text.into())));
        }
        k.delete().unwrap();
        assert_eq!(k.read(false), Ok(None));
    }
}
