//! The macOS login keychain. It knows the program that made an entry by its
//! signature, so after an update of an unsigned OxyTalon it asks whether the
//! new one may read it too.

use security_framework::base::Error;
use security_framework::os::macos::keychain::SecKeychain;
use security_framework::passwords;

use super::{Keychain, Refused};

/// `errSecItemNotFound`.
const NOT_FOUND: i32 = -25300;
/// `errSecNotAvailable`, `errSecNoSuchKeychain`, `errSecNoDefaultKeychain`.
const ABSENT: [i32; 3] = [-25291, -25294, -25307];
/// `errSecInteractionNotAllowed`, `errSecInteractionRequired`,
/// `errSecAuthFailed`, `errSecUserCanceled`.
const LOCKED: [i32; 4] = [-25308, -25315, -25293, -128];

const ACCOUNT: &str = "oxytalon";

pub struct LoginKeychain {
    entry: String,
}

impl LoginKeychain {
    pub fn new(entry: &str) -> Self {
        Self {
            entry: entry.into(),
        }
    }

    /// Run `f`, without the questions of the keychain unless `ask`. The
    /// switch is the whole process's, and calls come one at a time.
    fn run<T>(ask: bool, f: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        let _quiet = if ask {
            None
        } else {
            Some(SecKeychain::disable_user_interaction()?)
        };
        f()
    }
}

fn refused(e: Error) -> Refused {
    let why = e.to_string();
    if ABSENT.contains(&e.code()) {
        Refused::Absent(why)
    } else if LOCKED.contains(&e.code()) {
        Refused::Locked(format!("macOS wants to ask you first ({why})"))
    } else {
        Refused::Failed(why)
    }
}

impl Keychain for LoginKeychain {
    fn place(&self) -> String {
        format!("the macOS keychain, \"{}\"", self.entry)
    }

    fn read(&self, ask: bool) -> Result<Option<String>, Refused> {
        match Self::run(ask, || {
            passwords::get_generic_password(&self.entry, ACCOUNT)
        }) {
            Ok(b) => String::from_utf8(b)
                .map(Some)
                .map_err(|_| Refused::Failed("it holds no text".into())),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(refused(e)),
        }
    }

    fn write(&self, text: &str, ask: bool) -> Result<(), Refused> {
        Self::run(ask, || {
            passwords::set_generic_password(&self.entry, ACCOUNT, text.as_bytes())
        })
        .map_err(refused)
    }

    fn delete(&self) -> Result<(), Refused> {
        match Self::run(false, || {
            passwords::delete_generic_password(&self.entry, ACCOUNT)
        }) {
            Err(e) if e.code() != NOT_FOUND => Err(refused(e)),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::*;

    /// An entry of another program, which is what the entry of an OxyTalon
    /// from before an update is to this one.
    #[test]
    fn what_another_program_made_is_locked_and_asks_nothing() {
        if !crate::keychain::tests::required() {
            return;
        }
        let k = LoginKeychain::new(&format!("OxyTalon test other {}", std::process::id()));
        let security = |args: &[&str]| {
            Command::new("/usr/bin/security")
                .args(args)
                .output()
                .unwrap()
                .status
                .success()
        };
        assert!(security(&[
            "add-generic-password",
            "-s",
            &k.entry,
            "-a",
            ACCOUNT,
            "-w",
            "theirs"
        ]));
        let start = Instant::now();
        let read = k.read(false);
        let took = start.elapsed();
        assert!(security(&[
            "delete-generic-password",
            "-s",
            &k.entry,
            "-a",
            ACCOUNT
        ]));
        assert!(matches!(read, Err(Refused::Locked(_))), "{read:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
    }
}
