//! Windows' Credential Manager. It never asks anything: what an account has
//! stored, its programs can read.

use std::io;

use super::{Keychain, Refused};

pub struct CredentialManager {
    entry: String,
}

impl CredentialManager {
    pub fn new(entry: &str) -> Self {
        Self {
            entry: entry.into(),
        }
    }
}

fn refused(e: io::Error) -> Refused {
    if oxytalon_winsec::has_no_credentials(&e) {
        return Refused::Absent(
            "this logon has none, as one over the network (ssh with a key) has none".into(),
        );
    }
    Refused::Failed(e.to_string())
}

impl Keychain for CredentialManager {
    fn place(&self) -> String {
        format!("Windows Credential Manager, \"{}\"", self.entry)
    }

    fn read(&self, _: bool) -> Result<Option<String>, Refused> {
        oxytalon_winsec::read_credential(&self.entry)
            .map_err(refused)?
            .map(|b| String::from_utf8(b).map_err(|_| Refused::Failed("it holds no text".into())))
            .transpose()
    }

    fn write(&self, text: &str, _: bool) -> Result<(), Refused> {
        oxytalon_winsec::write_credential(
            &self.entry,
            "oxytalon",
            "The key that OxyTalon encrypts stored secrets with. Without it they cannot be read.",
            text.as_bytes(),
        )
        .map_err(refused)
    }

    fn delete(&self) -> Result<(), Refused> {
        oxytalon_winsec::delete_credential(&self.entry)
            .map(|_| ())
            .map_err(refused)
    }
}
