//! Windows' Credential Manager: generic entries of the current user.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_NO_SUCH_LOGON_SESSION, ERROR_NOT_FOUND};
use windows_sys::Win32::Security::Credentials::{
    CRED_MAX_CREDENTIAL_BLOB_SIZE, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW,
    CredDeleteW, CredFree, CredReadW, CredWriteW,
};

/// An entry that `CredReadW` allocated. Freed once, on drop.
struct Entry(*mut CREDENTIALW);

impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful CredReadW, whose result
        // is freed with CredFree, and this owner frees it exactly once.
        unsafe { CredFree(self.0.cast()) };
    }
}

/// A NUL-terminated UTF-16 copy of `s`; a NUL inside would cut it short.
fn wide(s: &str) -> io::Result<Vec<u16>> {
    if s.is_empty() || s.contains('\0') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(OsStr::new(s).encode_wide().chain(Some(0)).collect())
}

fn is(e: &io::Error, code: u32) -> bool {
    e.raw_os_error().map(i32::cast_unsigned) == Some(code)
}

/// Whether an error says that this logon has no Credential Manager at all, as
/// one over the network (ssh with a key) has none.
pub fn has_no_credentials(e: &io::Error) -> bool {
    is(e, ERROR_NO_SUCH_LOGON_SESSION)
}

/// What the current user's entry `target` holds; `None` when there is none.
pub fn read_credential(target: &str) -> io::Result<Option<Vec<u8>>> {
    let target = wide(target)?;
    let mut found: *mut CREDENTIALW = ptr::null_mut();
    // SAFETY: `target` is NUL-terminated and outlives the call, and `found`
    // is a valid place for the pointer.
    let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut found) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        return if is(&e, ERROR_NOT_FOUND) {
            Ok(None)
        } else {
            Err(e)
        };
    }
    let entry = Entry(found);
    // SAFETY: CredReadW succeeded, so the pointer is to an initialised
    // CREDENTIALW that lives until `entry` is dropped.
    let c = unsafe { &*entry.0 };
    if c.CredentialBlob.is_null() || c.CredentialBlobSize == 0 {
        return Ok(Some(Vec::new()));
    }
    // SAFETY: the entry holds CredentialBlobSize bytes at CredentialBlob, in
    // the same allocation; they are copied before it is freed.
    let bytes =
        unsafe { std::slice::from_raw_parts(c.CredentialBlob, c.CredentialBlobSize as usize) };
    Ok(Some(bytes.to_vec()))
}

/// Set the current user's entry `target`, in the place of one that is there.
/// It stays on this computer: it does not roam with the account.
pub fn write_credential(target: &str, user: &str, comment: &str, value: &[u8]) -> io::Result<()> {
    if value.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut target = wide(target)?;
    let mut user = wide(user)?;
    let mut comment = wide(comment)?;
    let mut value = value.to_vec();
    let entry = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: target.as_mut_ptr(),
        Comment: comment.as_mut_ptr(),
        CredentialBlobSize: value.len() as u32,
        CredentialBlob: value.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: user.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: every pointer in `entry` is null or to a buffer above that
    // outlives the call: NUL-terminated strings, and as many bytes as said.
    let ok = unsafe { CredWriteW(&entry, 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Remove the current user's entry `target`; `false` when there was none.
pub fn delete_credential(target: &str) -> io::Result<bool> {
    let target = wide(target)?;
    // SAFETY: `target` is NUL-terminated and outlives the call.
    let ok = unsafe { CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        return if is(&e, ERROR_NOT_FOUND) {
            Ok(false)
        } else {
            Err(e)
        };
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_set_replaced_read_and_removed() {
        let name = format!("OxyTalon test {}", std::process::id());
        match read_credential(&name) {
            Err(e) if has_no_credentials(&e) => {
                eprintln!("skipped: this logon has no Credential Manager");
                return;
            }
            r => assert_eq!(r.unwrap(), None),
        }
        for value in [&b"one"[..], b"\x00\xff longer than that", b""] {
            write_credential(&name, "me", "a test", value).unwrap();
            assert_eq!(read_credential(&name).unwrap().as_deref(), Some(value));
        }
        let long = vec![0; CRED_MAX_CREDENTIAL_BLOB_SIZE as usize + 1];
        assert!(write_credential(&name, "me", "a test", &long).is_err());
        assert!(delete_credential(&name).unwrap());
        assert!(!delete_credential(&name).unwrap());
        assert!(read_credential("a\0b").is_err());
    }
}
