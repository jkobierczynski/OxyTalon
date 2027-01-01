//! OxyTalon's Windows security calls, and the only crate allowed to use
//! `unsafe` (approved by the maintainer on 2026-12-03; see AGENTS.md).
//!
//! On Windows it offers a safe API for six things the standard library and
//! tokio cannot do without `unsafe`:
//!
//! - **Owner-only named pipes** ([`create_pipe`]): every instance of the
//!   daemon's pipe is created with the security descriptor
//!   [`pipe_descriptor`]: owner = the current user, protected DACL granting
//!   full access to the current user and SYSTEM only.
//! - **Checking who serves a pipe** ([`verify_pipe_server`]): the client
//!   refuses a pipe whose owner, or whose server process's user, is not the
//!   current user (pipe squatting by another local user).
//! - **Owner-only files and directories** ([`restrict_to_owner`],
//!   [`path_dacl`]): a protected DACL for the current user and SYSTEM.
//! - **Starting a process that inherits only the handles it is given**
//!   ([`spawn_detached`]): `CreateProcessW` with
//!   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. std's `Command` passes every
//!   inheritable handle of this process, so a daemon started from a CLI
//!   whose stdout is a pipe kept that pipe open.
//! - **Credential Manager** ([`read_credential`], [`write_credential`]):
//!   one entry of the current user, kept on this computer only.
//! - **Closing an account's network** ([`close_network`], [`open_network`],
//!   [`network_is_closed`]): persistent filters of the Windows Filtering
//!   Platform, which see connections inside this machine too.
//!
//! It also colours the desktop app's title bar ([`style_title_bars`]) with
//! the app's theme: egui cannot reach the window's DWM attributes, and
//! Windows does not repaint a title bar after the dark-mode attribute
//! changes until the window is minimized and restored.
//!
//! Administrators are deliberately not in the DACLs. An administrator can
//! still take ownership or debug the daemon (as root can on Unix), but no
//! other account, administrators included, gets access by default; the same
//! user, elevated or not, always matches the user entry.
//!
//! The pure helpers below (SDDL strings, the ACL check, the server verdict,
//! command-line quoting) have no `unsafe` and build on every platform, so
//! their tests run everywhere. All `unsafe` code is in the Windows-only
//! `win` module: every block is small and carries a `// SAFETY:` comment
//! (enforced by `clippy::undocumented_unsafe_blocks`), and every handle or
//! Win32 allocation has an owner that closes or frees it.

#![allow(unsafe_code)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(windows)]
mod credential;
#[cfg(windows)]
mod network;
#[cfg(windows)]
mod title_bar;
#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use credential::{delete_credential, has_no_credentials, read_credential, write_credential};
#[cfg(windows)]
pub use network::{close_network, network_is_closed, open_network};
#[cfg(windows)]
pub use title_bar::style_title_bars;
#[cfg(windows)]
pub use win::*;

/// The key of the `n`th filter that closes the network of the account `sid`:
/// the same each time, so that it is found again without a list of them
/// (FNV-1a, 128 bits).
#[cfg(any(windows, test))]
fn network_filter_key(sid: &str, n: usize) -> u128 {
    let text = format!("oxytalon agent network {sid} {n}");
    text.bytes()
        .fold(0x6c62272e07bb014262b821756295c58d, |h: u128, b| {
            (h ^ u128::from(b)).wrapping_mul(0x0000000001000000000000000000013b)
        })
}

/// How a window's title bar should look: the caption (background) and text
/// colours as RGB, and whether the caption buttons and frame are dark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TitleBar {
    pub caption: [u8; 3],
    pub text: [u8; 3],
    pub dark: bool,
}

/// An RGB colour as a Win32 `COLORREF` (`0x00BBGGRR`).
pub fn colorref([r, g, b]: [u8; 3]) -> u32 {
    u32::from(r) | (u32::from(g) << 8) | (u32::from(b) << 16)
}

/// SYSTEM (`SY` in SDDL).
pub const SYSTEM_SID: &str = "S-1-5-18";

/// The DACL of an owner-only file (`container == false`) or directory
/// (`container == true`, inherited by everything created inside): protected
/// (no entries inherited from the parent), full access for `user` and SYSTEM.
pub fn owner_only_dacl(user: &str, container: bool) -> String {
    let inherit = if container { "OICI" } else { "" };
    format!("D:P(A;{inherit};FA;;;{user})(A;{inherit};FA;;;SY)")
}

/// The security descriptor of the daemon's named pipe: owned by `user`, full
/// access for `user` and SYSTEM, nobody else (not even read access, which
/// Windows' default pipe descriptor grants Everyone). The owner is set
/// explicitly so a client can check it (see [`server_verdict`]): another
/// user cannot make a pipe owned by us.
pub fn pipe_descriptor(user: &str) -> String {
    format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)")
}

/// The security descriptor of the pipe one other account may use (an
/// agent's entrance): owned by `owner`, full access for `owner` and SYSTEM,
/// read and write for `account`, nobody else. `account` cannot change the
/// descriptor. It could add an instance of this pipe, which only it can
/// open: it would be talking to itself.
pub fn account_pipe_descriptor(owner: &str, account: &str) -> String {
    format!("O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;SY)(A;;GRGW;;;{account})")
}

/// Whether `sddl` (a security descriptor string as Windows renders it, with
/// a `D:` part) grants access to nobody but `user` and SYSTEM. With
/// `protected`, the DACL must also be protected (`D:P...`), so that a later
/// change to the parent's ACL cannot add entries.
///
/// Strict on purpose: a null DACL, an allow entry for any other SID
/// (including `CREATOR OWNER` and `OWNER RIGHTS`), or an entry type it does
/// not know makes it `false`. Deny entries are fine.
pub fn is_owner_only(sddl: &str, user: &str, protected: bool) -> bool {
    owner_only_by(sddl, protected, |sid| sid == user)
}

/// [`is_owner_only`] with a predicate for "this SID is the user". Windows
/// renders some account SIDs as aliases (the built-in Administrator, RID
/// 500, is `LA`; Guest is `LG`), so on Windows the predicate resolves them
/// (see `grants_only_me`).
pub fn owner_only_by(sddl: &str, protected: bool, is_user: impl Fn(&str) -> bool) -> bool {
    let Some(start) = sddl.find("D:") else {
        return false;
    };
    let dacl = &sddl[start + 2..];
    let flags_end = dacl.find('(').unwrap_or(dacl.len());
    let flags = &dacl[..flags_end];
    if flags.contains("NO_ACCESS_CONTROL") {
        return false;
    }
    if protected && !flags.starts_with('P') {
        return false;
    }
    let mut rest = &dacl[flags_end..];
    while let Some(body) = rest.strip_prefix('(') {
        let Some(end) = body.find(')') else {
            return false;
        };
        let fields: Vec<&str> = body[..end].split(';').collect();
        if fields.len() < 6 {
            return false;
        }
        let sid = fields[5];
        match fields[0] {
            "D" | "OD" | "XD" => {}
            "A" | "OA" | "XA" | "ZA" => {
                if sid != "SY" && sid != SYSTEM_SID && !is_user(sid) {
                    return false;
                }
            }
            _ => return false,
        }
        rest = &body[end + 1..];
    }
    // Anything left must be another part (`S:` for the SACL), not junk.
    rest.is_empty() || rest.starts_with("S:")
}

/// The client's decision about a pipe server. `pipe_owner` is the owner SID
/// of the pipe object (our daemon sets it to its user), `server_user` the
/// user SID of the process serving the pipe, if its token could be read
/// (Windows usually refuses that for another user's process, and for an
/// elevated process asked by a non-elevated one).
///
/// Both must be `ours` where known: another local user cannot create a pipe
/// owned by us, and cannot run a process as us.
pub fn server_verdict(
    ours: &str,
    pipe_owner: &str,
    server_user: Option<&str>,
) -> Result<(), String> {
    let foreign = match server_user {
        Some(u) if u != ours => Some(u),
        _ if pipe_owner != ours => Some(pipe_owner),
        _ => None,
    };
    match foreign {
        None => Ok(()),
        Some(sid) => Err(format!(
            "the pipe is served by another user's process ({sid}), not by your OxyTalon \
             daemon (you are {ours}); refusing to connect. Another local user may have \
             created the project's pipe name first (pipe squatting): find and stop that \
             process, then start the daemon again"
        )),
    }
}

/// Append `arg`, quoted for `CommandLineToArgvW` and the MSVC C runtime, to
/// a UTF-16 command line. Works on UTF-16 code units, so any `OsStr`
/// survives unchanged.
pub fn push_quoted(arg: &[u16], out: &mut Vec<u16>) {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let plain = !arg.is_empty()
        && !arg
            .iter()
            .any(|&c| matches!(c, 0x20 | 0x09 | 0x0a | 0x0b) || c == QUOTE);
    if plain {
        out.extend_from_slice(arg);
        return;
    }
    out.push(QUOTE);
    let mut backslashes = 0;
    for &c in arg {
        match c {
            BACKSLASH => backslashes += 1,
            QUOTE => {
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2 + 1));
                out.push(QUOTE);
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n(BACKSLASH, backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    out.push(QUOTE);
}

/// A NUL-terminated command line: the program in quotes (`argv[0]` has its
/// own rules: no escapes, so it must not contain a quote), then the
/// arguments, each quoted as needed.
pub fn command_line<'a>(
    program: &[u16],
    args: impl IntoIterator<Item = &'a [u16]>,
) -> Result<Vec<u16>, String> {
    const QUOTE: u16 = b'"' as u16;
    if program.contains(&QUOTE) || program.contains(&0) {
        return Err("the program path contains a quote or NUL".into());
    }
    let mut out = vec![QUOTE];
    out.extend_from_slice(program);
    out.push(QUOTE);
    for arg in args {
        if arg.contains(&0) {
            return Err("an argument contains NUL".into());
        }
        out.push(b' ' as u16);
        push_quoted(arg, &mut out);
    }
    out.push(0);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "S-1-5-21-1-2-3-1001";

    #[test]
    fn a_filter_keeps_its_key_and_shares_it_with_none() {
        // What is installed on machines is found by these.
        assert_eq!(network_filter_key(ME, 0), network_filter_key(ME, 0));
        let mut all: Vec<u128> = (0..6)
            .flat_map(|n| [ME, "S-1-5-21-1-2-3-100"].map(|sid| network_filter_key(sid, n)))
            .collect();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 12);
    }

    #[test]
    fn colorref_is_bgr() {
        assert_eq!(colorref([0x12, 0x34, 0x56]), 0x0056_3412);
        assert_eq!(colorref([0xff, 0, 0]), 0xff);
    }

    #[test]
    fn sddl_strings() {
        assert_eq!(
            owner_only_dacl(ME, true),
            "D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)(A;OICI;FA;;;SY)"
        );
        assert_eq!(
            owner_only_dacl(ME, false),
            "D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)"
        );
        assert_eq!(
            pipe_descriptor(ME),
            "O:S-1-5-21-1-2-3-1001D:P(A;;FA;;;S-1-5-21-1-2-3-1001)(A;;FA;;;SY)"
        );
    }

    #[test]
    fn an_accounts_pipe_lets_it_read_and_write_and_no_more() {
        let other = "S-1-5-21-1-2-3-1002";
        let sddl = account_pipe_descriptor(ME, other);
        // Not FA: it cannot change who else may open the pipe.
        assert_eq!(
            sddl,
            format!("O:{ME}D:P(A;;FA;;;{ME})(A;;FA;;;SY)(A;;GRGW;;;{other})")
        );
        assert!(!is_owner_only(&sddl, ME, true));
    }

    #[test]
    fn owner_only_accepts_ours() {
        assert!(is_owner_only(&owner_only_dacl(ME, true), ME, true));
        assert!(is_owner_only(&owner_only_dacl(ME, false), ME, true));
        assert!(is_owner_only(&pipe_descriptor(ME), ME, true));
        // A file inheriting from an owner-only directory.
        let inherited = format!("D:AI(A;ID;FA;;;{ME})(A;ID;FA;;;SY)");
        assert!(is_owner_only(&inherited, ME, false));
        assert!(!is_owner_only(&inherited, ME, true), "not protected");
        // Deny entries, a SACL part, SYSTEM by number.
        assert!(is_owner_only(
            &format!("O:BAD:P(D;;FA;;;WD)(A;;FA;;;{ME})(A;;FA;;;S-1-5-18)S:(ML;;NW;;;LW)"),
            ME,
            true
        ));
    }

    #[test]
    fn owner_only_refuses_anything_else() {
        let other = "S-1-5-21-1-2-3-1002";
        for sddl in [
            // Windows' default pipe descriptor, as measured on a runner.
            format!("D:(A;;FR;;;WD)(A;;FR;;;AN)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{ME})"),
            // A typical inherited ACL outside the profile.
            format!(
                "D:AI(A;ID;FA;;;BA)(A;OICIIOID;GA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)(A;ID;FA;;;{ME})"
            ),
            format!("D:P(A;;FA;;;{ME})(A;;FA;;;{other})"),
            format!("D:P(A;;FA;;;{ME})(A;OICIIO;GA;;;CO)"),
            format!("D:P(A;;FA;;;{ME})(A;;FA;;;OW)"),
            format!("D:P(OA;;FA;;;{other})"),
            format!("D:P(XU;;FA;;;{ME})"),
            "D:NO_ACCESS_CONTROL".to_string(),
            format!("O:{ME}"),
            format!("D:P(A;;FA;;;{ME}"),
            format!("D:P(A;;FA;;;{ME})junk"),
            format!("D:P(A;FA;{ME})"),
        ] {
            assert!(!is_owner_only(&sddl, ME, false), "{sddl}");
        }
        // Everyone with no entries at all: nobody has access, which is fine.
        assert!(is_owner_only("D:P", ME, true));
    }

    #[test]
    fn owner_only_with_an_alias_for_the_user() {
        // As measured for the built-in Administrator on a CI runner.
        let sddl = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;LA)";
        let admin = "S-1-5-21-9-9-9-500";
        assert!(!is_owner_only(sddl, admin, true));
        assert!(owner_only_by(sddl, true, |s| s == admin || s == "LA"));
        assert!(!owner_only_by(sddl, true, |s| s == admin));
    }

    #[test]
    fn server_verdicts() {
        let other = "S-1-5-21-1-2-3-1002";
        assert_eq!(server_verdict(ME, ME, Some(ME)), Ok(()));
        // Token unreadable: the pipe owner decides.
        assert_eq!(server_verdict(ME, ME, None), Ok(()));
        // A squatter: their pipe, their process.
        let e = server_verdict(ME, other, Some(other)).unwrap_err();
        assert!(e.contains(other) && e.contains("squatting"), "{e}");
        assert!(server_verdict(ME, other, None).is_err());
        // Either one foreign is enough to refuse.
        assert!(server_verdict(ME, ME, Some(other)).is_err());
        assert!(server_verdict(ME, other, Some(ME)).is_err());
        // An elevated old daemon's pipe is owned by Administrators.
        assert!(server_verdict(ME, "S-1-5-32-544", Some(ME)).is_err());
    }

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn line(program: &str, args: &[&str]) -> String {
        let args: Vec<Vec<u16>> = args.iter().map(|a| w(a)).collect();
        let mut l = command_line(&w(program), args.iter().map(Vec::as_slice)).unwrap();
        assert_eq!(l.pop(), Some(0));
        String::from_utf16(&l).unwrap()
    }

    #[test]
    fn command_lines() {
        assert_eq!(
            line(
                r"C:\Program Files\x\oxytalon.exe",
                &["--project", r"C:\a b\p\", "daemon"]
            ),
            r#""C:\Program Files\x\oxytalon.exe" --project "C:\a b\p\\" daemon"#
        );
        assert_eq!(
            line(
                r"C:\b.exe",
                &["", r#"say "hi""#, r"a\\b", r#"x\"y"#, "tab\there"]
            ),
            r#""C:\b.exe" "" "say \"hi\"" a\\b "x\\\"y" "tab	here""#
        );
        // As Chromium (CommandLineToArgvW) splits it.
        assert_eq!(
            line(
                r"C:\c.exe",
                &[r"--user-data-dir=C:\Users\Jo Smith\AppData\Local\Temp\oxytalon-browser-1"]
            ),
            r#""C:\c.exe" "--user-data-dir=C:\Users\Jo Smith\AppData\Local\Temp\oxytalon-browser-1""#
        );
        assert!(command_line(&w(r#"C:\a"b.exe"#), []).is_err());
        assert!(command_line(&w("a.exe"), [w("x\0y").as_slice()]).is_err());
    }
}
