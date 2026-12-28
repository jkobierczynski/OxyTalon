//! Starting a program that can open next to nothing of the user's: what the
//! managed browser's isolation mode (`oxytalon browser --isolated`) runs in
//! on Windows. It needs no administrator rights and no set-up.
//!
//! Three things hold the program and everything it starts:
//!
//! - **A restricted token.** Windows then checks every access twice: once as
//!   the user, and once as if only the SIDs on the token's restricting list
//!   existed. That list has a SID made for this one launch, the logon
//!   session, Everyone, Users and RESTRICTED, and not the user's own SID. So
//!   what only the user may open (Documents, `.ssh`, other browsers'
//!   profiles, every OxyTalon project) cannot be opened, while Windows, the
//!   installed programs and the one directory given to
//!   [`Confined::give_directory`] can.
//! - **Low integrity.** Windows refuses writes to anything of the user's
//!   other programs, and keeps the program from sending them keystrokes or
//!   window messages.
//! - **A job object**, which ends every process of the launch when this
//!   value is dropped, keeps them from leaving it, and takes away the
//!   clipboard's contents, other programs' windows, and logging off.

use std::ffi::{OsStr, OsString, c_void};
use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
    GetSecurityDescriptorSacl, LABEL_SECURITY_INFORMATION, LUA_TOKEN,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SID_AND_ATTRIBUTES, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_GROUPS,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenDefaultDacl, TokenGroups, TokenIntegrityLevel,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::win::{
    As, LocalBox, SecurityDescriptor, check, check_status, sid_string, spawn_as, token_info, wide,
};

/// `SE_GROUP_LOGON_ID`: the group that stands for the logon session.
const LOGON_ID: u32 = 0xC000_0000;

/// What a job may take from its processes' windows.
const UI: u32 = JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_EXITWINDOWS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;

/// Which of the holds to put on; everything but the tests uses all.
#[derive(Clone, Copy, Debug)]
pub struct Holds {
    pub restricted: bool,
    pub low: bool,
    pub ui: u32,
}

/// A token and a job for one confined launch.
#[derive(Debug)]
pub struct Confined {
    token: OwnedHandle,
    job: OwnedHandle,
    /// The SID made for this launch.
    sid: String,
}

/// A SID from its string form, freed on drop.
fn sid(text: &str) -> io::Result<LocalBox> {
    let w = wide(OsStr::new(text));
    let mut p: PSID = ptr::null_mut();
    // SAFETY: `w` is NUL-terminated and outlives the call; `p` is a valid
    // out pointer.
    check(unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut p) })?;
    Ok(LocalBox(p))
}

/// The SID of this logon session (`S-1-5-5-X-Y`), which the desktop and the
/// window station are open to. Services have none.
fn logon_sid(token: &OwnedHandle) -> io::Result<Option<String>> {
    let buf = token_info(token, TokenGroups)?;
    let groups = buf.as_ptr().cast::<TOKEN_GROUPS>();
    // SAFETY: the buffer is 8-aligned and holds a TOKEN_GROUPS the call
    // filled in, so its count can be read.
    let n = unsafe { (*groups).GroupCount } as usize;
    // SAFETY: `GroupCount` entries follow in the same buffer; only the
    // address of the array is taken here.
    let first = unsafe { (&raw const (*groups).Groups).cast::<SID_AND_ATTRIBUTES>() };
    // SAFETY: those `n` entries are initialised and live as long as `buf`.
    let groups = unsafe { std::slice::from_raw_parts(first, n) };
    for g in groups {
        if g.Attributes & LOGON_ID == LOGON_ID {
            // SAFETY: the entry's SID points into `buf`, which is alive.
            return unsafe { sid_string(g.Sid) }.map(Some);
        }
    }
    Ok(None)
}

/// A SID nobody else has: 128 bits from the randomly keyed hasher std seeds
/// from the system. It is a name, not a secret.
fn launch_sid() -> String {
    use std::hash::{BuildHasher, RandomState};
    let (a, b) = (
        RandomState::new().hash_one(std::process::id()),
        RandomState::new().hash_one(std::time::SystemTime::now()),
    );
    format!(
        "S-1-5-21-{}-{}-{}-{}",
        a as u32,
        (a >> 32) as u32,
        b as u32,
        (b >> 32) as u32
    )
}

impl Confined {
    pub fn new() -> io::Result<Confined> {
        Confined::with(Holds {
            restricted: true,
            low: true,
            ui: UI,
        })
    }

    #[doc(hidden)]
    pub fn with(holds: Holds) -> io::Result<Confined> {
        let mut h: HANDLE = ptr::null_mut();
        // SAFETY: the pseudo handle of this process is always valid; `h` is
        // a valid out pointer.
        check(unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                &mut h,
            )
        })?;
        // SAFETY: on success `h` is a new handle that only we own.
        let mine = unsafe { OwnedHandle::from_raw_handle(h) };
        let launch = launch_sid();
        let mut names = vec![
            launch.clone(),
            "S-1-1-0".into(),      // Everyone
            "S-1-5-32-545".into(), // Users
            "S-1-5-12".into(),     // RESTRICTED
        ];
        names.extend(logon_sid(&mine)?);
        let sids: Vec<LocalBox> = names.iter().map(|s| sid(s)).collect::<Result<_, _>>()?;
        let restrict: Vec<SID_AND_ATTRIBUTES> = sids
            .iter()
            .map(|s| SID_AND_ATTRIBUTES {
                Sid: s.0,
                Attributes: 0,
            })
            .collect();
        let count = if holds.restricted { restrict.len() } else { 0 };
        let mut h: HANDLE = ptr::null_mut();
        // SAFETY: `mine` has the rights asked for; `restrict` holds `count`
        // valid SIDs that outlive the call; no SIDs or privileges are named
        // for removal (the flags do that); `h` is a valid out pointer.
        check(unsafe {
            CreateRestrictedToken(
                mine.as_raw_handle(),
                DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
                0,
                ptr::null(),
                0,
                ptr::null(),
                count as u32,
                if count == 0 {
                    ptr::null()
                } else {
                    restrict.as_ptr()
                },
                &mut h,
            )
        })?;
        // SAFETY: on success `h` is a new handle that only we own.
        let token = unsafe { OwnedHandle::from_raw_handle(h) };

        // What the program creates (its pipes, events and shared memory) it
        // and its helpers must be able to open again.
        let me = crate::current_user_sid()?;
        let sd = SecurityDescriptor::from_sddl(&format!(
            "D:(A;;GA;;;{me})(A;;GA;;;SY)(A;;GA;;;{launch})"
        ))?;
        let default = TOKEN_DEFAULT_DACL {
            DefaultDacl: sd.dacl()?,
        };
        // SAFETY: `default` is a valid TOKEN_DEFAULT_DACL of the size given,
        // and its ACL lives in `sd` until after the call, which copies it.
        check(unsafe {
            SetTokenInformation(
                token.as_raw_handle(),
                TokenDefaultDacl,
                (&raw const default).cast::<c_void>(),
                size_of::<TOKEN_DEFAULT_DACL>() as u32,
            )
        })?;
        if holds.low {
            let low = sid("S-1-16-4096")?;
            let label = TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: low.0,
                    Attributes: 0x20, // SE_GROUP_INTEGRITY
                },
            };
            // SAFETY: `label` is a valid TOKEN_MANDATORY_LABEL whose SID
            // lives in `low` until after the call, which copies it.
            check(unsafe {
                SetTokenInformation(
                    token.as_raw_handle(),
                    TokenIntegrityLevel,
                    (&raw const label).cast::<c_void>(),
                    size_of::<TOKEN_MANDATORY_LABEL>() as u32,
                )
            })?;
        }
        Ok(Confined {
            token,
            job: job(holds.ui)?,
            sid: launch,
        })
    }

    /// Let the program, and nobody else but the user and SYSTEM, use this
    /// directory and everything in it.
    pub fn give_directory(&self, dir: &Path) -> io::Result<()> {
        let me = crate::current_user_sid()?;
        let sd = SecurityDescriptor::from_sddl(&format!(
            "D:P(A;OICI;FA;;;{me})(A;OICI;FA;;;SY)(A;OICI;FA;;;{})S:(ML;OICI;NW;;;LW)",
            self.sid
        ))?;
        let dacl = sd.dacl()?;
        let (mut present, mut defaulted) = (0, 0);
        let mut label: *mut ACL = ptr::null_mut();
        // SAFETY: `sd` holds a valid descriptor; the rest are valid out
        // pointers.
        check(unsafe {
            GetSecurityDescriptorSacl(sd.as_ptr(), &mut present, &mut label, &mut defaulted)
        })?;
        let name = wide(dir.as_os_str());
        // SAFETY: `name` is NUL-terminated; both ACLs point into `sd`; all
        // outlive the call. Owner and group are not changed (null).
        check_status(unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION
                    | LABEL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                label,
            )
        })
    }

    /// [`crate::spawn_with_handles`], confined. `env` replaces those
    /// variables of this process's environment for the program (`None`:
    /// leaves the variable out).
    pub fn spawn(
        &self,
        program: &Path,
        args: impl FnOnce(&[usize]) -> Vec<OsString>,
        env: &[(&str, Option<&OsStr>)],
        stdio: [BorrowedHandle<'_>; 3],
        extra: &[BorrowedHandle<'_>],
        creation_flags: u32,
    ) -> io::Result<u32> {
        spawn_as(
            program,
            args,
            stdio,
            extra,
            creation_flags,
            Some(As {
                token: &self.token,
                job: &self.job,
                env,
            }),
        )
    }

    /// End every process of the launch.
    pub fn kill(&self) {
        // SAFETY: the job handle is ours and valid; nothing is returned but
        // whether it worked, and an empty job is no error.
        unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) };
    }
}

fn job(ui: u32) -> io::Result<OwnedHandle> {
    // SAFETY: no attributes and no name are both documented.
    let h = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if h.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `h` is a new handle that only we own.
    let job = unsafe { OwnedHandle::from_raw_handle(h) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `limits` is a valid structure of the class and size given.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    })?;
    if ui != 0 {
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: ui,
        };
        // SAFETY: `ui` is a valid structure of the class and size given.
        check(unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectBasicUIRestrictions,
                (&raw const ui).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        })?;
    }
    Ok(job)
}
