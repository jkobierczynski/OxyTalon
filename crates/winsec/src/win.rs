//! The Win32 calls. Every `unsafe` block is one call (or one read of what a
//! call returned) with its invariants stated; every handle is an
//! `OwnedHandle` and every LocalAlloc result a `LocalBox`, so nothing leaks
//! on an error path.

use std::ffi::{OsStr, c_void};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0, MAX_PREFERRED_LENGTH, NetApiBufferFree,
    NetUserGetLocalGroups,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SE_KERNEL_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    LookupAccountNameW, OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SID_NAME_USE, SidTypeUser, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Console::{ENABLE_ECHO_INPUT, GetConsoleMode, SetConsoleMode};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, InitializeProcThreadAttributeList,
    OpenProcess, OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    UpdateProcThreadAttribute,
};

pub use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, DETACHED_PROCESS,
};

/// A NUL-terminated UTF-16 copy of `s`.
pub(crate) fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// `BOOL` result to `io::Result`.
fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `WIN32_ERROR` result to `io::Result`.
pub(crate) fn check_status(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

/// Memory a Win32 function allocated with `LocalAlloc` and documents to be
/// freed with `LocalFree`. Freed once, on drop.
struct LocalBox(*mut c_void);

impl Drop for LocalBox {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the pointer came from a Win32 call documented to
            // return LocalAlloc memory, and this owner frees it exactly once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// Copy a NUL-terminated UTF-16 string that Win32 allocated, then free it.
///
/// # Safety
/// `p` is null or a NUL-terminated string allocated with `LocalAlloc`, not
/// used by anyone after this call.
unsafe fn take_local_string(p: *mut u16) -> String {
    let _owner = LocalBox(p.cast());
    // SAFETY: as the caller says, and `_owner` frees it after this.
    unsafe { wide_string(p) }
}

/// A copy of a UTF-16 string.
///
/// # Safety
/// `p` is null or a NUL-terminated string that stays valid during the call.
unsafe fn wide_string(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    // SAFETY: the string is NUL-terminated (caller), so every index up to
    // and including the NUL is inside the allocation.
    while unsafe { *p.add(len) } != 0 {
        len += 1;
    }
    // SAFETY: `len` code units before the NUL are initialised and stay
    // valid during this call (caller).
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

/// The string form (`S-1-5-...`) of a SID.
///
/// # Safety
/// `sid` points to a valid SID that stays valid during the call.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut s: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is valid (caller); `s` is a valid out pointer.
    check(unsafe { ConvertSidToStringSidW(sid, &mut s) })?;
    // SAFETY: on success `s` is a NUL-terminated LocalAlloc string we own.
    Ok(unsafe { take_local_string(s) })
}

/// The `S-1-...` form of a SID written as in SDDL, which may be an alias
/// such as `LA` (the built-in Administrator) or `SY`.
pub fn resolve_sid(sid: &str) -> io::Result<String> {
    let text = wide(OsStr::new(sid));
    let mut psid: PSID = ptr::null_mut();
    // SAFETY: `text` is NUL-terminated and outlives the call; `psid` is a
    // valid out pointer.
    check(unsafe { ConvertStringSidToSidW(text.as_ptr(), &mut psid) })?;
    let _owner = LocalBox(psid);
    // SAFETY: on success `psid` is a valid SID, freed by `_owner` after this.
    unsafe { sid_string(psid) }
}

/// The SID and full name (`COMPUTER\\name`) of a user account of this
/// machine or its domain. Refuses groups and the built-in identities such as
/// SYSTEM, which are not accounts of a person or a program.
pub fn user_account(name: &str) -> io::Result<(String, String)> {
    let (sid, domain, kind) = name_sid(name)?;
    if kind != SidTypeUser {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name} is not a user account"),
        ));
    }
    let short = name.rsplit('\\').next().unwrap_or(name);
    Ok((sid, format!("{domain}\\{short}")))
}

/// The SIDs of this machine's groups that the account `name` is in, also by
/// way of a group of its domain, each followed by the group's name.
pub fn groups_of(name: &str) -> io::Result<Vec<String>> {
    let user = wide(OsStr::new(name));
    let mut list: *mut u8 = ptr::null_mut();
    let (mut count, mut total) = (0u32, 0u32);
    // SAFETY: `user` is NUL-terminated and outlives the call, a null server
    // is this machine, and the out pointers are valid.
    let status = unsafe {
        NetUserGetLocalGroups(
            ptr::null(),
            user.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut list,
            MAX_PREFERRED_LENGTH,
            &mut count,
            &mut total,
        )
    };
    let list = NetBuffer(list.cast());
    check_status(status)?;
    let mut names = Vec::new();
    if !list.0.is_null() {
        // SAFETY: on success `list` holds `count` entries of level 0, each
        // with a NUL-terminated name in the same buffer, freed by its owner
        // after this.
        let groups = unsafe { std::slice::from_raw_parts(list.0, count as usize) };
        for g in groups {
            // SAFETY: as above.
            names.push(unsafe { wide_string(g.lgrui0_name) });
        }
    }
    let mut all = Vec::new();
    for g in names {
        all.push(name_sid(&g)?.0);
        all.push(g);
    }
    Ok(all)
}

/// What a `Net` function allocated.
struct NetBuffer(*mut LOCALGROUP_USERS_INFO_0);

impl Drop for NetBuffer {
    fn drop(&mut self) {
        // SAFETY: null, or allocated by a `Net` function and freed once.
        unsafe { NetApiBufferFree(self.0.cast()) };
    }
}

/// The SID that `name` stands for on this machine, its domain and what kind
/// of thing it is.
fn name_sid(name: &str) -> io::Result<(String, String, SID_NAME_USE)> {
    let text = wide(OsStr::new(name));
    // The largest SID is 68 bytes (SECURITY_MAX_SID_SIZE); kept in u32s,
    // because a SID is read with that alignment.
    let mut sid = [0u32; 17];
    let mut sid_len = size_of_val(&sid) as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: `text` is NUL-terminated and outlives the call; each buffer is
    // passed with its own size, and the out pointers are valid.
    check(unsafe {
        LookupAccountNameW(
            ptr::null(),
            text.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    })?;
    // SAFETY: on success `sid` holds a valid SID.
    let sid = unsafe { sid_string(sid.as_mut_ptr().cast()) }?;
    let domain = String::from_utf16_lossy(&domain[..(domain_len as usize).min(domain.len())]);
    Ok((sid, domain, kind))
}

/// Whether `sddl` grants access to nobody but the current user and SYSTEM
/// ([`crate::owner_only_by`], with SDDL aliases resolved).
pub fn grants_only_me(sddl: &str, protected: bool) -> io::Result<bool> {
    let me = current_user_sid()?;
    Ok(crate::owner_only_by(sddl, protected, |sid| {
        sid == me || (!sid.starts_with("S-") && resolve_sid(sid).is_ok_and(|s| s == me))
    }))
}

/// A security descriptor allocated by Win32 (`LocalFree` on drop).
pub(crate) struct SecurityDescriptor(LocalBox);

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` is NUL-terminated and outlives the call; `sd` is a
        // valid out pointer; the size out pointer is optional (null).
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        })?;
        Ok(Self(LocalBox(sd)))
    }

    pub(crate) fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0.0
    }

    /// The DACL inside this descriptor (borrowed from it).
    fn dacl(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: the descriptor is valid while `self` lives; the out
        // pointers are valid.
        check(unsafe {
            GetSecurityDescriptorDacl(self.as_ptr(), &mut present, &mut dacl, &mut defaulted)
        })?;
        if present == 0 {
            return Err(io::Error::other("security descriptor has no DACL"));
        }
        Ok(dacl)
    }

    /// The SDDL form of the parts named by `info`.
    fn to_sddl(&self, info: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
        let mut s: *mut u16 = ptr::null_mut();
        // SAFETY: the descriptor is valid while `self` lives; `s` is a valid
        // out pointer; the length out pointer is optional (null).
        check(unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.as_ptr(),
                SDDL_REVISION_1,
                info,
                &mut s,
                ptr::null_mut(),
            )
        })?;
        // SAFETY: on success `s` is a NUL-terminated LocalAlloc string we own.
        Ok(unsafe { take_local_string(s) })
    }
}

/// The security descriptor (`info` parts) of a kernel object, with its
/// owner SID if `info` asks for it.
fn handle_descriptor(
    handle: BorrowedHandle<'_>,
    info: OBJECT_SECURITY_INFORMATION,
) -> io::Result<(SecurityDescriptor, Option<String>)> {
    let mut owner: PSID = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is open for the borrow's lifetime; the out pointers
    // are valid; unrequested parts are null.
    check_status(unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_KERNEL_OBJECT,
            info,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    })?;
    let sd = SecurityDescriptor(LocalBox(sd));
    let owner = if owner.is_null() {
        None
    } else {
        // SAFETY: `owner` points into `sd`, which is alive here.
        Some(unsafe { sid_string(owner) }?)
    };
    Ok((sd, owner))
}

/// An access token's user SID.
fn token_user(token: &OwnedHandle) -> io::Result<String> {
    let mut len = 0u32;
    // SAFETY: a size query: null buffer with length 0 is documented; `len`
    // is a valid out pointer. It fails with ERROR_INSUFFICIENT_BUFFER.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            ptr::null_mut(),
            0,
            &mut len,
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    // u64 elements: aligned for TOKEN_USER (pointers).
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    // SAFETY: `buf` has at least `len` writable bytes, suitably aligned.
    check(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            len,
            &mut len,
        )
    })?;
    // SAFETY: on success `buf` starts with an initialised TOKEN_USER.
    let sid = unsafe { (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: the SID points into `buf`, which outlives this call.
    unsafe { sid_string(sid) }
}

fn process_token(process: HANDLE) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is a valid process handle with query access (the
    // caller's own handle or the current-process pseudo-handle); `token`
    // is a valid out pointer.
    check(unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) })?;
    // SAFETY: on success `token` is a new handle that nobody else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// The SID of the user this process runs as (`S-1-5-21-...`).
pub fn current_user_sid() -> io::Result<String> {
    static SID: OnceLock<String> = OnceLock::new();
    if let Some(sid) = SID.get() {
        return Ok(sid.clone());
    }
    // SAFETY: no preconditions; returns a pseudo-handle that needs no close.
    let me = unsafe { GetCurrentProcess() };
    let sid = token_user(&process_token(me)?)?;
    Ok(SID.get_or_init(|| sid).clone())
}

/// The user SID of process `pid`. Fails with `ERROR_ACCESS_DENIED` for
/// most processes of other users.
pub fn process_user_sid(pid: u32) -> io::Result<String> {
    // SAFETY: no memory preconditions; the result is checked for null.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a non-null result is a new handle that nobody else owns.
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    token_user(&process_token(process.as_raw_handle())?)
}

/// Create an instance of the named pipe `name` with `options` and the
/// owner-only descriptor [`crate::pipe_descriptor`] for the current user.
pub fn create_pipe(options: &ServerOptions, name: &str) -> io::Result<NamedPipeServer> {
    create_pipe_with_sddl(options, name, &crate::pipe_descriptor(&current_user_sid()?))
}

/// Create an instance of the named pipe `name` with the security descriptor
/// `sddl` (tests use it to play a squatter with a pipe owned by someone
/// else; Windows refuses an owner the caller may not assign).
pub fn create_pipe_with_sddl(
    options: &ServerOptions,
    name: &str,
    sddl: &str,
) -> io::Result<NamedPipeServer> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };
    // SAFETY: `attrs` is a valid SECURITY_ATTRIBUTES whose descriptor (`sd`)
    // outlives the call; CreateNamedPipeW reads it during the call only.
    unsafe { options.create_with_security_attributes_raw(name, (&raw mut attrs).cast()) }
}

/// The owner and DACL of a kernel object (a pipe end, for example) in SDDL.
pub fn handle_sddl(handle: BorrowedHandle<'_>) -> io::Result<String> {
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    handle_descriptor(handle, info)?.0.to_sddl(info)
}

/// The owner SID of a kernel object.
pub fn handle_owner(handle: BorrowedHandle<'_>) -> io::Result<String> {
    handle_descriptor(handle, OWNER_SECURITY_INFORMATION)?
        .1
        .ok_or_else(|| io::Error::other("object has no owner"))
}

/// The process id of the server end of a connected pipe client.
pub fn pipe_server_pid(client: BorrowedHandle<'_>) -> io::Result<u32> {
    let mut pid = 0u32;
    // SAFETY: `client` is an open pipe handle for the borrow's lifetime;
    // `pid` is a valid out pointer.
    check(unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) })?;
    Ok(pid)
}

/// Check that a connected pipe is served by this user: the pipe's owner,
/// and the server process's user where its token can be read, must be the
/// current user. Fails with `PermissionDenied` otherwise (see
/// [`crate::server_verdict`]).
pub fn verify_pipe_server(client: &impl AsHandle) -> io::Result<()> {
    let handle = client.as_handle();
    let ours = current_user_sid()?;
    let owner = handle_owner(handle)?;
    let server_user = match process_user_sid(pipe_server_pid(handle)?) {
        Ok(sid) => Some(sid),
        // Another user's process, or an elevated one: the owner decides.
        Err(e) if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => None,
        Err(e) => return Err(e),
    };
    crate::server_verdict(&ours, &owner, server_user.as_deref())
        .map_err(|m| io::Error::new(io::ErrorKind::PermissionDenied, m))
}

/// Check that a connected pipe was made by the account `owner` (a SID):
/// nobody can create a pipe that somebody else owns. Fails with
/// `PermissionDenied` otherwise.
pub fn verify_pipe_owner(client: &impl AsHandle, owner: &str) -> io::Result<()> {
    let found = handle_owner(client.as_handle())?;
    if found == owner {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("the pipe belongs to {found}, not to {owner}; refusing to use it"),
    ))
}

/// The DACL of a file or directory in SDDL (`D:...`).
pub fn path_dacl(path: &Path) -> io::Result<String> {
    let name = wide(path.as_os_str());
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated and outlives the call; the out
    // pointers are valid or null for parts not asked for.
    check_status(unsafe {
        GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    })?;
    SecurityDescriptor(LocalBox(sd)).to_sddl(DACL_SECURITY_INFORMATION)
}

/// Make `path` owner-only (current user and SYSTEM, protected DACL;
/// `container` for a directory, whose entries then apply to everything
/// inside, existing files included, unless they have a protected DACL of
/// their own). Does nothing if it already is. Returns the previous DACL
/// when it changed something.
pub fn restrict_to_owner(path: &Path, container: bool) -> io::Result<Option<String>> {
    let user = current_user_sid()?;
    let before = path_dacl(path)?;
    if grants_only_me(&before, container)? {
        return Ok(None);
    }
    let sd = SecurityDescriptor::from_sddl(&crate::owner_only_dacl(&user, container))?;
    let dacl = sd.dacl()?;
    let name = wide(path.as_os_str());
    // SAFETY: `name` is NUL-terminated; `dacl` points into `sd`; both
    // outlive the call. Owner, group and SACL are not changed (null).
    check_status(unsafe {
        SetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    })?;
    Ok(Some(before))
}

/// A process attribute list holding one attribute: the handles a new
/// process may inherit. Owns the handle array it points to.
struct HandleList {
    buf: Vec<u64>,
    handles: Box<[HANDLE]>,
}

impl HandleList {
    fn new(handles: Box<[HANDLE]>) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a size query: a null list is documented; it fails with
        // ERROR_INSUFFICIENT_BUFFER and sets `size`.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; size.div_ceil(8)];
        // SAFETY: `buf` has at least `size` writable bytes, 8-aligned.
        check(unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), 1, 0, &mut size)
        })?;
        // From here on, Drop deletes the initialised list.
        let list = Self { buf, handles };
        // SAFETY: the list is initialised for one attribute; the handle array
        // is boxed (stable address) and owned by `list`, so it stays valid
        // as long as the list, as UpdateProcThreadAttribute requires.
        check(unsafe {
            UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                list.handles.as_ptr().cast(),
                size_of_val(&*list.handles),
                ptr::null_mut(),
                ptr::null(),
            )
        })?;
        Ok(list)
    }

    fn as_ptr(&self) -> *mut c_void {
        self.buf.as_ptr().cast_mut().cast()
    }
}

impl Drop for HandleList {
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `new` (a `HandleList` exists
        // only after that succeeded) and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
    }
}

/// An inheritable duplicate of `file`'s handle.
fn inheritable(file: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    let handle = file.try_clone_to_owned()?;
    // SAFETY: `handle` is a valid handle we own; only its inherit flag is
    // changed.
    check(unsafe {
        SetHandleInformation(
            handle.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    })?;
    Ok(handle)
}

/// Start `program` with `args` so that it inherits exactly three handles,
/// its standard input, output and error, and nothing else of this process
/// (std's `Command` passes every inheritable handle, so a child that
/// outlives us would hold, say, the pipe our caller reads our output from).
/// `creation_flags` are `CreateProcessW` flags such as [`DETACHED_PROCESS`].
/// `program` must be a path (no search). Returns the process id; the
/// process is not waited for.
pub fn spawn_detached(
    program: &Path,
    args: &[&OsStr],
    stdin: &File,
    stdout: &File,
    stderr: &File,
    creation_flags: u32,
) -> io::Result<u32> {
    let args: Vec<std::ffi::OsString> = args.iter().map(|a| (*a).to_owned()).collect();
    spawn_with_handles(
        program,
        |_| args,
        [stdin.as_handle(), stdout.as_handle(), stderr.as_handle()],
        &[],
        creation_flags,
    )
}

/// Like [`spawn_detached`], and the process also inherits each handle of
/// `extra` (for example the two ends of the DevTools pipe a browser is given
/// with `--remote-debugging-io-pipes`). The arguments are built by `args`
/// from the values those handles have in the new process (inherited handles
/// keep their value), in the order of `extra`. Nothing else is inherited.
pub fn spawn_with_handles(
    program: &Path,
    args: impl FnOnce(&[usize]) -> Vec<std::ffi::OsString>,
    stdio: [BorrowedHandle<'_>; 3],
    extra: &[BorrowedHandle<'_>],
    creation_flags: u32,
) -> io::Result<u32> {
    // Distinct duplicates (the same file may be given twice, and a handle
    // list must not repeat a handle), closed when this function returns.
    let stdio = [
        inheritable(stdio[0])?,
        inheritable(stdio[1])?,
        inheritable(stdio[2])?,
    ];
    let extra: Vec<OwnedHandle> = extra
        .iter()
        .map(|h| inheritable(*h))
        .collect::<Result<_, _>>()?;
    let values: Vec<usize> = extra.iter().map(|h| h.as_raw_handle() as usize).collect();
    let args = args(&values);
    let app = wide(program.as_os_str());
    let program_w: Vec<u16> = program.as_os_str().encode_wide().collect();
    let args_w: Vec<Vec<u16>> = args.iter().map(|a| a.encode_wide().collect()).collect();
    let mut command = crate::command_line(&program_w, args_w.iter().map(Vec::as_slice))
        .map_err(|m| io::Error::new(io::ErrorKind::InvalidInput, m))?;

    let raw: Box<[HANDLE]> = stdio
        .iter()
        .chain(extra.iter())
        .map(|h| h.as_raw_handle())
        .collect();
    let list = HandleList::new(raw)?;

    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = stdio[0].as_raw_handle();
    si.StartupInfo.hStdOutput = stdio[1].as_raw_handle();
    si.StartupInfo.hStdError = stdio[2].as_raw_handle();
    si.lpAttributeList = list.as_ptr();
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: `app` and `command` are NUL-terminated and outlive the call
    // (`command` is mutable, as CreateProcessW requires); `si` is a valid
    // STARTUPINFOEXW (cb set, EXTENDED_STARTUPINFO_PRESENT passed) whose
    // attribute list and std handles stay valid during the call; null
    // environment and directory mean "inherit"; `pi` is a valid out pointer.
    // bInheritHandles is TRUE but limited by the handle list to `stdio` and
    // `extra`.
    check(unsafe {
        CreateProcessW(
            app.as_ptr(),
            command.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            creation_flags | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            ptr::null(),
            ptr::null(),
            &raw const si.StartupInfo,
            &mut pi,
        )
    })?;
    // SAFETY: on success both handles are new and owned by nobody else;
    // they are closed here (the process keeps running).
    drop(unsafe {
        (
            OwnedHandle::from_raw_handle(pi.hProcess),
            OwnedHandle::from_raw_handle(pi.hThread),
        )
    });
    drop(list);
    drop(extra);
    Ok(pi.dwProcessId)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_is_a_sid() {
        let sid = current_user_sid().unwrap();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
        // Cross-check through our own process id.
        assert_eq!(process_user_sid(std::process::id()).unwrap(), sid);
    }

    #[test]
    fn restrict_a_directory_and_read_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("ca");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("key.pem"), b"secret").unwrap();
        let before = path_dacl(&d).unwrap();
        let changed = restrict_to_owner(&d, true).unwrap();
        assert_eq!(changed.as_deref(), Some(before.as_str()));
        let after = path_dacl(&d).unwrap();
        // Windows may add the auto-inherited flag (`D:PAI`).
        assert!(grants_only_me(&after, true).unwrap(), "{after}");
        assert!(after.contains("(A;OICI;FA;;;"), "{after}");
        // Existing files now inherit only these entries.
        let file = path_dacl(&d.join("key.pem")).unwrap();
        assert!(grants_only_me(&file, false).unwrap(), "{file}");
        // New files too.
        std::fs::write(d.join("new.pem"), b"x").unwrap();
        let file = path_dacl(&d.join("new.pem")).unwrap();
        assert!(grants_only_me(&file, false).unwrap(), "{file}");
        // Idempotent.
        assert_eq!(restrict_to_owner(&d, true).unwrap(), None);
        // Still ours to use and delete.
        assert_eq!(std::fs::read(d.join("key.pem")).unwrap(), b"secret");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn restrict_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        restrict_to_owner(&f, false).unwrap();
        let after = path_dacl(&f).unwrap();
        assert!(grants_only_me(&after, true).unwrap(), "{after}");
        assert!(after.contains("(A;;FA;;;SY)"), "{after}");
    }

    #[tokio::test]
    async fn pipe_is_owner_only_and_verified() {
        use tokio::net::windows::named_pipe::ClientOptions;
        let user = current_user_sid().unwrap();
        let name = format!(r"\\.\pipe\oxytalon-winsec-test-{}", std::process::id());
        let server = create_pipe(ServerOptions::new().first_pipe_instance(true), &name).unwrap();
        let sddl = handle_sddl(server.as_handle()).unwrap();
        eprintln!("pipe security descriptor: {sddl}");
        assert_eq!(handle_owner(server.as_handle()).unwrap(), user);
        assert!(sddl.contains("D:P("), "{sddl}");
        assert!(grants_only_me(&sddl, true).unwrap(), "{sddl}");
        let client = ClientOptions::new().open(&name).unwrap();
        assert_eq!(handle_owner(client.as_handle()).unwrap(), user);
        assert_eq!(
            pipe_server_pid(client.as_handle()).unwrap(),
            std::process::id()
        );
        verify_pipe_server(&client).unwrap();
    }

    /// A pipe that is not owned by us is refused even when its server is
    /// our own process. Making one needs the right to assign another owner
    /// (Administrators): skipped where the test does not have it.
    #[tokio::test]
    async fn pipe_with_a_foreign_owner_is_refused() {
        use tokio::net::windows::named_pipe::ClientOptions;
        let name = format!(r"\\.\pipe\oxytalon-winsec-foreign-{}", std::process::id());
        let server = create_pipe_with_sddl(&ServerOptions::new(), &name, "O:BAD:(A;;FA;;;WD)");
        let Ok(_server) = server else {
            eprintln!("SKIPPED: cannot create a pipe owned by Administrators: {server:?}");
            return;
        };
        let client = ClientOptions::new().open(&name).unwrap();
        let e = verify_pipe_server(&client).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        assert!(e.to_string().contains("S-1-5-32-544"), "{e}");
    }

    fn cmd() -> std::path::PathBuf {
        std::env::var_os("ComSpec")
            .unwrap_or_else(|| r"C:\Windows\System32\cmd.exe".into())
            .into()
    }

    #[test]
    fn spawned_child_gets_its_stdio() {
        let dir = tempfile::tempdir().unwrap();
        let out_path = dir.path().join("out.txt");
        let out = File::create(&out_path).unwrap();
        let null = File::open("NUL").unwrap();
        let pid = spawn_detached(
            &cmd(),
            &[OsStr::new("/c"), OsStr::new("echo hello")],
            &null,
            &out,
            &out,
            CREATE_NO_WINDOW,
        )
        .unwrap();
        assert!(pid > 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            let s = std::fs::read_to_string(&out_path).unwrap();
            if s.contains("hello") {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "no output: {s:?}");
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// How long reading a pipe takes to reach end of file when a child that
    /// runs about 5 s was started (by `spawn`) while the pipe's write end
    /// was inheritable in this process, as a CLI's stdout is.
    fn eof_after<T>(spawn: impl FnOnce() -> T) -> (std::time::Duration, T) {
        use std::io::Read;
        let (mut reader, writer) = std::io::pipe().unwrap();
        let writer = File::from(OwnedHandle::from(writer));
        let leaked = inheritable(writer.as_handle()).unwrap();
        let spawned = spawn();
        drop(leaked);
        drop(writer);
        let start = std::time::Instant::now();
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).unwrap();
        (start.elapsed(), spawned)
    }

    #[test]
    fn spawned_child_does_not_inherit_other_handles() {
        let sleep = [OsStr::new("/c"), OsStr::new("ping -n 6 127.0.0.1 >NUL")];
        // Control: std's Command passes the inheritable pipe on.
        let (with_std, mut child) = eof_after(|| {
            std::process::Command::new(cmd())
                .args(sleep)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        });
        child.wait().unwrap();
        assert!(
            with_std >= std::time::Duration::from_secs(3),
            "control: std's child should hold the pipe ({with_std:?})"
        );
        let null = File::open("NUL").unwrap();
        let (with_ours, _pid) = eof_after(|| {
            spawn_detached(&cmd(), &sleep, &null, &null, &null, CREATE_NO_WINDOW).unwrap()
        });
        assert!(
            with_ours < std::time::Duration::from_secs(2),
            "the child held the pipe ({with_ours:?})"
        );
    }
}

/// Puts the console back as it was.
#[derive(Debug)]
pub struct TypingHidden {
    console: File,
    mode: u32,
}

/// Do not show what is typed at this process's console until the returned
/// guard is dropped. An error when there is no console.
pub fn hide_typing() -> io::Result<TypingHidden> {
    // The console itself, whatever standard input is.
    let console = File::options().read(true).write(true).open("CONIN$")?;
    let mut mode = 0;
    // SAFETY: the handle is open for the call and `mode` is a valid u32.
    check(unsafe { GetConsoleMode(console.as_raw_handle(), &mut mode) })?;
    // SAFETY: the handle is open for the call.
    check(unsafe { SetConsoleMode(console.as_raw_handle(), mode & !ENABLE_ECHO_INPUT) })?;
    Ok(TypingHidden { console, mode })
}

impl Drop for TypingHidden {
    fn drop(&mut self) {
        // SAFETY: the handle is open for the call.
        let _ = unsafe { SetConsoleMode(self.console.as_raw_handle(), self.mode) };
    }
}
