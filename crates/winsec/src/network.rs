//! Closing an account's network with the Windows Filtering Platform: what
//! Windows Firewall itself is built on. A rule of the firewall does not see
//! connections inside this machine; filters at the same layers do.
//!
//! The filters are persistent: the Base Filtering Engine loads them again at
//! every start, before services of the system start. They stand in a sublayer
//! of their own, above the others, and a block there cannot be permitted
//! again by a rule of the firewall.

use std::io;
use std::ops::RangeInclusive;
use std::ptr;

use windows_sys::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_RANGE0,
    FWP_SECURITY_DESCRIPTOR_TYPE, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0,
    FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0, FwpmEngineClose0, FwpmEngineOpen0,
    FwpmFilterAdd0, FwpmFilterDeleteByKey0, FwpmFilterGetByKey0, FwpmFreeMemory0, FwpmSubLayerAdd0,
    FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};
use windows_sys::Win32::Security::GetSecurityDescriptorLength;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use crate::network_filter_key;
use crate::win::{SecurityDescriptor, check_status, wide};

const SUBLAYER: GUID = GUID::from_u128(0x6f787974_616c_6f6e_8a67_656e746e6574);

/// Everybody may see that a filter is there: the account itself asks, before
/// it starts an agent. Only administrators change it, and they own it: an
/// administrator may not give an object to the system.
const FILTER_ACCESS: &str = "O:BAG:BAD:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)";

const TCP: u8 = 6;
const LOOPBACK: u32 = 0x7f00_0001;

/// The filters of an account: where, and whether it lets the relay's ports
/// through instead of blocking.
const FILTERS: [(GUID, Option<GUID>); 6] = [
    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, None),
    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, None),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, None),
    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, None),
    (
        FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Some(FWPM_CONDITION_IP_REMOTE_PORT),
    ),
    (
        FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Some(FWPM_CONDITION_IP_LOCAL_PORT),
    ),
];

/// A session with the filtering engine. What it changes is one transaction,
/// given up unless it was committed.
struct Engine {
    handle: HANDLE,
    open: bool,
}

impl Engine {
    fn open() -> io::Result<Self> {
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: the optional arguments are null (this machine, the caller's
        // identity, a default session); `handle` is a valid out pointer.
        check_status(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                ptr::null(),
                &mut handle,
            )
        })?;
        Ok(Self {
            handle,
            open: false,
        })
    }

    fn begin() -> io::Result<Self> {
        let mut e = Self::open()?;
        // SAFETY: `handle` is an open session.
        check_status(unsafe { FwpmTransactionBegin0(e.handle, 0) })?;
        e.open = true;
        Ok(e)
    }

    fn commit(mut self) -> io::Result<()> {
        // SAFETY: `handle` is an open session with a transaction.
        check_status(unsafe { FwpmTransactionCommit0(self.handle) })?;
        self.open = false;
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: `handle` is an open session, closed exactly once; the
        // transaction is ended only when there is one.
        unsafe {
            if self.open {
                FwpmTransactionAbort0(self.handle);
            }
            FwpmEngineClose0(self.handle);
        }
    }
}

/// A status, with some that are as good as success.
fn allow(status: u32, fine: &[i32]) -> io::Result<()> {
    if fine.contains(&(status as i32)) {
        return Ok(());
    }
    check_status(status)
}

fn key(sid: &str, n: usize) -> GUID {
    GUID::from_u128(network_filter_key(sid, n))
}

/// Close the network of the account `sid`, this machine's own ports included.
/// What stays open is TCP to `ports` of 127.0.0.1. Needs administrator
/// rights. Done again, it replaces what is there; never half.
pub fn close_network(sid: &str, ports: &RangeInclusive<u16>) -> io::Result<()> {
    // In canonical form, as the key is made of it.
    let sid = crate::resolve_sid(sid)?;
    let e = Engine::begin()?;
    add_sublayer(&e)?;
    remove(&e, &sid)?;
    // A process in an app container, or one that gave up rights, has to pass
    // for the account as well: such a token gets what both it and its
    // container are granted.
    let who = SecurityDescriptor::from_sddl(&format!(
        "O:SYG:SYD:(A;;CC;;;{sid})(A;;CC;;;AC)(A;;CC;;;S-1-15-2-2)"
    ))?;
    let access = SecurityDescriptor::from_sddl(FILTER_ACCESS)?;
    for (n, (layer, port)) in FILTERS.into_iter().enumerate() {
        add_filter(
            &e,
            key(&sid, n),
            layer,
            port.map(|p| (p, ports)),
            &who,
            &access,
        )
        .map_err(|e| io::Error::new(e.kind(), format!("filter {n}: {e}")))?;
    }
    e.commit()
}

/// Take away what [`close_network`] did. Nothing there is no error.
pub fn open_network(sid: &str) -> io::Result<()> {
    let sid = crate::resolve_sid(sid)?;
    let e = Engine::begin()?;
    remove(&e, &sid)?;
    e.commit()
}

/// Whether the filters of [`close_network`] are there. Without a transaction,
/// which only an administrator may begin.
pub fn network_is_closed(sid: &str) -> io::Result<bool> {
    let sid = crate::resolve_sid(sid)?;
    let e = Engine::open()?;
    for n in 0..FILTERS.len() {
        let mut found: *mut FWPM_FILTER0 = ptr::null_mut();
        // SAFETY: an open session, a valid key and a valid out pointer.
        let status = unsafe { FwpmFilterGetByKey0(e.handle, &key(&sid, n), &mut found) };
        if !found.is_null() {
            // SAFETY: the engine allocated it, and nobody uses it after this.
            unsafe { FwpmFreeMemory0((&raw mut found).cast()) };
        }
        if [FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND].contains(&(status as i32)) {
            return Ok(false);
        }
        check_status(status)?;
    }
    Ok(true)
}

fn add_sublayer(e: &Engine) -> io::Result<()> {
    let mut name = wide("OxyTalon agents".as_ref());
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        weight: u16::MAX,
        ..Default::default()
    };
    // SAFETY: an open session; `sublayer` and the name it points to outlive
    // the call; no security descriptor means the default one.
    let status = unsafe { FwpmSubLayerAdd0(e.handle, &sublayer, ptr::null_mut()) };
    allow(status, &[FWP_E_ALREADY_EXISTS])
}

fn remove(e: &Engine, sid: &str) -> io::Result<()> {
    for n in 0..FILTERS.len() {
        // SAFETY: an open session and a valid key.
        let status = unsafe { FwpmFilterDeleteByKey0(e.handle, &key(sid, n)) };
        allow(status, &[FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND])?;
    }
    Ok(())
}

fn add_filter(
    e: &Engine,
    key: GUID,
    layer: GUID,
    relay: Option<(GUID, &RangeInclusive<u16>)>,
    who: &SecurityDescriptor,
    access: &SecurityDescriptor,
) -> io::Result<()> {
    let port = |p: u16| FWP_VALUE0 {
        r#type: FWP_UINT16,
        Anonymous: FWP_VALUE0_0 { uint16: p },
    };
    let equal = |field: GUID, kind, value| FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    };
    let mut user = FWP_BYTE_BLOB {
        // SAFETY: `who` holds a valid self-relative descriptor.
        size: unsafe { GetSecurityDescriptorLength(who.as_ptr()) },
        data: who.as_ptr().cast(),
    };
    let mut range = FWP_RANGE0::default();
    let mut conditions = vec![equal(
        FWPM_CONDITION_ALE_USER_ID,
        FWP_SECURITY_DESCRIPTOR_TYPE,
        FWP_CONDITION_VALUE0_0 { sd: &mut user },
    )];
    if let Some((field, ports)) = relay {
        range.valueLow = port(*ports.start());
        range.valueHigh = port(*ports.end());
        conditions.push(equal(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 { uint8: TCP },
        ));
        conditions.push(equal(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 { uint32: LOOPBACK },
        ));
        conditions.push(FWPM_FILTER_CONDITION0 {
            matchType: FWP_MATCH_RANGE,
            ..equal(
                field,
                FWP_RANGE_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    rangeValue: &mut range,
                },
            )
        });
    }
    let mut name = wide("OxyTalon: an agent's network".as_ref());
    let mut filter = FWPM_FILTER0 {
        filterKey: key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        },
        flags: FWPM_FILTER_FLAG_PERSISTENT,
        layerKey: layer,
        subLayerKey: SUBLAYER,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            // Out of 15: what is let through goes before what is not.
            Anonymous: FWP_VALUE0_0 {
                uint8: if relay.is_some() { 15 } else { 1 },
            },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        ..Default::default()
    };
    filter.action.r#type = if relay.is_some() {
        FWP_ACTION_PERMIT
    } else {
        FWP_ACTION_BLOCK
    };
    // SAFETY: an open session; `filter` and all it points to (the name, the
    // conditions, the descriptor and the range) outlive the call, as does
    // `access`; the out pointer for the id is optional.
    check_status(unsafe { FwpmFilterAdd0(e.handle, &filter, access.as_ptr(), ptr::null_mut()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_accounts_network_is_closed_and_opened_again() {
        // Nobody has this number.
        let sid = "S-1-5-21-1-2-3-1001";
        let ports = 17100..=17115;
        match close_network(sid, &ports) {
            // Only an administrator can, as on GitHub's runners.
            Err(e)
                if e.kind() == io::ErrorKind::PermissionDenied
                    && std::env::var_os("CI").is_none() =>
            {
                eprintln!("skipped: {e}");
                return;
            }
            r => r.unwrap(),
        }
        let closed = network_is_closed(sid);
        let again = close_network(sid, &ports);
        open_network(sid).unwrap();
        assert!(closed.unwrap());
        again.unwrap();
        assert!(!network_is_closed(sid).unwrap());
        open_network(sid).unwrap();
    }
}
