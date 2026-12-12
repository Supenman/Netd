use std::ffi::c_void;
use std::io;
use std::ptr::null_mut;

use tokio::sync::watch::{self, Receiver, Sender};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
        NotifyUnicastIpAddressChange,
    },
    Networking::WinSock::AF_UNSPEC,
};

use super::check;

pub struct RouteMonitor {
    handles: Vec<usize>,
    context: Option<Box<Sender<()>>>,
    changes: Receiver<()>,
}

impl RouteMonitor {
    pub fn new() -> io::Result<Self> {
        let (notify, changes) = watch::channel(());
        let context = Box::new(notify);
        let ctx_ptr: *const c_void = (&*context as *const Sender<()>).cast();
        let mut route_handle = null_mut();
        // SAFETY: the callback context stays allocated until cancellation of all handles succeeds.
        check(unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_changed),
                ctx_ptr,
                false,
                &mut route_handle,
            )
        })?;
        let mut handles = vec![route_handle as usize];

        let mut iface_handle = null_mut();
        // SAFETY: ctx_ptr points to the heap-allocated watch::Sender that outlives all notifications.
        let iface_status = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                ctx_ptr,
                false,
                &mut iface_handle,
            )
        };
        if iface_status == 0 {
            handles.push(iface_handle as usize);
        } else {
            log::warn!("NotifyIpInterfaceChange unavailable (Win32 error {iface_status})");
        }

        let mut unicast_handle = null_mut();
        // SAFETY: ctx_ptr points to the heap-allocated watch::Sender that outlives all notifications.
        let unicast_status = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(unicast_changed),
                ctx_ptr,
                false,
                &mut unicast_handle,
            )
        };
        if unicast_status == 0 {
            handles.push(unicast_handle as usize);
        } else {
            log::warn!("NotifyUnicastIpAddressChange unavailable (Win32 error {unicast_status})");
        }

        Ok(Self {
            handles,
            context: Some(context),
            changes,
        })
    }

    pub fn take_change(&mut self) -> bool {
        let changed = self.changes.has_changed().unwrap_or(false);
        if changed {
            self.changes.borrow_and_update();
        }
        changed
    }
}

impl Drop for RouteMonitor {
    fn drop(&mut self) {
        let mut any_failed = false;
        for &raw in &self.handles {
            // SAFETY: every handle was issued by Notify*Change* in RouteMonitor::new and
            // is cancelled outside callbacks.
            let status = unsafe { CancelMibChangeNotify2(raw as HANDLE) };
            if status != 0 {
                any_failed = true;
                log::warn!("CancelMibChangeNotify2 failed with Win32 error {status}");
            }
        }
        if any_failed {
            if let Some(context) = self.context.take() {
                // The OS may still call back, so the context cannot be freed.
                let _ = Box::leak(context);
            }
        }
    }
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as documented by RouteMonitor the context outlives all callbacks.
    let notify = unsafe { &*context.cast::<Sender<()>>() };
    notify.send_replace(());
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as documented by RouteMonitor the context outlives all callbacks.
    let notify = unsafe { &*context.cast::<Sender<()>>() };
    notify.send_replace(());
}

unsafe extern "system" fn unicast_changed(
    context: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: as documented by RouteMonitor the context outlives all callbacks.
    let notify = unsafe { &*context.cast::<Sender<()>>() };
    notify.send_replace(());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_register_and_cancel_ip_helper_notifications() {
        let monitor = RouteMonitor::new().unwrap();
        drop(monitor);
    }
}
