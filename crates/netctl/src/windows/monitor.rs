use std::ffi::c_void;
use std::io;
use std::ptr::null_mut;

use tokio::sync::watch::{self, Receiver, Sender};
use windows_sys::Win32::{
    Foundation::HANDLE,
    NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE, NotifyRouteChange2,
    },
    Networking::WinSock::AF_UNSPEC,
};

use super::check;

pub struct RouteMonitor {
    handle: usize,
    context: Option<Box<Sender<()>>>,
    changes: Receiver<()>,
}

impl RouteMonitor {
    pub fn new() -> io::Result<Self> {
        let (notify, changes) = watch::channel(());
        let context = Box::new(notify);
        let mut handle = null_mut();
        // SAFETY: the callback context stays allocated until cancellation succeeds.
        check(unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_changed),
                (&*context as *const Sender<()>).cast(),
                false,
                &mut handle,
            )
        })?;
        Ok(Self {
            handle: handle as usize,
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
        // SAFETY: the handle was issued by NotifyRouteChange2. Cancellation is
        // performed by the owner, outside the callback.
        let status = unsafe { CancelMibChangeNotify2(self.handle as HANDLE) };
        if status != 0 {
            if let Some(context) = self.context.take() {
                // The OS may still call back, so the context cannot be freed.
                let _ = Box::leak(context);
            }
            log::warn!("CancelMibChangeNotify2 failed with Win32 error {status}");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_register_and_cancel_ip_helper_notifications() {
        let monitor = RouteMonitor::new().unwrap();
        drop(monitor);
    }
}
