use std::net::{IpAddr, SocketAddr};

#[cfg_attr(not(feature = "tun2proxy-forwarder"), allow(dead_code))]
pub struct ForwarderConfig {
    pub upstream: SocketAddr,
    pub dns_server: IpAddr,
    pub credentials: Option<(String, String)>,
}

#[cfg(feature = "tun2proxy-forwarder")]
mod backend {
    use std::io;
    use std::time::Duration;

    use netd_netctl::PacketDevice;
    use tokio::task::JoinHandle;
    use tun2proxy::{ArgDns, Args, CancellationToken, ProxyParameters, ProxyType, UserKey};

    use super::ForwarderConfig;

    pub struct ForwarderHandle {
        cancel: CancellationToken,
        task: Option<JoinHandle<tun2proxy::Result<usize>>>,
    }

    impl ForwarderHandle {
        pub fn is_finished(&self) -> bool {
            self.task.as_ref().is_none_or(JoinHandle::is_finished)
        }

        pub async fn stop(&mut self) {
            self.cancel.cancel();
            let Some(mut task) = self.task.take() else {
                return;
            };
            match tokio::time::timeout(Duration::from_secs(3), &mut task).await {
                Ok(Ok(Ok(_))) => {}
                Ok(Ok(Err(error))) => log::warn!("TUN forwarder stopped with an error: {error}"),
                Ok(Err(error)) => log::warn!("TUN forwarder task failed: {error}"),
                Err(_) => {
                    task.abort();
                    let _ = task.await;
                    log::warn!("TUN forwarder exceeded its shutdown budget");
                }
            }
        }
    }

    impl Drop for ForwarderHandle {
        fn drop(&mut self) {
            self.cancel.cancel();
            if let Some(task) = self.task.take() {
                task.abort();
            }
        }
    }

    pub fn start_forwarder(
        device: PacketDevice,
        mtu: u16,
        config: &ForwarderConfig,
    ) -> io::Result<ForwarderHandle> {
        let credentials = config
            .credentials
            .as_ref()
            .map(|(user, pass)| UserKey::new(user.clone(), pass.clone()));
        let args = Args {
            proxy: ProxyParameters::new(
                ProxyType::Socks5,
                Some(config.upstream.into()),
                credentials,
            ),
            dns: ArgDns::OverTcp,
            dns_addr: config.dns_server,
            ipv6_enabled: true,
            setup: false,
            exit_on_fatal_error: false,
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let task = tokio::spawn(tun2proxy::run(device, mtu, args, cancel.clone()));
        Ok(ForwarderHandle {
            cancel,
            task: Some(task),
        })
    }
}

#[cfg(not(feature = "tun2proxy-forwarder"))]
mod backend {
    use std::io::{self, ErrorKind};

    use netd_netctl::PacketDevice;

    use super::ForwarderConfig;

    pub struct ForwarderHandle;

    impl ForwarderHandle {
        pub fn is_finished(&self) -> bool {
            true
        }

        pub async fn stop(&mut self) {}
    }

    pub fn start_forwarder(
        _device: PacketDevice,
        _mtu: u16,
        _config: &ForwarderConfig,
    ) -> io::Result<ForwarderHandle> {
        Err(io::Error::new(
            ErrorKind::Unsupported,
            "built without tun2proxy-forwarder; attach a pure-MIT or sidecar data plane",
        ))
    }
}

pub use backend::{ForwarderHandle, start_forwarder};
