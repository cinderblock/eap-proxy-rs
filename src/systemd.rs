//! sd_notify(3) over $NOTIFY_SOCKET, without libsystemd: READY, STATUS, WATCHDOG, STOPPING.

use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::time::{Duration, Instant};

pub struct Notifier {
    addr: Option<SocketAddr>,
    pub watchdog_interval: Option<Duration>,
    last_watchdog: Option<Instant>,
}

impl Notifier {
    /// From the environment systemd sets; inert when `enabled` is false or there's no `NOTIFY_SOCKET`.
    pub fn from_env(enabled: bool) -> Self {
        let addr = enabled
            .then(|| std::env::var("NOTIFY_SOCKET").ok())
            .flatten()
            .and_then(|path| match path.strip_prefix('@') {
                Some(name) => SocketAddr::from_abstract_name(name.as_bytes()).ok(),
                None => SocketAddr::from_pathname(path).ok(),
            });
        let mut usec: u64 = std::env::var("WATCHDOG_USEC")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if let Some(pid) = std::env::var("WATCHDOG_PID").ok().and_then(|v| v.parse::<u32>().ok())
            && pid != std::process::id()
        {
            usec = 0;
        }
        // Ping at half the timeout, as sd_watchdog_enabled(3) advises.
        let watchdog_interval = (addr.is_some() && usec > 0).then(|| Duration::from_micros(usec / 2));
        Self {
            addr,
            watchdog_interval,
            last_watchdog: None,
        }
    }

    pub fn notify(&self, message: &str) {
        let Some(addr) = &self.addr else { return };
        let sent = UnixDatagram::unbound().and_then(|s| s.send_to_addr(message.as_bytes(), addr));
        if let Err(e) = sent {
            crate::warn!("sd_notify {message:?} failed: {e}");
        }
    }

    pub fn watchdog(&mut self) {
        let Some(interval) = self.watchdog_interval else {
            return;
        };
        if self.last_watchdog.is_none_or(|t| t.elapsed() >= interval) {
            self.notify("WATCHDOG=1");
            self.last_watchdog = Some(Instant::now());
        }
    }
}
