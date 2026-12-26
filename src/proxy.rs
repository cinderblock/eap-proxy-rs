//! The relay: two ports, the WAN state, configuration warnings, and the status file.

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::frame::{Eapol, Mac, TxVlan, with_tag};
use crate::policy::{Decision, From, Policy, RxVlan};
use crate::power::{Outcome, RouterPower};
use crate::sys::{PacketPort, System};
use crate::systemd::Notifier;
use crate::wan::{Detect, WanState, detect};
use crate::{debug, error, info, trace, warn};

pub static STOP: AtomicBool = AtomicBool::new(false);

/// How often to look at a disabled port, to notice when it's enabled again (or removed).
const DISABLED_PORT_CHECK: Duration = Duration::from_secs(1);

/// How often, and how far apart, to try a frame again that the port's transmit queue refuses.
const SEND_TRIES: u32 = 10;
const SEND_RETRY_DELAY: Duration = Duration::from_millis(20);

/// Send a frame, trying again for a moment if the transmit queue drops it (ENOBUFS). A UXG-Pro did that once, just
/// after its fiber link came up, and the sender of a lost EAP frame waits many seconds before repeating it.
fn send_retrying(port: &dyn PacketPort, frame: &[u8]) -> io::Result<()> {
    for _ in 1..SEND_TRIES {
        match port.send(frame) {
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => std::thread::sleep(SEND_RETRY_DELAY),
            other => return other,
        }
    }
    port.send(frame)
}

pub struct Config {
    pub wan_port: String,
    pub router_port: String,
    pub policy: Policy,
    pub detect: Detect,
    pub wan_rx_vlan: RxVlan,
    pub router_rx_vlan: RxVlan,
    pub wan_tx_vlan: TxVlan,
    pub router_tx_vlan: TxVlan,
    pub tx_pcp: u8,
    pub dry_run: bool,
    pub check_interval: Duration,
    pub bridge_check: bool,
    pub mac_check: bool,
    pub expected_mac: Option<Mac>,
    pub status_file: Option<PathBuf>,
    pub stats_interval: Option<Duration>,
    pub hexdump: bool,
    pub router_power: Option<PathBuf>,
    pub router_off_after: Duration,
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

#[derive(Serialize, Clone)]
struct LastRelay {
    at: f64,
    from: String,
    to: String,
    frame: String,
}

#[derive(Serialize, Default, Clone)]
struct Counters {
    relayed_from_wan: u64,
    relayed_from_router: u64,
    dropped: BTreeMap<&'static str, u64>,
}

#[derive(Serialize)]
struct WanStatus<'a> {
    #[serde(flatten)]
    state: &'a WanState,
    checked: Option<f64>,
}

#[derive(Serialize)]
struct Status<'a> {
    version: &'static str,
    pid: u32,
    started: f64,
    wan_port: &'a str,
    router_port: &'a str,
    wan: WanStatus<'a>,
    router_mac: Option<String>,
    /// What --router-power last set: "on", "off", or null when unknown or not used.
    router_power: Option<&'static str>,
    last_relay: Option<&'a LastRelay>,
    last_success: Option<f64>,
    warnings: Vec<&'a String>,
    counters: &'a Counters,
}

pub struct Proxy<'a> {
    cfg: Config,
    sys: &'a dyn System,
    wan_port: Box<dyn PacketPort>,
    router_port: Box<dyn PacketPort>,
    notifier: Notifier,
    started: f64,
    /// `None` until the first check, so that check is always logged.
    wan: Option<WanState>,
    wan_checked: Option<f64>,
    router_mac: Option<Mac>,
    warnings: BTreeMap<&'static str, String>,
    last_relay: Option<LastRelay>,
    last_success: Option<f64>,
    counters: Counters,
    status_dirty: bool,
    recheck_soon: bool,
    /// Whether the WAN port or the router port is disabled.
    port_disabled: bool,
    power: Option<RouterPower>,
}

impl<'a> Proxy<'a> {
    pub fn new(
        cfg: Config,
        sys: &'a dyn System,
        wan_port: Box<dyn PacketPort>,
        router_port: Box<dyn PacketPort>,
        notifier: Notifier,
    ) -> Self {
        let router_mac = cfg.expected_mac;
        let power = cfg
            .router_power
            .clone()
            .map(|cmd| RouterPower::new(cmd, cfg.router_off_after, cfg.dry_run));
        Self {
            cfg,
            sys,
            wan_port,
            router_port,
            notifier,
            started: now(),
            wan: None,
            wan_checked: None,
            router_mac,
            warnings: BTreeMap::new(),
            last_relay: None,
            last_success: None,
            counters: Counters::default(),
            status_dirty: true,
            recheck_soon: false,
            port_disabled: false,
            power,
        }
    }

    // --- WAN state -------------------------------------------------------------------------------------------------

    /// Work out whether the WAN is up, log any change, and return it.
    fn check_wan(&mut self) -> io::Result<bool> {
        let state = detect(self.sys, &self.cfg.detect)?;
        let no_route = state.no_route.then(|| {
            let on = self
                .cfg
                .detect
                .wan_iface
                .clone()
                .unwrap_or_else(|| format!("{} or a VLAN on it", self.cfg.wan_port));
            format!("no default route on {on}: is the WAN on this port, and is the VLAN right?")
        });
        self.set_warning("no-wan-route", no_route)?;
        let changed = self.wan.as_ref() != Some(&state);
        self.wan_checked = Some(now());
        let up = state.up;
        if changed {
            if up {
                let dev = state.dev.as_deref().unwrap_or("?");
                match (state.address, state.gateway, state.table) {
                    (Some(a), Some(g), Some(t)) => info!("WAN up: {dev} {a} via {g} (table {t})"),
                    _ => info!("WAN up ({})", self.cfg.detect.forced_description()),
                }
            } else {
                warn!("WAN down: {}", state.reason.as_deref().unwrap_or("unknown"));
            }
            self.wan = Some(state);
            self.status_dirty = true;
            self.check_mac()?;
        }
        Ok(up)
    }

    /// The WAN state for a relay decision, without stalling the relay on pings. A cached "down" is trusted (relaying
    /// while down is the point); a cached "up" is checked again, so a WAN that just went down is noticed at once. At
    /// most one ping round per transition blocks the loop.
    fn wan_up_for_relay(&mut self) -> io::Result<bool> {
        match &self.wan {
            Some(w) if !w.up => Ok(false),
            _ => self.check_wan(),
        }
    }

    // --- Configuration checks --------------------------------------------------------------------------------------

    /// Record (or clear, with `None`) a configuration warning and log changes. Warnings never stop the relay.
    fn set_warning(&mut self, key: &'static str, message: Option<String>) -> io::Result<()> {
        if self.warnings.get(key) == message.as_ref() {
            return Ok(());
        }
        match message {
            Some(m) => {
                error!("{m}");
                self.warnings.insert(key, m);
            }
            None => {
                if let Some(old) = self.warnings.remove(key) {
                    info!("resolved: {old}");
                }
            }
        }
        self.status_dirty = true;
        Ok(())
    }

    /// Warn while a port is disabled. Its socket works again once it's enabled, so the relay waits; an error means the
    /// interface is gone, and the caller exits so the service manager starts afresh.
    fn check_ports(&mut self) -> io::Result<()> {
        let ports = [
            (
                "wan-port-disabled",
                self.cfg.wan_port.clone(),
                self.wan_port.is_enabled()?,
            ),
            (
                "router-port-disabled",
                self.cfg.router_port.clone(),
                self.router_port.is_enabled()?,
            ),
        ];
        let disabled = ports.iter().any(|(_, _, enabled)| !enabled);
        for (key, name, enabled) in ports {
            let msg = (!enabled).then(|| format!("{name} is disabled: nothing is relayed until it's enabled again"));
            self.set_warning(key, msg)?;
        }
        self.recheck_soon |= disabled != self.port_disabled;
        self.port_disabled = disabled;
        Ok(())
    }

    fn check_bridge(&mut self) -> io::Result<()> {
        if !self.cfg.bridge_check {
            return Ok(());
        }
        let port = self.cfg.router_port.clone();
        let msg = self.sys.master_of(&port)?.map(|b| {
            format!(
                "{port} is in bridge {b}, so the AT&T gateway is on that LAN and may not reach the relay: \
                 take it out of every bridge (on UniFi OS, make the port a WAN)"
            )
        });
        self.set_warning("router-port-bridged", msg)
    }

    fn check_mac(&mut self) -> io::Result<()> {
        let (true, Some(gw_mac)) = (self.cfg.mac_check, self.router_mac) else {
            return Ok(());
        };
        let dev = self
            .wan
            .as_ref()
            .and_then(|w| w.dev.clone())
            .unwrap_or_else(|| self.cfg.wan_port.clone());
        let wan_mac = self.sys.mac(&dev)?;
        let msg = (wan_mac != gw_mac).then(|| {
            format!(
                "{dev} has MAC {wan_mac} but the AT&T gateway's is {gw_mac}: clone {gw_mac} onto the WAN \
                 (AT&T's DHCP answers the gateway's MAC)"
            )
        });
        self.set_warning("mac-mismatch", msg)
    }

    fn periodic_checks(&mut self) -> io::Result<()> {
        self.check_ports()?;
        self.check_bridge()?;
        self.check_wan()?;
        self.check_mac()
    }

    // --- AT&T gateway power ----------------------------------------------------------------------------------------

    fn switch_power(&mut self) -> io::Result<()> {
        let up = self.wan.as_ref().is_some_and(|w| w.up);
        let Some(power) = &mut self.power else {
            return Ok(());
        };
        let before = power.state();
        let outcome = power.tick(up, Instant::now());
        self.status_dirty |= power.state() != before;
        match outcome {
            None => Ok(()),
            Some(Outcome::Switched(p)) => {
                info!("the AT&T gateway is {}", p.as_str());
                self.set_warning("router-power", None)
            }
            Some(Outcome::Failed(why)) => self.set_warning(
                "router-power",
                Some(format!("switching the AT&T gateway's power: {why}")),
            ),
        }
    }

    // --- Status ----------------------------------------------------------------------------------------------------

    fn write_status(&mut self) -> io::Result<()> {
        if !self.status_dirty {
            return Ok(());
        }
        self.status_dirty = false;
        let up = self.wan.as_ref().is_some_and(|w| w.up);
        let status_line = format!(
            "STATUS=WAN {}{}",
            if up {
                format!(
                    "up on {}",
                    self.wan.as_ref().and_then(|w| w.dev.as_deref()).unwrap_or("?")
                )
            } else {
                "down".into()
            },
            if self.warnings.is_empty() {
                String::new()
            } else {
                format!(", {} warning(s)", self.warnings.len())
            }
        );
        self.notifier.notify(&status_line);
        let Some(path) = &self.cfg.status_file else {
            return Ok(());
        };
        let empty = WanState::default();
        let status = Status {
            version: env!("CARGO_PKG_VERSION"),
            pid: std::process::id(),
            started: self.started,
            wan_port: &self.cfg.wan_port,
            router_port: &self.cfg.router_port,
            wan: WanStatus {
                state: self.wan.as_ref().unwrap_or(&empty),
                checked: self.wan_checked,
            },
            router_mac: self.router_mac.map(|m| m.to_string()),
            router_power: self.power.as_ref().and_then(|p| p.state()).map(|p| p.as_str()),
            last_relay: self.last_relay.as_ref(),
            last_success: self.last_success,
            warnings: self.warnings.values().collect(),
            counters: &self.counters,
        };
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".status.{}", std::process::id()));
        let mut text = serde_json::to_string_pretty(&status).map_err(io::Error::other)?;
        text.push('\n');
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)
    }

    // --- Relay -----------------------------------------------------------------------------------------------------

    fn tx_tag(&self, how: TxVlan, rx_tag: Option<(u16, u8)>) -> Option<(u16, u8)> {
        match how {
            TxVlan::None => None,
            TxVlan::Keep => rx_tag,
            TxVlan::Id(id) => Some((id, self.cfg.tx_pcp)),
        }
    }

    fn on_frame(&mut self, from: From) -> io::Result<()> {
        let (port_in, name_in, name_out) = match from {
            From::Wan => (&self.wan_port, self.cfg.wan_port.clone(), self.cfg.router_port.clone()),
            From::Router => (
                &self.router_port,
                self.cfg.router_port.clone(),
                self.cfg.wan_port.clone(),
            ),
        };
        let rx = match port_in.recv() {
            Ok(Some(rx)) => rx,
            Ok(None) => return Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::ENETDOWN) => return self.check_ports(),
            Err(e) => return Err(e),
        };
        if self.cfg.hexdump {
            let hex: String = rx.frame.iter().map(|b| format!("{b:02x}")).collect();
            info!("{name_in}: {} bytes: {hex}", rx.frame.len());
        }
        let eap = match Eapol::parse(&rx.frame) {
            Ok(e) => e,
            Err(e) => {
                warn!("{name_in}: unreadable frame ({e})");
                return Ok(());
            }
        };
        let rx_tag = eap.tag.or(rx.stripped_tag);
        if let Some((vlan, pcp)) = rx_tag {
            debug!("{name_in}: EAPOL arrived tagged VLAN {vlan} priority {pcp}");
        }
        let (filter, flag) = match from {
            From::Wan => (self.cfg.wan_rx_vlan, "--wan-rx-vlan"),
            From::Router => (self.cfg.router_rx_vlan, "--router-rx-vlan"),
        };
        if !filter.accepts(rx_tag.map(|t| t.0)) {
            return self.dropped(&name_in, &eap, flag);
        }
        if from == From::Router && self.router_mac != Some(eap.src) {
            self.router_mac = Some(eap.src);
            self.status_dirty = true;
            self.check_mac()?;
        }
        let policy = self.cfg.policy;
        let mut wan_error = None;
        let decision = policy.decide(from, &eap, || match self.wan_up_for_relay() {
            Ok(up) => up,
            Err(e) => {
                wan_error = Some(e);
                false
            }
        });
        if let Some(e) = wan_error {
            return Err(e);
        }
        if let Decision::Drop(why) = decision {
            return self.dropped(&name_in, &eap, why);
        }
        let how = match from {
            From::Wan => self.cfg.router_tx_vlan,
            From::Router => self.cfg.wan_tx_vlan,
        };
        let out = with_tag(&rx.frame, self.tx_tag(how, rx_tag));
        if self.cfg.dry_run {
            info!("{name_in}: {eap} > {name_out} (dry run: not sent)");
        } else {
            let port_out = match from {
                From::Wan => &self.router_port,
                From::Router => &self.wan_port,
            };
            match send_retrying(port_out.as_ref(), &out) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::ENETDOWN) => {
                    self.dropped(&name_in, &eap, "port disabled")?;
                    return self.check_ports();
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    warn!("{name_out}: the transmit queue is full");
                    return self.dropped(&name_in, &eap, "transmit queue full");
                }
                Err(e) => return Err(e),
            }
            info!("{name_in}: {eap} > {name_out}");
        }
        match from {
            From::Wan => {
                self.counters.relayed_from_wan += 1;
                if eap.is_success() {
                    self.last_success = Some(now());
                    // The WAN may come up soon: check again at the next turn of the loop.
                    self.recheck_soon = true;
                }
            }
            From::Router => self.counters.relayed_from_router += 1,
        }
        self.last_relay = Some(LastRelay {
            at: now(),
            from: name_in,
            to: name_out,
            frame: eap.describe(),
        });
        self.status_dirty = true;
        Ok(())
    }

    fn dropped(&mut self, name_in: &str, eap: &Eapol, why: &'static str) -> io::Result<()> {
        info!("{name_in}: {eap}: dropped ({why})");
        *self.counters.dropped.entry(why).or_default() += 1;
        self.status_dirty = true;
        Ok(())
    }

    // --- Main loop -------------------------------------------------------------------------------------------------

    pub fn run(&mut self) -> io::Result<()> {
        info!(
            "eap-proxy {}: WAN port {}, AT&T gateway port {}",
            env!("CARGO_PKG_VERSION"),
            self.cfg.wan_port,
            self.cfg.router_port
        );
        if self.cfg.dry_run {
            warn!("dry run: frames are logged, never sent");
        }
        self.periodic_checks()?;
        self.switch_power()?;
        self.write_status()?;
        self.notifier.notify("READY=1");
        let mut next_check = Instant::now() + self.cfg.check_interval;
        let mut next_stats = self.cfg.stats_interval.map(|d| Instant::now() + d);
        let mut fds = [
            libc::pollfd {
                fd: self.wan_port.fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.router_port.fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        while !STOP.load(Ordering::Relaxed) {
            let mut wait = next_check.saturating_duration_since(Instant::now());
            if let Some(w) = self.notifier.watchdog_interval {
                wait = wait.min(w);
            }
            if self.port_disabled {
                wait = wait.min(DISABLED_PORT_CHECK);
            }
            if let Some(s) = next_stats {
                wait = wait.min(s.saturating_duration_since(Instant::now()));
            }
            if let Some(p) = &self.power {
                wait = wait.min(p.wait(Instant::now()));
            }
            let ms = wait.as_millis().clamp(0, i32::MAX as u128) as libc::c_int;
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            for (i, pfd) in fds.iter_mut().enumerate() {
                let revents = std::mem::take(&mut pfd.revents);
                if revents & libc::POLLERR != 0 {
                    self.check_ports()?;
                }
                if revents & (libc::POLLHUP | libc::POLLNVAL) != 0 {
                    return Err(io::Error::other(format!("poll event {revents:#x} on fd {}", pfd.fd)));
                }
                if revents & libc::POLLIN != 0 {
                    self.on_frame(if i == 0 { From::Wan } else { From::Router })?;
                }
            }
            if self.port_disabled {
                self.check_ports()?;
            }
            if self.recheck_soon || Instant::now() >= next_check {
                self.recheck_soon = false;
                trace!("periodic checks");
                self.periodic_checks()?;
                next_check = Instant::now() + self.cfg.check_interval;
            }
            if let (Some(at), Some(every)) = (next_stats, self.cfg.stats_interval)
                && Instant::now() >= at
            {
                let c = &self.counters;
                info!(
                    "stats: relayed {} from {}, {} from {}, dropped {:?}",
                    c.relayed_from_wan, self.cfg.wan_port, c.relayed_from_router, self.cfg.router_port, c.dropped
                );
                next_stats = Some(Instant::now() + every);
            }
            self.switch_power()?;
            self.write_status()?;
            self.notifier.watchdog();
        }
        self.notifier.notify("STOPPING=1");
        info!("exiting");
        Ok(())
    }
}

impl Detect {
    fn forced_description(&self) -> &'static str {
        match self.forced {
            crate::wan::ForcedState::Up => "forced by --wan-state up",
            _ => "no ping",
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::os::fd::RawFd;

    use super::*;
    use crate::sys::Received;

    /// Fails its first `failures` sends with `errno`.
    struct FlakyPort {
        errno: i32,
        failures: u32,
        tries: Cell<u32>,
    }

    impl PacketPort for FlakyPort {
        fn fd(&self) -> RawFd {
            -1
        }
        fn recv(&self) -> io::Result<Option<Received>> {
            Ok(None)
        }
        fn send(&self, _: &[u8]) -> io::Result<()> {
            self.tries.set(self.tries.get() + 1);
            if self.tries.get() <= self.failures {
                return Err(io::Error::from_raw_os_error(self.errno));
            }
            Ok(())
        }
        fn is_enabled(&self) -> io::Result<bool> {
            Ok(true)
        }
    }

    fn flaky(errno: i32, failures: u32) -> FlakyPort {
        FlakyPort {
            errno,
            failures,
            tries: Cell::new(0),
        }
    }

    #[test]
    fn a_full_transmit_queue_is_retried() {
        let port = flaky(libc::ENOBUFS, 3);
        assert!(send_retrying(&port, b"x").is_ok());
        assert_eq!(port.tries.get(), 4);
    }

    #[test]
    fn retries_end_and_other_errors_are_not_retried() {
        let port = flaky(libc::ENOBUFS, u32::MAX);
        let err = send_retrying(&port, b"x").unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOBUFS));
        assert_eq!(port.tries.get(), SEND_TRIES);

        let port = flaky(libc::ENETDOWN, 1);
        assert!(send_retrying(&port, b"x").is_err());
        assert_eq!(port.tries.get(), 1);
    }
}
