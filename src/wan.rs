//! Is the WAN up? Found from the host's routes, not configured: the default route (in any routing table, as UniFi
//! keeps them per WAN) whose interface is the WAN port or one stacked on it, such as its VLAN. Up means that interface
//! has an IPv4 address and something answers a ping.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::sys::{Route, System};

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum ForcedState {
    /// Detect it.
    Auto,
    /// Always treat the WAN as up.
    Up,
    /// Always treat the WAN as down.
    Down,
}

/// A ping target: the WAN route's gateway, or a fixed address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PingTarget {
    Gateway,
    Ip(Ipv4Addr),
}

impl std::str::FromStr for PingTarget {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "gateway" {
            return Ok(Self::Gateway);
        }
        s.parse()
            .map(Self::Ip)
            .map_err(|_| format!("want \"gateway\" or an IPv4 address, not {s:?}"))
    }
}

/// `dev` and every interface stacked on it, transitively (a VLAN, a macvlan on that VLAN, ...).
pub fn wan_devices(sys: &dyn System, dev: &str) -> io::Result<Vec<String>> {
    let mut out = vec![dev.to_string()];
    let mut at = 0;
    while at < out.len() {
        for upper in sys.stacked_on(&out[at].clone())? {
            if !out.contains(&upper) {
                out.push(upper);
            }
        }
        at += 1;
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct Detect {
    pub forced: ForcedState,
    pub wan_port: String,
    /// Use this interface instead of finding the WAN from routes on `wan_port`.
    pub wan_iface: Option<String>,
    /// What to ping; any answer means up.
    pub ping: Vec<PingTarget>,
    pub no_ping: bool,
    /// Send pings out the WAN interface from its address (SO_BINDTODEVICE), so another WAN can't answer for it.
    pub ping_bind: bool,
    pub ping_timeout: Duration,
    pub ping_attempts: u32,
    /// Only consider routes in this table.
    pub table: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct WanState {
    pub up: bool,
    pub dev: Option<String>,
    pub address: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub table: Option<u32>,
    /// Why it's down; `None` when up.
    #[serde(skip)]
    pub reason: Option<String>,
    /// Set when no default route was found, for the configuration warning.
    #[serde(skip)]
    pub no_route: bool,
}

/// The lowest-metric default route on one of `devices`.
pub fn pick_route<'a>(routes: &'a [Route], devices: &[String], table: Option<u32>) -> Option<&'a Route> {
    routes
        .iter()
        .filter(|r| devices.contains(&r.dev) && table.is_none_or(|t| t == r.table))
        .min_by_key(|r| r.metric)
}

pub fn detect(sys: &dyn System, d: &Detect) -> io::Result<WanState> {
    match d.forced {
        ForcedState::Up => {
            return Ok(WanState {
                up: true,
                ..Default::default()
            });
        }
        ForcedState::Down => {
            return Ok(WanState {
                reason: Some("forced down (--wan-state down)".into()),
                ..Default::default()
            });
        }
        ForcedState::Auto => {}
    }
    let devices = match &d.wan_iface {
        Some(iface) => vec![iface.clone()],
        None => wan_devices(sys, &d.wan_port)?,
    };
    let routes = sys.default_routes()?;
    let Some(route) = pick_route(&routes, &devices, d.table) else {
        let on = d
            .wan_iface
            .clone()
            .unwrap_or_else(|| format!("{} or a VLAN on it", d.wan_port));
        return Ok(WanState {
            reason: Some(format!("no default route on {on}")),
            no_route: true,
            ..Default::default()
        });
    };
    let mut state = WanState {
        dev: Some(route.dev.clone()),
        gateway: Some(route.gateway),
        table: Some(route.table),
        address: sys.ipv4_addr(&route.dev)?,
        ..Default::default()
    };
    if state.address.is_none() {
        state.reason = Some(format!("{} has no IPv4 address", route.dev));
        return Ok(state);
    }
    if d.no_ping {
        state.up = true;
        return Ok(state);
    }
    let mut targets: Vec<Ipv4Addr> = Vec::new();
    for t in &d.ping {
        let ip = match t {
            PingTarget::Gateway => route.gateway,
            PingTarget::Ip(ip) => *ip,
        };
        if !targets.contains(&ip) {
            targets.push(ip);
        }
    }
    let bind = d
        .ping_bind
        .then(|| (route.dev.as_str(), state.address.unwrap_or(Ipv4Addr::UNSPECIFIED)));
    let mut errors = Vec::new();
    for _ in 0..d.ping_attempts.max(1) {
        for &ip in &targets {
            match sys.ping(ip, d.ping_timeout, bind) {
                Ok(true) => {
                    state.up = true;
                    return Ok(state);
                }
                Ok(false) => {}
                Err(e) => errors.push(format!("can't ping {ip}: {e}")),
            }
        }
    }
    let list: Vec<String> = targets.iter().map(ToString::to_string).collect();
    state.reason = Some(match errors.first() {
        Some(e) => e.clone(),
        None if targets.len() == 1 => format!("{} doesn't answer a ping", list[0]),
        None => format!("none of {} answers a ping", list.join(", ")),
    });
    Ok(state)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::frame::Mac;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// A fake host: routes, addresses, and which addresses answer pings.
    #[derive(Default)]
    pub struct FakeSystem {
        pub routes: Vec<Route>,
        pub addrs: HashMap<String, Ipv4Addr>,
        pub stacked: Vec<String>,
        pub answers: Vec<Ipv4Addr>,
        pub masters: HashMap<String, String>,
        pub macs: HashMap<String, Mac>,
        pub pinged: RefCell<Vec<Ipv4Addr>>,
    }

    impl System for FakeSystem {
        fn interface_exists(&self, _: &str) -> bool {
            true
        }
        fn default_routes(&self) -> io::Result<Vec<Route>> {
            Ok(self.routes.clone())
        }
        fn ipv4_addr(&self, dev: &str) -> io::Result<Option<Ipv4Addr>> {
            Ok(self.addrs.get(dev).copied())
        }
        fn mac(&self, dev: &str) -> io::Result<Mac> {
            Ok(self.macs.get(dev).copied().unwrap_or_default())
        }
        fn master_of(&self, dev: &str) -> io::Result<Option<String>> {
            Ok(self.masters.get(dev).cloned())
        }
        fn stacked_on(&self, dev: &str) -> io::Result<Vec<String>> {
            Ok(self
                .stacked
                .iter()
                .filter(|s| s.starts_with(&format!("{dev}.")))
                .cloned()
                .collect())
        }
        fn ping(&self, ip: Ipv4Addr, _: Duration, _: Option<(&str, Ipv4Addr)>) -> io::Result<bool> {
            self.pinged.borrow_mut().push(ip);
            Ok(self.answers.contains(&ip))
        }
    }

    fn route(dev: &str, gw: [u8; 4], table: u32, metric: u32) -> Route {
        Route {
            dev: dev.into(),
            gateway: gw.into(),
            table,
            metric,
        }
    }

    /// Three WANs as on a UniFi gateway, one of them on VLAN 2, each in its own table.
    pub fn uxg() -> FakeSystem {
        FakeSystem {
            routes: vec![
                route("eth1", [192, 168, 254, 1], 178, 1),
                route("eth2.2", [203, 0, 113, 1], 201, 200),
                route("eth0", [198, 51, 100, 1], 202, 200),
            ],
            addrs: HashMap::from([("eth2.2".into(), Ipv4Addr::new(203, 0, 113, 10))]),
            stacked: vec!["eth2.2".into()],
            answers: vec![Ipv4Addr::new(203, 0, 113, 1)],
            ..Default::default()
        }
    }

    pub fn detect_opts(port: &str) -> Detect {
        Detect {
            forced: ForcedState::Auto,
            wan_port: port.into(),
            wan_iface: None,
            ping: vec![PingTarget::Gateway],
            no_ping: false,
            ping_bind: true,
            ping_timeout: Duration::from_millis(10),
            ping_attempts: 1,
            table: None,
        }
    }

    #[test]
    fn finds_the_vlan_wan_in_its_table() {
        let s = detect(&uxg(), &detect_opts("eth2")).unwrap();
        assert!(s.up);
        assert_eq!(s.dev.as_deref(), Some("eth2.2"));
        assert_eq!(s.table, Some(201));
    }

    #[test]
    fn no_route_on_the_port() {
        let mut sys = uxg();
        sys.stacked.clear();
        let s = detect(&sys, &detect_opts("eth3")).unwrap();
        assert!(!s.up && s.no_route);
        assert_eq!(s.reason.as_deref(), Some("no default route on eth3 or a VLAN on it"));
    }

    #[test]
    fn lowest_metric_wins() {
        let routes = vec![
            route("eth2", [1, 1, 1, 1], 1, 300),
            route("eth2.2", [2, 2, 2, 2], 2, 100),
        ];
        let devices = vec!["eth2".to_string(), "eth2.2".to_string()];
        assert_eq!(pick_route(&routes, &devices, None).unwrap().dev, "eth2.2");
        assert_eq!(pick_route(&routes, &devices, Some(1)).unwrap().dev, "eth2");
    }

    #[test]
    fn gateway_must_answer() {
        let mut sys = uxg();
        sys.answers.clear();
        let s = detect(&sys, &detect_opts("eth2")).unwrap();
        assert!(!s.up);
        assert_eq!(s.reason.as_deref(), Some("203.0.113.1 doesn't answer a ping"));
    }

    #[test]
    fn extra_ping_targets_and_no_ping() {
        let mut sys = uxg();
        sys.answers = vec![Ipv4Addr::new(192, 0, 2, 53)];
        let mut d = detect_opts("eth2");
        d.ping = vec![PingTarget::Gateway, PingTarget::Ip(Ipv4Addr::new(192, 0, 2, 53))];
        d.ping_attempts = 2;
        assert!(detect(&sys, &d).unwrap().up);
        sys.answers.clear();
        d.no_ping = true;
        assert!(detect(&sys, &d).unwrap().up);
    }

    #[test]
    fn ping_ip_replaces_the_gateway() {
        let mut sys = uxg();
        let mut d = detect_opts("eth2");
        d.ping = vec![PingTarget::Ip(Ipv4Addr::new(192, 0, 2, 53))];
        assert!(!detect(&sys, &d).unwrap().up);
        assert_eq!(*sys.pinged.borrow(), vec![Ipv4Addr::new(192, 0, 2, 53)]);
        sys.answers.push(Ipv4Addr::new(192, 0, 2, 53));
        assert!(detect(&sys, &d).unwrap().up);
        assert_eq!("gateway".parse::<PingTarget>().unwrap(), PingTarget::Gateway);
    }

    #[test]
    fn stacked_devices_are_found_transitively() {
        let mut sys = uxg();
        sys.stacked = vec!["eth2.2".into(), "eth2.2.mac".into()];
        assert_eq!(wan_devices(&sys, "eth2").unwrap(), vec!["eth2", "eth2.2", "eth2.2.mac"]);
    }

    #[test]
    fn forced_states() {
        let mut d = detect_opts("eth9");
        d.forced = ForcedState::Up;
        assert!(detect(&uxg(), &d).unwrap().up);
        d.forced = ForcedState::Down;
        assert!(!detect(&uxg(), &d).unwrap().up);
    }
}
