//! The seam between the proxy and the operating system.
//!
//! The proxy only talks to these traits. `crate::linux` is the one real backend (packet sockets, rtnetlink, sysfs);
//! a FreeBSD backend (BPF or netgraph, for pfSense and OPNsense) would implement the same two traits.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::time::Duration;

use crate::frame::Mac;

/// A frame read from a port, with the VLAN tag the NIC stripped from it, if any (VLAN ID, priority).
pub struct Received {
    pub frame: Vec<u8>,
    pub stripped_tag: Option<(u16, u8)>,
}

/// One port's EAPOL traffic.
pub trait PacketPort {
    /// For poll(2).
    fn fd(&self) -> RawFd;
    /// The next frame; `None` for a frame this host sent itself.
    fn recv(&self) -> io::Result<Option<Received>>;
    fn send(&self, frame: &[u8]) -> io::Result<()>;
    /// Clear any pending "network is down" error and say whether the interface is enabled. `Err` when the port can't
    /// recover: the interface was removed (even if one with the same name has replaced it), or another socket error.
    fn is_enabled(&self) -> io::Result<bool>;
}

/// An IPv4 default route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub dev: String,
    pub gateway: Ipv4Addr,
    pub table: u32,
    pub metric: u32,
}

/// What the proxy needs to know about the host's network.
pub trait System {
    fn interface_exists(&self, dev: &str) -> bool;
    /// Every IPv4 unicast default route with a gateway, in every routing table.
    fn default_routes(&self) -> io::Result<Vec<Route>>;
    /// The interface's first IPv4 address.
    fn ipv4_addr(&self, dev: &str) -> io::Result<Option<Ipv4Addr>>;
    fn mac(&self, dev: &str) -> io::Result<Mac>;
    /// The bridge (or bond, or other master) `dev` is enslaved to.
    fn master_of(&self, dev: &str) -> io::Result<Option<String>>;
    /// Interfaces stacked directly on `dev`, such as its VLANs.
    fn stacked_on(&self, dev: &str) -> io::Result<Vec<String>>;
    /// Whether `ip` answers an ICMP echo within `timeout`. With `bind`, send from that interface and address.
    fn ping(&self, ip: Ipv4Addr, timeout: Duration, bind: Option<(&str, Ipv4Addr)>) -> io::Result<bool>;
}
