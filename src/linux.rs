//! The Linux backend: AF_PACKET sockets, rtnetlink, sysfs, and a raw ICMP socket. No subprocesses.

use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::frame::{ETH_P_PAE, Mac};
use crate::sys::{PacketPort, Received, Route, System};

const SYS_NET: &str = "/sys/class/net";

fn check(ret: libc::c_int) -> io::Result<libc::c_int> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn check_size(ret: libc::ssize_t) -> io::Result<usize> {
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret as usize)
    }
}

fn socket(domain: libc::c_int, kind: libc::c_int, protocol: libc::c_int) -> io::Result<OwnedFd> {
    let fd = check(unsafe { libc::socket(domain, kind | libc::SOCK_CLOEXEC, protocol) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn setsockopt<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, value: &T) -> io::Result<()> {
    check(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (value as *const T).cast(),
            size_of::<T>() as libc::socklen_t,
        )
    })
    .map(drop)
}

pub fn ifindex(dev: &str) -> io::Result<u32> {
    let name = CString::new(dev).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad interface name"))?;
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no such interface: {dev}"),
        )),
        n => Ok(n),
    }
}

fn ifname(index: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if p.is_null() {
        return None;
    }
    let bytes: Vec<u8> = buf.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8(bytes).ok()
}

// ---------------------------------------------------------------------------------------------------------------------
// Packet sockets

/// `struct tpacket_auxdata` from <linux/if_packet.h>.
#[repr(C)]
struct TpacketAuxdata {
    tp_status: u32,
    tp_len: u32,
    tp_snaplen: u32,
    tp_mac: u16,
    tp_net: u16,
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
}

const PACKET_AUXDATA: libc::c_int = 8;
const TP_STATUS_VLAN_VALID: u32 = 0x10;

/// A packet socket that receives only 802.1X frames on one interface.
pub struct LinuxPort {
    fd: OwnedFd,
    dev: String,
    index: u32,
}

const ETH_P_ALL: u16 = 0x0003;
const SO_ATTACH_FILTER: libc::c_int = 26;

/// `struct sock_filter` (classic BPF).
#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Accept EAPOL, untagged or with one 802.1Q tag still in the frame; drop everything else in the kernel.
const EAPOL_FILTER: [SockFilter; 7] = [
    SockFilter {
        code: 0x28,
        jt: 0,
        jf: 0,
        k: 12,
    }, // ldh [12]
    SockFilter {
        code: 0x15,
        jt: 3,
        jf: 0,
        k: 0x888E,
    }, // jeq #0x888e, accept
    SockFilter {
        code: 0x15,
        jt: 0,
        jf: 3,
        k: 0x8100,
    }, // jeq #0x8100, else drop
    SockFilter {
        code: 0x28,
        jt: 0,
        jf: 0,
        k: 16,
    }, // ldh [16]
    SockFilter {
        code: 0x15,
        jt: 0,
        jf: 1,
        k: 0x888E,
    }, // jeq #0x888e, else drop
    SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x0004_0000,
    }, // ret #262144 (accept)
    SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0,
    }, // ret #0 (drop)
];

impl LinuxPort {
    /// Open a socket that gets only EAPOL on `dev`. Join `group` (the EAPOL group address) or go promiscuous, and ask
    /// for stripped VLAN tags through PACKET_AUXDATA.
    ///
    /// By default it binds to EtherType 0x888E, so the kernel delivers nothing else and WAN traffic costs nothing. But
    /// the kernel clears a VLAN 0 tag (and an unmatched VLAN's) before protocol-bound sockets see the frame, so with
    /// `vlan_aware` it binds to all traffic instead, with a BPF filter that passes only EAPOL: the tag is still
    /// reported, at the cost of running the filter on every frame on the port.
    pub fn open(dev: &str, group: Mac, promiscuous: bool, vlan_aware: bool) -> io::Result<Self> {
        let proto = if vlan_aware {
            ETH_P_ALL.to_be()
        } else {
            ETH_P_PAE.to_be()
        };
        // Protocol 0 receives nothing until bind, so no frame slips past the filter.
        let fd = socket(libc::AF_PACKET, libc::SOCK_RAW, 0)?;
        if vlan_aware {
            let prog = SockFprog {
                len: EAPOL_FILTER.len() as u16,
                filter: EAPOL_FILTER.as_ptr(),
            };
            setsockopt(&fd, libc::SOL_SOCKET, SO_ATTACH_FILTER, &prog)?;
        }
        let index = ifindex(dev)?;
        let mut addr: libc::sockaddr_ll = unsafe { zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = proto;
        addr.sll_ifindex = index as libc::c_int;
        check(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&addr as *const libc::sockaddr_ll).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        })?;
        let mut mreq: libc::packet_mreq = unsafe { zeroed() };
        mreq.mr_ifindex = index as libc::c_int;
        if promiscuous {
            mreq.mr_type = libc::PACKET_MR_PROMISC as u16;
        } else {
            mreq.mr_type = libc::PACKET_MR_MULTICAST as u16;
            mreq.mr_alen = 6;
            mreq.mr_address[..6].copy_from_slice(&group.0);
        }
        setsockopt(&fd, libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &mreq)?;
        setsockopt(&fd, libc::SOL_PACKET, PACKET_AUXDATA, &(1 as libc::c_int))?;
        Ok(Self {
            fd,
            dev: dev.to_owned(),
            index,
        })
    }
}

impl PacketPort for LinuxPort {
    fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    fn recv(&self) -> io::Result<Option<Received>> {
        let mut buf = vec![0u8; 4096];
        let mut addr: libc::sockaddr_ll = unsafe { zeroed() };
        // u64 for alignment; 64 bytes fits one tpacket_auxdata cmsg.
        let mut control = [0u64; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = (&mut addr as *mut libc::sockaddr_ll).cast();
        msg.msg_namelen = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = size_of::<[u64; 8]>() as _;
        let n = check_size(unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, 0) })?;
        if addr.sll_pkttype == libc::PACKET_OUTGOING {
            return Ok(None);
        }
        buf.truncate(n);
        let mut stripped_tag = None;
        let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
        while !cmsg.is_null() {
            let hdr = unsafe { &*cmsg };
            if hdr.cmsg_level == libc::SOL_PACKET && hdr.cmsg_type == PACKET_AUXDATA {
                let aux: TpacketAuxdata = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast()) };
                if aux.tp_status & TP_STATUS_VLAN_VALID != 0 {
                    stripped_tag = Some((aux.tp_vlan_tci & 0x0FFF, (aux.tp_vlan_tci >> 13) as u8));
                }
            }
            cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
        }
        Ok(Some(Received {
            frame: buf,
            stripped_tag,
        }))
    }

    fn send(&self, frame: &[u8]) -> io::Result<()> {
        let n = check_size(unsafe { libc::send(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) })?;
        if n != frame.len() {
            return Err(io::Error::other(format!("sent {n} of {} bytes", frame.len())));
        }
        Ok(())
    }

    /// Disabling an interface (`ip link set DEV down`) sets ENETDOWN on its packet sockets. The kernel attaches them
    /// again when it's enabled, so the socket stays good; only removing the interface detaches it for good.
    fn is_enabled(&self) -> io::Result<bool> {
        let mut err: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        check(unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut err as *mut libc::c_int).cast(),
                &mut len,
            )
        })?;
        if err != 0 && err != libc::ENETDOWN {
            return Err(io::Error::from_raw_os_error(err));
        }
        if ifindex(&self.dev)? != self.index {
            return Err(io::Error::other(format!("{} was removed and created again", self.dev)));
        }
        let text = fs::read_to_string(Path::new(SYS_NET).join(&self.dev).join("flags"))?;
        let flags = u32::from_str_radix(text.trim().trim_start_matches("0x"), 16)
            .map_err(|e| io::Error::other(format!("{}: bad interface flags {text:?}: {e}", self.dev)))?;
        Ok(flags & libc::IFF_UP as u32 != 0)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// rtnetlink (only what we need: dump IPv4 routes and addresses)

const NETLINK_ROUTE: libc::c_int = 0;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_TABLE: u16 = 15;
const RTN_UNICAST: u8 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const NLMSG_HDRLEN: usize = 16;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn ne32(b: &[u8]) -> u32 {
    u32::from_ne_bytes([b[0], b[1], b[2], b[3]])
}

/// Send one dump request (header plus `body`) and return the payload of each reply message of type `want`.
fn netlink_dump(kind: u16, body: &[u8], want: u16) -> io::Result<Vec<Vec<u8>>> {
    let fd = socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_ROUTE)?;
    let len = NLMSG_HDRLEN + body.len();
    let mut req = Vec::with_capacity(len);
    req.extend_from_slice(&(len as u32).to_ne_bytes());
    req.extend_from_slice(&kind.to_ne_bytes());
    req.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req.extend_from_slice(&1u32.to_ne_bytes()); // seq
    req.extend_from_slice(&0u32.to_ne_bytes()); // pid: the kernel fills it in
    req.extend_from_slice(body);
    let mut kernel: libc::sockaddr_nl = unsafe { zeroed() };
    kernel.nl_family = libc::AF_NETLINK as u16;
    check_size(unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr().cast(),
            req.len(),
            0,
            (&kernel as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    })?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = check_size(unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) })?;
        let mut at = 0;
        while at + NLMSG_HDRLEN <= n {
            let msg_len = ne32(&buf[at..]) as usize;
            let msg_type = u16::from_ne_bytes([buf[at + 4], buf[at + 5]]);
            if msg_len < NLMSG_HDRLEN || at + msg_len > n {
                return Err(io::Error::other("malformed netlink reply"));
            }
            match msg_type {
                NLMSG_DONE => return Ok(out),
                NLMSG_ERROR => {
                    let errno = i32::from_ne_bytes(buf[at + 16..at + 20].try_into().unwrap());
                    if errno != 0 {
                        return Err(io::Error::from_raw_os_error(-errno));
                    }
                }
                t if t == want => out.push(buf[at + NLMSG_HDRLEN..at + msg_len].to_vec()),
                _ => {}
            }
            at += align4(msg_len);
        }
    }
}

/// The attributes after a fixed-size header, as (type, payload).
fn attrs(payload: &[u8], header: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = align4(header);
    while at + 4 <= payload.len() {
        let len = u16::from_ne_bytes([payload[at], payload[at + 1]]) as usize;
        let kind = u16::from_ne_bytes([payload[at + 2], payload[at + 3]]) & 0x3FFF;
        if len < 4 || at + len > payload.len() {
            break;
        }
        out.push((kind, &payload[at + 4..at + len]));
        at += align4(len);
    }
    out
}

fn dump_default_routes() -> io::Result<Vec<Route>> {
    // struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type, flags (u32).
    let mut rtmsg = [0u8; 12];
    rtmsg[0] = libc::AF_INET as u8;
    let mut routes = Vec::new();
    for msg in netlink_dump(RTM_GETROUTE, &rtmsg, RTM_NEWROUTE)? {
        if msg.len() < 12 || msg[1] != 0 || msg[7] != RTN_UNICAST {
            continue; // not a default route, or a blackhole/unreachable/local one
        }
        let mut table = u32::from(msg[4]);
        let (mut oif, mut gateway, mut metric) = (None, None, 0);
        for (kind, data) in attrs(&msg, 12) {
            match kind {
                RTA_TABLE if data.len() >= 4 => table = ne32(data),
                RTA_OIF if data.len() >= 4 => oif = Some(ne32(data)),
                RTA_GATEWAY if data.len() >= 4 => gateway = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
                RTA_PRIORITY if data.len() >= 4 => metric = ne32(data),
                RTA_DST => {}
                _ => {}
            }
        }
        if let (Some(oif), Some(gateway)) = (oif, gateway)
            && let Some(dev) = ifname(oif)
        {
            routes.push(Route {
                dev,
                gateway,
                table,
                metric,
            });
        }
    }
    Ok(routes)
}

fn dump_ipv4_addr(index: u32) -> io::Result<Option<Ipv4Addr>> {
    // struct ifaddrmsg: family, prefixlen, flags, scope, index (u32).
    let mut ifaddrmsg = [0u8; 8];
    ifaddrmsg[0] = libc::AF_INET as u8;
    for msg in netlink_dump(RTM_GETADDR, &ifaddrmsg, RTM_NEWADDR)? {
        if msg.len() < 8 || ne32(&msg[4..8]) != index {
            continue;
        }
        let mut found = None;
        for (kind, data) in attrs(&msg, 8) {
            if data.len() >= 4 && (kind == IFA_LOCAL || (kind == IFA_ADDRESS && found.is_none())) {
                found = Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
            }
        }
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

// ---------------------------------------------------------------------------------------------------------------------
// Ping

/// RFC 1071 checksum.
pub fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

const SOL_RAW: libc::c_int = 255;
const ICMP_FILTER: libc::c_int = 1;

/// A raw ICMP socket that only echo replies (type 0) reach.
pub fn open_icmp() -> io::Result<OwnedFd> {
    let fd = socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP)?;
    setsockopt(&fd, SOL_RAW, ICMP_FILTER, &!1u32)?;
    Ok(fd)
}

fn ping(ip: Ipv4Addr, timeout: Duration, bind: Option<(&str, Ipv4Addr)>) -> io::Result<bool> {
    let fd = open_icmp()?;
    if let Some((dev, from)) = bind {
        let name = CString::new(dev).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad interface name"))?;
        check(unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.as_bytes_with_nul().len() as libc::socklen_t,
            )
        })?;
        let mut local: libc::sockaddr_in = unsafe { zeroed() };
        local.sin_family = libc::AF_INET as libc::sa_family_t;
        local.sin_addr.s_addr = u32::from_ne_bytes(from.octets());
        check(unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&local as *const libc::sockaddr_in).cast(),
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        })?;
    }
    let id = (std::process::id() & 0xFFFF) as u16;
    let seq = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos()
        & 0xFFFF) as u16;
    let mut echo = [8u8, 0, 0, 0, 0, 0, 0, 0];
    echo[4..6].copy_from_slice(&id.to_be_bytes());
    echo[6..8].copy_from_slice(&seq.to_be_bytes());
    let sum = ip_checksum(&echo);
    echo[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut to: libc::sockaddr_in = unsafe { zeroed() };
    to.sin_family = libc::AF_INET as libc::sa_family_t;
    to.sin_addr.s_addr = u32::from_ne_bytes(ip.octets());
    check_size(unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            echo.as_ptr().cast(),
            echo.len(),
            0,
            (&to as *const libc::sockaddr_in).cast(),
            size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    })?;
    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, left.as_millis().max(1) as libc::c_int) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if ready == 0 {
            return Ok(false);
        }
        let mut from: libc::sockaddr_in = unsafe { zeroed() };
        let mut from_len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let n = check_size(unsafe {
            libc::recvfrom(
                fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                (&mut from as *mut libc::sockaddr_in).cast(),
                &mut from_len,
            )
        })?;
        if from.sin_addr.s_addr != to.sin_addr.s_addr || n < 20 || buf[0] >> 4 != 4 {
            continue;
        }
        let ihl = usize::from(buf[0] & 0x0F) * 4;
        if ihl < 20 || n < ihl + 8 {
            continue;
        }
        let icmp = &buf[ihl..ihl + 8];
        if icmp[0] == 0 && icmp[4..6] == id.to_be_bytes() && icmp[6..8] == seq.to_be_bytes() {
            return Ok(true);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The System implementation

pub struct Linux;

fn sys_net(dev: &str) -> PathBuf {
    Path::new(SYS_NET).join(dev)
}

impl System for Linux {
    fn interface_exists(&self, dev: &str) -> bool {
        ifindex(dev).is_ok()
    }

    fn default_routes(&self) -> io::Result<Vec<Route>> {
        dump_default_routes()
    }

    fn ipv4_addr(&self, dev: &str) -> io::Result<Option<Ipv4Addr>> {
        dump_ipv4_addr(ifindex(dev)?)
    }

    fn mac(&self, dev: &str) -> io::Result<Mac> {
        let text = fs::read_to_string(sys_net(dev).join("address"))?;
        text.trim().parse().map_err(io::Error::other)
    }

    fn master_of(&self, dev: &str) -> io::Result<Option<String>> {
        match fs::read_link(sys_net(dev).join("master")) {
            Ok(target) => Ok(target.file_name().map(|n| n.to_string_lossy().into_owned())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn stacked_on(&self, dev: &str) -> io::Result<Vec<String>> {
        let marker = format!("lower_{dev}");
        let mut out = Vec::new();
        for entry in fs::read_dir(SYS_NET)? {
            let entry = entry?;
            if entry.path().join(&marker).exists() {
                out.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        Ok(out)
    }

    fn ping(&self, ip: Ipv4Addr, timeout: Duration, bind: Option<(&str, Ipv4Addr)>) -> io::Result<bool> {
        ping(ip, timeout, bind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_even_and_odd() {
        // An echo request with id 0x1234, seq 1: checksum makes the sum of words 0xFFFF.
        let mut echo = [8u8, 0, 0, 0, 0x12, 0x34, 0, 1];
        let sum = ip_checksum(&echo);
        echo[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(ip_checksum(&echo), 0);
        assert_eq!(ip_checksum(&[0xFF]), !0xFF00u16);
    }

    #[test]
    fn parses_attributes() {
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(&8u16.to_ne_bytes());
        msg.extend_from_slice(&RTA_TABLE.to_ne_bytes());
        msg.extend_from_slice(&201u32.to_ne_bytes());
        let a = attrs(&msg, 12);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, RTA_TABLE);
        assert_eq!(ne32(a[0].1), 201);
    }
}
