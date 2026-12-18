//! EAPOL frames: parsing, description, and 802.1Q tagging.
//!
//! A frame as a packet socket hands it over: destination and source MAC, an optional 802.1Q tag, EtherType 0x888E,
//! then the EAPOL header (version, packet type, body length) and the body. See IEEE 802.1X-2020 clause 11.

use std::fmt;

pub const ETH_P_PAE: u16 = 0x888E;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const EAPOL_GROUP: Mac = Mac([0x01, 0x80, 0xC2, 0x00, 0x00, 0x03]);

/// A MAC address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Mac(pub [u8; 6]);

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl std::str::FromStr for Mac {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(format!("not a MAC address: {s:?} (want aa:bb:cc:dd:ee:ff)"));
        }
        let mut mac = [0u8; 6];
        for (byte, part) in mac.iter_mut().zip(parts) {
            *byte = u8::from_str_radix(part, 16).map_err(|_| format!("not a MAC address: {s:?}"))?;
        }
        Ok(Mac(mac))
    }
}

/// EAPOL packet types (IEEE 802.1X-2020 table 11-3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PacketType {
    Eap,
    Start,
    Logoff,
    Key,
    Other(u8),
}

impl From<u8> for PacketType {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::Eap,
            1 => Self::Start,
            2 => Self::Logoff,
            3 => Self::Key,
            n => Self::Other(n),
        }
    }
}

/// EAP codes (RFC 3748 section 4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EapCode {
    Request,
    Response,
    Success,
    Failure,
    Other(u8),
}

impl From<u8> for EapCode {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Request,
            2 => Self::Response,
            3 => Self::Success,
            4 => Self::Failure,
            n => Self::Other(n),
        }
    }
}

/// The parts of an EAPOL frame that matter for relaying and logging.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Eapol {
    pub dst: Mac,
    pub src: Mac,
    /// The 802.1Q tag in the frame itself, if any (VLAN ID, priority).
    pub tag: Option<(u16, u8)>,
    pub version: u8,
    pub kind: PacketType,
    /// For EAP packets: the code and identifier.
    pub eap: Option<(EapCode, u8)>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    TooShort(usize),
    NotEapol(u16),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "{n} bytes is too short for EAPOL"),
            Self::NotEapol(t) => write!(f, "not an 802.1X frame: ethertype 0x{t:04x}"),
        }
    }
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

impl Eapol {
    pub fn parse(buf: &[u8]) -> Result<Self, ParseError> {
        if buf.len() < 18 {
            return Err(ParseError::TooShort(buf.len()));
        }
        let mut dst = [0; 6];
        let mut src = [0; 6];
        dst.copy_from_slice(&buf[0..6]);
        src.copy_from_slice(&buf[6..12]);
        let (tag, at) = if be16(buf, 12) == ETH_P_8021Q {
            if buf.len() < 22 {
                return Err(ParseError::TooShort(buf.len()));
            }
            let tci = be16(buf, 14);
            (Some((tci & 0x0FFF, (tci >> 13) as u8)), 16)
        } else {
            (None, 12)
        };
        let ethertype = be16(buf, at);
        if ethertype != ETH_P_PAE {
            return Err(ParseError::NotEapol(ethertype));
        }
        let body = at + 2;
        let version = buf[body];
        let kind = PacketType::from(buf[body + 1]);
        let eap = match kind {
            PacketType::Eap if buf.len() >= body + 6 => Some((EapCode::from(buf[body + 4]), buf[body + 5])),
            _ => None,
        };
        Ok(Self {
            dst: Mac(dst),
            src: Mac(src),
            tag,
            version,
            kind,
            eap,
        })
    }

    pub fn is_logoff(&self) -> bool {
        self.kind == PacketType::Logoff
    }

    pub fn is_success(&self) -> bool {
        matches!(self.eap, Some((EapCode::Success, _)))
    }

    pub fn is_response(&self) -> bool {
        matches!(self.eap, Some((EapCode::Response, _)))
    }

    /// "EAP packet Success id 7", "EAPOL start", and so on (the Python version's wording).
    pub fn describe(&self) -> String {
        let mut text = match self.kind {
            PacketType::Eap => "EAP packet".to_string(),
            PacketType::Start => "EAPOL start".to_string(),
            PacketType::Logoff => "EAPOL logoff".to_string(),
            PacketType::Key => "EAPOL key".to_string(),
            PacketType::Other(n) => format!("type {n}"),
        };
        if let Some((code, id)) = self.eap {
            let code = match code {
                EapCode::Request => "Request".to_string(),
                EapCode::Response => "Response".to_string(),
                EapCode::Success => "Success".to_string(),
                EapCode::Failure => "Failure".to_string(),
                EapCode::Other(n) => format!("code {n}"),
            };
            text.push_str(&format!(" {code} id {id}"));
        }
        text
    }
}

impl fmt::Display for Eapol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} > {}, {}", self.src, self.dst, self.describe())
    }
}

/// How to tag frames on the way out.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TxVlan {
    /// Send untagged (strip any tag in the frame).
    None,
    /// Send with the tag the frame arrived with (in the frame or reported by the NIC), or untagged if it had none.
    Keep,
    /// Send with this VLAN ID (0 = priority-tagged).
    Id(u16),
}

impl std::str::FromStr for TxVlan {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "keep" => Ok(Self::Keep),
            _ => match s.parse::<u16>() {
                Ok(id) if id < 4095 => Ok(Self::Id(id)),
                _ => Err(format!("want none, keep, or a VLAN ID 0-4094, not {s:?}")),
            },
        }
    }
}

/// Return `frame` with its 802.1Q tag removed, if it has one.
pub fn untagged(frame: &[u8]) -> Vec<u8> {
    if frame.len() >= 16 && be16(frame, 12) == ETH_P_8021Q {
        let mut out = Vec::with_capacity(frame.len() - 4);
        out.extend_from_slice(&frame[..12]);
        out.extend_from_slice(&frame[16..]);
        out
    } else {
        frame.to_vec()
    }
}

/// Return `frame` (untagged or tagged) carrying exactly the tag `vlan`/`pcp`, or none.
pub fn with_tag(frame: &[u8], tag: Option<(u16, u8)>) -> Vec<u8> {
    let base = untagged(frame);
    let Some((vlan, pcp)) = tag else { return base };
    let tci = (u16::from(pcp & 0x7) << 13) | (vlan & 0x0FFF);
    let mut out = Vec::with_capacity(base.len() + 4);
    out.extend_from_slice(&base[..12]);
    out.extend_from_slice(&ETH_P_8021Q.to_be_bytes());
    out.extend_from_slice(&tci.to_be_bytes());
    out.extend_from_slice(&base[12..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTR: [u8; 6] = [2, 0x11, 0x11, 0x11, 0x11, 0x11];
    const NID: [u8; 6] = [2, 0x22, 0x22, 0x22, 0x22, 0x22];

    fn eapol(src: [u8; 6], dst: [u8; 6], ptype: u8, body: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ETH_P_PAE.to_be_bytes());
        f.extend_from_slice(&[2, ptype]);
        f.extend_from_slice(&(body.len() as u16).to_be_bytes());
        f.extend_from_slice(body);
        f.resize(60, 0);
        f
    }

    #[test]
    fn parses_success() {
        let f = eapol(NID, RTR, 0, &[3, 7, 0, 4]);
        let e = Eapol::parse(&f).unwrap();
        assert!(e.is_success());
        assert_eq!(e.describe(), "EAP packet Success id 7");
        assert_eq!(
            e.to_string(),
            "02:22:22:22:22:22 > 02:11:11:11:11:11, EAP packet Success id 7"
        );
    }

    #[test]
    fn parses_start_and_logoff() {
        assert_eq!(
            Eapol::parse(&eapol(RTR, EAPOL_GROUP.0, 1, &[])).unwrap().describe(),
            "EAPOL start"
        );
        assert!(Eapol::parse(&eapol(RTR, EAPOL_GROUP.0, 2, &[])).unwrap().is_logoff());
    }

    #[test]
    fn rejects_other_ethertypes() {
        let mut f = eapol(RTR, NID, 1, &[]);
        f[12] = 0x08;
        f[13] = 0x00;
        assert_eq!(Eapol::parse(&f), Err(ParseError::NotEapol(0x0800)));
        assert_eq!(Eapol::parse(&f[..10]), Err(ParseError::TooShort(10)));
    }

    #[test]
    fn tags_and_untags() {
        let f = eapol(RTR, EAPOL_GROUP.0, 1, &[]);
        let tagged = with_tag(&f, Some((0, 3)));
        assert_eq!(tagged.len(), f.len() + 4);
        let e = Eapol::parse(&tagged).unwrap();
        assert_eq!(e.tag, Some((0, 3)));
        assert_eq!(e.kind, PacketType::Start);
        assert_eq!(untagged(&tagged), f);
        let retagged = with_tag(&tagged, Some((2, 0)));
        assert_eq!(Eapol::parse(&retagged).unwrap().tag, Some((2, 0)));
        assert_eq!(with_tag(&tagged, None), f);
    }

    #[test]
    fn parses_macs_and_tx_vlans() {
        assert_eq!("02:11:11:11:11:11".parse::<Mac>().unwrap(), Mac(RTR));
        assert_eq!("02-11-11-11-11-11".parse::<Mac>().unwrap(), Mac(RTR));
        assert!("02:11:11".parse::<Mac>().is_err());
        assert_eq!("keep".parse::<TxVlan>().unwrap(), TxVlan::Keep);
        assert_eq!("0".parse::<TxVlan>().unwrap(), TxVlan::Id(0));
        assert!("4095".parse::<TxVlan>().is_err());
    }
}
