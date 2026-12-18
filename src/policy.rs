//! Which frames to relay. Pure, so it's tested without sockets.
//!
//! 1. AT&T -> gateway: always (AT&T asks the questions).
//! 2. Gateway -> AT&T: only while the WAN is down, by default. While it's up, the gateway's own retries only add noise.
//! 3. Never a Logoff from the gateway: a gateway reboot sends one, and it would end the session.

use crate::frame::Eapol;

/// What to do with the gateway's frames while the WAN is up.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum WhenWanUp {
    /// Drop them all (the proven default).
    Drop,
    /// Relay EAP Responses (answers to a re-authentication AT&T started), drop the rest.
    Responses,
    /// Relay everything.
    All,
}

/// Accept EAPOL only with this VLAN framing on input.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxVlan {
    Any,
    Untagged,
    Id(u16),
}

impl std::str::FromStr for RxVlan {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "any" => Ok(Self::Any),
            "untagged" => Ok(Self::Untagged),
            _ => match s.parse::<u16>() {
                Ok(id) if id < 4095 => Ok(Self::Id(id)),
                _ => Err(format!("want any, untagged, or a VLAN ID 0-4094, not {s:?}")),
            },
        }
    }
}

impl RxVlan {
    pub fn accepts(self, tag: Option<u16>) -> bool {
        match self {
            Self::Any => true,
            Self::Untagged => tag.is_none(),
            Self::Id(id) => tag == Some(id),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum From {
    Wan,
    Router,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub when_wan_up: WhenWanUp,
    pub relay_logoff: bool,
    pub drop_from_wan: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Relay,
    Drop(&'static str),
}

impl Policy {
    /// `wan_up` is only called when the answer matters (it may ping).
    pub fn decide(&self, from: From, frame: &Eapol, wan_up: impl FnOnce() -> bool) -> Decision {
        match from {
            From::Wan if self.drop_from_wan => Decision::Drop("--drop-from-wan"),
            From::Wan => Decision::Relay,
            From::Router => {
                if frame.is_logoff() && !self.relay_logoff {
                    return Decision::Drop("logoff");
                }
                match self.when_wan_up {
                    WhenWanUp::All => Decision::Relay,
                    WhenWanUp::Responses if frame.is_response() => Decision::Relay,
                    _ if wan_up() => Decision::Drop("WAN is up"),
                    _ => Decision::Relay,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{EapCode, Mac, PacketType};

    fn frame(kind: PacketType, eap: Option<EapCode>) -> Eapol {
        Eapol {
            dst: Mac::default(),
            src: Mac::default(),
            tag: None,
            version: 2,
            kind,
            eap: eap.map(|c| (c, 1)),
        }
    }

    const DEFAULT: Policy = Policy {
        when_wan_up: WhenWanUp::Drop,
        relay_logoff: false,
        drop_from_wan: false,
    };

    #[test]
    fn wan_side_always_relayed() {
        let f = frame(PacketType::Eap, Some(EapCode::Request));
        assert_eq!(
            DEFAULT.decide(From::Wan, &f, || panic!("no WAN check needed")),
            Decision::Relay
        );
        let p = Policy {
            drop_from_wan: true,
            ..DEFAULT
        };
        assert_eq!(p.decide(From::Wan, &f, || true), Decision::Drop("--drop-from-wan"));
    }

    #[test]
    fn gateway_frames_follow_the_wan() {
        let start = frame(PacketType::Start, None);
        assert_eq!(DEFAULT.decide(From::Router, &start, || false), Decision::Relay);
        assert_eq!(
            DEFAULT.decide(From::Router, &start, || true),
            Decision::Drop("WAN is up")
        );
    }

    #[test]
    fn logoff_dropped_unless_asked() {
        let logoff = frame(PacketType::Logoff, None);
        assert_eq!(
            DEFAULT.decide(From::Router, &logoff, || false),
            Decision::Drop("logoff")
        );
        let p = Policy {
            relay_logoff: true,
            ..DEFAULT
        };
        assert_eq!(p.decide(From::Router, &logoff, || false), Decision::Relay);
    }

    #[test]
    fn responses_mode_relays_only_answers_while_up() {
        let p = Policy {
            when_wan_up: WhenWanUp::Responses,
            ..DEFAULT
        };
        let response = frame(PacketType::Eap, Some(EapCode::Response));
        let start = frame(PacketType::Start, None);
        assert_eq!(p.decide(From::Router, &response, || true), Decision::Relay);
        assert_eq!(p.decide(From::Router, &start, || true), Decision::Drop("WAN is up"));
        let all = Policy {
            when_wan_up: WhenWanUp::All,
            ..DEFAULT
        };
        assert_eq!(all.decide(From::Router, &start, || true), Decision::Relay);
    }

    #[test]
    fn rx_vlan_filter() {
        assert!(RxVlan::Any.accepts(Some(5)));
        assert!(RxVlan::Untagged.accepts(None));
        assert!(!RxVlan::Untagged.accepts(Some(0)));
        assert!(RxVlan::Id(0).accepts(Some(0)));
        assert_eq!("untagged".parse::<RxVlan>().unwrap(), RxVlan::Untagged);
    }
}
