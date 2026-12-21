//! Command line. Every option also reads `EAP_PROXY_<NAME>` from the environment, except the ones that are only for
//! debugging and could take the line down if forgotten in an environment file (`--dry-run`, `--drop-from-wan`), and
//! `-v`/`-q` (`EAP_PROXY_LOG_LEVEL` covers those).

use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{ArgAction, Parser};

use crate::frame::{EAPOL_GROUP, Mac, TxVlan};
use crate::log::{Format, Level, Timestamps};
use crate::policy::{RxVlan, WhenWanUp};
use crate::wan::{ForcedState, PingTarget};

/// Seconds (`30`, `0.3`) or a number with a unit: `500ms`, `2s`, `5m`.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let (num, scale) = if let Some(n) = s.strip_suffix("ms") {
        (n, 0.001)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1.0)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60.0)
    } else {
        (s, 1.0)
    };
    match num.trim().parse::<f64>() {
        Ok(v) if v.is_finite() && v >= 0.0 => Ok(Duration::from_secs_f64(v * scale)),
        _ => Err(format!("want a duration like 30, 0.3, 500ms, 2s, or 5m, not {s:?}")),
    }
}

/// Which routing tables to search: all, or one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Tables(pub Option<u32>);

impl std::str::FromStr for Tables {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "all" {
            return Ok(Self(None));
        }
        s.parse()
            .map(|t| Self(Some(t)))
            .map_err(|_| format!("want a routing table number or \"all\", not {s:?}"))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub enum SdNotify {
    /// Use $NOTIFY_SOCKET when systemd sets it.
    Auto,
    Off,
}

/// Relay AT&T's 802.1X (EAPOL) between the fiber port and the AT&T gateway, so your own router can sit directly on
/// AT&T fiber while the gateway only answers the line's login.
///
/// Needs CAP_NET_RAW (run as root, or grant the capability). See https://github.com/cinderblock/eap-proxy-rs.
#[derive(Parser, Debug)]
#[command(version, max_term_width = 110)]
pub struct Cli {
    /// The port with AT&T's fiber or ONT (your WAN), e.g. eth2.
    #[arg(env = "EAP_PROXY_WAN_PORT")]
    pub wan_port: String,

    /// The port cabled to the AT&T gateway's WAN (ONT) port, e.g. eth1. No IP, in no bridge.
    #[arg(env = "EAP_PROXY_ROUTER_PORT")]
    pub router_port: String,

    /// Check that this binary works on this router, then exit. No ports needed, and safe while the router is running:
    /// it sends nothing. Exits 0 (pass), 1 (fail), or 3 (it fits, but it needs root to test the sockets).
    #[arg(long, exclusive = true)]
    pub self_test: bool,

    // --- Relay policy ------------------------------------------------------------------------------------------------
    /// What to do with the AT&T gateway's frames while the WAN is up. drop: all of them (proven); responses: relay EAP
    /// Responses so a re-authentication AT&T starts can complete, drop the rest; all: relay everything.
    #[arg(
        long,
        value_enum,
        default_value = "drop",
        env = "EAP_PROXY_WHEN_WAN_UP",
        help_heading = "Relay policy"
    )]
    pub when_wan_up: WhenWanUp,

    /// Same as --when-wan-up all.
    #[arg(
        long,
        conflicts_with = "when_wan_up",
        env = "EAP_PROXY_RELAY_ALWAYS",
        help_heading = "Relay policy"
    )]
    pub relay_always: bool,

    /// Relay EAPOL-Logoff from the AT&T gateway. A gateway reboot sends one, and it ends AT&T's session.
    #[arg(long, env = "EAP_PROXY_RELAY_LOGOFF", help_heading = "Relay policy")]
    pub relay_logoff: bool,

    /// Log what would be relayed, send nothing. The line won't authenticate. Not read from the environment.
    #[arg(long, help_heading = "Relay policy")]
    pub dry_run: bool,

    /// Never relay AT&T's frames to the gateway (debugging). Not read from the environment.
    #[arg(long, hide = true)]
    pub drop_from_wan: bool,

    // --- WAN detection -----------------------------------------------------------------------------------------------
    /// The WAN interface, e.g. eth2.2, instead of finding it from the default routes on WAN_PORT and its VLANs.
    #[arg(
        long,
        value_name = "IFACE",
        env = "EAP_PROXY_WAN_IFACE",
        help_heading = "WAN detection"
    )]
    pub wan_iface: Option<String>,

    /// What to ping to decide the WAN is up: "gateway" (the WAN route's) or an IPv4 address. Repeatable or
    /// comma-separated; any answer means up.
    #[arg(long, value_name = "TARGET", default_value = "gateway", value_delimiter = ',', action = ArgAction::Append,
          env = "EAP_PROXY_PING_IP", help_heading = "WAN detection")]
    pub ping_ip: Vec<PingTarget>,

    /// Don't ping: the WAN is up when it has a default route and an IPv4 address.
    #[arg(long, env = "EAP_PROXY_NO_PING", help_heading = "WAN detection")]
    pub no_ping: bool,

    /// Don't bind pings to the WAN interface and address (they then follow the main routing table).
    #[arg(long, env = "EAP_PROXY_NO_PING_BIND", help_heading = "WAN detection")]
    pub no_ping_bind: bool,

    /// How long to wait for each ping.
    #[arg(long, value_name = "DURATION", default_value = "1s", value_parser = parse_duration,
          env = "EAP_PROXY_PING_TIMEOUT", help_heading = "WAN detection")]
    pub ping_timeout: Duration,

    /// Ping rounds before calling the WAN down.
    #[arg(long, value_name = "N", default_value_t = 2, value_parser = clap::value_parser!(u32).range(1..=10),
          env = "EAP_PROXY_PING_ATTEMPTS", help_heading = "WAN detection")]
    pub ping_attempts: u32,

    /// Only consider default routes in this routing table.
    #[arg(
        long,
        value_name = "ID|all",
        default_value = "all",
        env = "EAP_PROXY_ROUTE_TABLE",
        help_heading = "WAN detection"
    )]
    pub route_table: Tables,

    /// Force the WAN state instead of detecting it (testing). "up" stops the gateway's frames for good, so the next
    /// re-authentication fails.
    #[arg(long, value_enum, default_value = "auto", hide = true)]
    pub wan_state: ForcedState,

    // --- AT&T gateway power ------------------------------------------------------------------------------------------
    /// Switch the AT&T gateway's power with this program, run as "CMD on" or "CMD off" (no shell): off once the WAN
    /// has been up for --router-off-after, on as soon as it's down. An outage then also waits for the gateway to boot.
    #[arg(
        long,
        value_name = "CMD",
        env = "EAP_PROXY_ROUTER_POWER",
        help_heading = "AT&T gateway power"
    )]
    pub router_power: Option<PathBuf>,

    /// How long the WAN must stay up before --router-power turns the AT&T gateway off.
    #[arg(long, value_name = "DURATION", default_value = "10m", value_parser = parse_duration,
          env = "EAP_PROXY_ROUTER_OFF_AFTER", help_heading = "AT&T gateway power")]
    pub router_off_after: Duration,

    // --- VLAN framing ------------------------------------------------------------------------------------------------
    /// Tag frames sent to the fiber: none, keep (the tag they arrived with), or a VLAN ID (0 = priority-tagged).
    #[arg(
        long,
        value_name = "none|keep|ID",
        default_value = "none",
        env = "EAP_PROXY_WAN_TX_VLAN",
        help_heading = "VLAN framing"
    )]
    pub wan_tx_vlan: TxVlan,

    /// Tag frames sent to the AT&T gateway: none, keep, or a VLAN ID.
    #[arg(
        long,
        value_name = "none|keep|ID",
        default_value = "none",
        env = "EAP_PROXY_ROUTER_TX_VLAN",
        help_heading = "VLAN framing"
    )]
    pub router_tx_vlan: TxVlan,

    /// 802.1p priority for tags added with a VLAN ID.
    #[arg(long, value_name = "0-7", default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=7),
          env = "EAP_PROXY_TX_PCP", help_heading = "VLAN framing")]
    pub tx_pcp: u8,

    /// Accept EAPOL from the fiber only with this framing: any, untagged, or a VLAN ID.
    #[arg(
        long,
        value_name = "any|untagged|ID",
        default_value = "any",
        env = "EAP_PROXY_WAN_RX_VLAN",
        help_heading = "VLAN framing"
    )]
    pub wan_rx_vlan: RxVlan,

    /// Accept EAPOL from the AT&T gateway only with this framing.
    #[arg(
        long,
        value_name = "any|untagged|ID",
        default_value = "any",
        env = "EAP_PROXY_ROUTER_RX_VLAN",
        help_heading = "VLAN framing"
    )]
    pub router_rx_vlan: RxVlan,

    // --- Sockets -----------------------------------------------------------------------------------------------------
    /// See VLAN tags on incoming EAPOL. The kernel clears a VLAN 0 tag before a plain 802.1X socket sees the frame, so
    /// this listens to all traffic on both ports through a kernel filter that passes only EAPOL (a little CPU per
    /// frame). Turned on by --*-rx-vlan other than any and by --*-tx-vlan keep.
    #[arg(long, env = "EAP_PROXY_VLAN_AWARE", help_heading = "Sockets")]
    pub vlan_aware: bool,

    /// Put both ports in promiscuous mode instead of joining the EAPOL group address.
    #[arg(long, env = "EAP_PROXY_PROMISCUOUS", help_heading = "Sockets")]
    pub promiscuous: bool,

    /// The EAPOL group address to join.
    #[arg(long, value_name = "MAC", default_value_t = EAPOL_GROUP, hide = true)]
    pub group_address: Mac,

    /// Wait up to this long at startup for the ports to exist (interfaces created late at boot).
    #[arg(long, value_name = "DURATION", default_value = "0", value_parser = parse_duration,
          env = "EAP_PROXY_WAIT_IFACES", help_heading = "Sockets")]
    pub wait_ifaces: Duration,

    // --- Checks ------------------------------------------------------------------------------------------------------
    /// How often to check the WAN and the configuration.
    #[arg(long, value_name = "DURATION", default_value = "30s", value_parser = parse_duration,
          env = "EAP_PROXY_CHECK_INTERVAL", help_heading = "Checks")]
    pub check_interval: Duration,

    /// Don't warn when ROUTER_PORT is in a bridge.
    #[arg(long, env = "EAP_PROXY_NO_BRIDGE_CHECK", help_heading = "Checks")]
    pub no_bridge_check: bool,

    /// Don't warn when the WAN's MAC differs from the AT&T gateway's.
    #[arg(long, env = "EAP_PROXY_NO_MAC_CHECK", help_heading = "Checks")]
    pub no_mac_check: bool,

    /// The AT&T gateway's MAC, so the MAC check works before its first frame.
    #[arg(long, value_name = "MAC", env = "EAP_PROXY_EXPECTED_MAC", help_heading = "Checks")]
    pub expected_mac: Option<Mac>,

    // --- Output ------------------------------------------------------------------------------------------------------
    /// Where to write the status JSON. Default: /run/eap-proxy/status.json, or /var/run/... where there's no /run.
    #[arg(long, value_name = "PATH", env = "EAP_PROXY_STATUS_FILE", help_heading = "Output")]
    pub status_file: Option<PathBuf>,

    /// Don't write a status file.
    #[arg(
        long,
        conflicts_with = "status_file",
        env = "EAP_PROXY_NO_STATUS_FILE",
        help_heading = "Output"
    )]
    pub no_status_file: bool,

    #[arg(
        long,
        value_enum,
        default_value = "text",
        env = "EAP_PROXY_LOG_FORMAT",
        help_heading = "Output"
    )]
    pub log_format: Format,

    #[arg(long, value_enum, env = "EAP_PROXY_LOG_LEVEL", help_heading = "Output")]
    pub log_level: Option<Level>,

    /// More logging (repeatable).
    #[arg(short, long, action = ArgAction::Count, conflicts_with_all = ["log_level", "quiet"], help_heading = "Output")]
    pub verbose: u8,

    /// Less logging (repeatable).
    #[arg(short, long, action = ArgAction::Count, conflicts_with = "log_level", help_heading = "Output")]
    pub quiet: u8,

    /// Timestamps on log lines. auto: off under journald, which adds its own (use never under OpenWrt procd).
    #[arg(
        long,
        value_enum,
        default_value = "auto",
        env = "EAP_PROXY_TIMESTAMPS",
        help_heading = "Output"
    )]
    pub timestamps: Timestamps,

    /// Log every frame in hex.
    #[arg(long, env = "EAP_PROXY_HEXDUMP", help_heading = "Output")]
    pub hexdump: bool,

    /// systemd notifications (READY, STATUS, WATCHDOG).
    #[arg(
        long,
        value_enum,
        default_value = "auto",
        env = "EAP_PROXY_SD_NOTIFY",
        help_heading = "Output"
    )]
    pub sd_notify: SdNotify,

    /// Log relay counters this often; 0 disables.
    #[arg(long, value_name = "DURATION", default_value = "0", value_parser = parse_duration,
          env = "EAP_PROXY_STATS_INTERVAL", help_heading = "Output")]
    pub stats_interval: Duration,
}

impl Cli {
    pub fn level(&self) -> Level {
        self.log_level
            .unwrap_or(Level::Info)
            .shifted(self.verbose as i8 - self.quiet as i8)
    }

    /// Whether the sockets must see VLAN tags.
    pub fn needs_vlan_aware(&self) -> bool {
        self.vlan_aware
            || self.wan_rx_vlan != RxVlan::Any
            || self.router_rx_vlan != RxVlan::Any
            || self.wan_tx_vlan == TxVlan::Keep
            || self.router_tx_vlan == TxVlan::Keep
    }

    pub fn status_path(&self) -> Option<PathBuf> {
        if self.no_status_file {
            return None;
        }
        if let Some(p) = &self.status_file {
            return (!p.as_os_str().is_empty()).then(|| p.clone());
        }
        let run = if Path::new("/run").is_dir() { "/run" } else { "/var/run" };
        Some(Path::new(run).join("eap-proxy/status.json"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::net::Ipv4Addr;

    #[test]
    fn cli_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("0.3").unwrap(), Duration::from_millis(300));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("2s").unwrap(), Duration::from_secs(2));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert!(parse_duration("-1").is_err());
        assert!(parse_duration("soon").is_err());
    }

    #[test]
    fn defaults_and_conflicts() {
        let c = Cli::try_parse_from(["eap-proxy", "eth2", "eth1"]).unwrap();
        assert_eq!(c.when_wan_up, WhenWanUp::Drop);
        assert_eq!(c.ping_ip, vec![PingTarget::Gateway]);
        assert_eq!(c.ping_attempts, 2);
        assert_eq!(c.level(), Level::Info);
        let c = Cli::try_parse_from(["eap-proxy", "--ping-ip", "192.0.2.1,gateway", "-vv", "eth2", "eth1"]).unwrap();
        assert_eq!(
            c.ping_ip,
            vec![PingTarget::Ip(Ipv4Addr::new(192, 0, 2, 1)), PingTarget::Gateway]
        );
        assert_eq!(c.level(), Level::Trace);
        assert!(Cli::try_parse_from(["eap-proxy", "--relay-always", "--when-wan-up", "all", "a", "b"]).is_err());
        assert!(Cli::try_parse_from(["eap-proxy", "--no-status-file", "--status-file", "x", "a", "b"]).is_err());
        assert!(Cli::try_parse_from(["eap-proxy", "--tx-pcp", "8", "a", "b"]).is_err());
    }
}
