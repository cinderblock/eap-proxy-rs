//! eap-proxy: relay AT&T's 802.1X between the fiber and the AT&T gateway. See README.md.

mod cli;
mod frame;
#[cfg(target_os = "linux")]
mod linux;
mod log;
mod policy;
#[cfg(target_os = "linux")]
mod power;
#[cfg(target_os = "linux")]
mod proxy;
#[cfg(target_os = "linux")]
mod selftest;
mod sys;
#[cfg(target_os = "linux")]
mod systemd;
mod wan;

#[cfg(not(target_os = "linux"))]
compile_error!("eap-proxy has only a Linux backend so far (see src/sys.rs for the seam a BSD backend would fill).");

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use clap::Parser;
    use std::process::ExitCode;

    // Before clap, which would read (and could reject) the EAP_PROXY_* environment. With anything else on the command
    // line, clap reports the conflict.
    if std::env::args_os().skip(1).eq(["--self-test"]) {
        return selftest::run();
    }
    let cli = cli::Cli::parse();
    log::init(cli.level(), cli.log_format, cli.timestamps);
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
extern "C" fn on_signal(_: libc::c_int) {
    proxy::STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}

#[cfg(target_os = "linux")]
fn run(cli: cli::Cli) -> std::io::Result<()> {
    use std::io;
    use std::time::Instant;

    use crate::policy::{Policy, WhenWanUp};
    use crate::sys::System;

    if cli.wan_port == cli.router_port {
        return Err(io::Error::other("WAN_PORT and ROUTER_PORT must differ"));
    }
    let sys = linux::Linux;
    let deadline = Instant::now() + cli.wait_ifaces;
    for port in [&cli.wan_port, &cli.router_port] {
        while !sys.interface_exists(port) {
            if Instant::now() >= deadline {
                return Err(io::Error::other(format!("no such interface: {port}")));
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    // Options that can take the line down get a loud line at every start, so a forgotten one is noticed.
    if cli.relay_logoff {
        warn!("--relay-logoff: a logoff from the AT&T gateway (sent when it reboots) will end AT&T's session");
    }
    if cli.drop_from_wan {
        warn!("--drop-from-wan: AT&T's frames never reach the gateway, so the line can't authenticate");
    }
    if cli.wan_state != wan::ForcedState::Auto {
        warn!("--wan-state {:?}: the WAN state is forced, not detected", cli.wan_state);
    }

    // SIGTERM and SIGINT set a flag; poll(2) returns EINTR (no SA_RESTART) and the loop exits cleanly.
    for sig in [libc::SIGTERM, libc::SIGINT] {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
        if unsafe { libc::sigaction(sig, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let vlan_aware = cli.needs_vlan_aware();
    if vlan_aware {
        info!("VLAN-aware sockets: a kernel filter picks EAPOL out of all traffic on both ports");
    }
    let open = |port: &str| -> io::Result<Box<dyn sys::PacketPort>> {
        linux::LinuxPort::open(port, cli.group_address, cli.promiscuous, vlan_aware)
            .map(|p| Box::new(p) as Box<dyn sys::PacketPort>)
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("can't open a packet socket on {port}: {e} (needs CAP_NET_RAW)"),
                )
            })
    };
    let wan_port = open(&cli.wan_port)?;
    let router_port = open(&cli.router_port)?;

    let config = proxy::Config {
        policy: Policy {
            when_wan_up: if cli.relay_always {
                WhenWanUp::All
            } else {
                cli.when_wan_up
            },
            relay_logoff: cli.relay_logoff,
            drop_from_wan: cli.drop_from_wan,
        },
        detect: wan::Detect {
            forced: cli.wan_state,
            wan_port: cli.wan_port.clone(),
            wan_iface: cli.wan_iface.clone(),
            ping: cli.ping_ip.clone(),
            no_ping: cli.no_ping,
            ping_bind: !cli.no_ping_bind,
            ping_timeout: cli.ping_timeout,
            ping_attempts: cli.ping_attempts,
            table: cli.route_table.0,
        },
        wan_rx_vlan: cli.wan_rx_vlan,
        router_rx_vlan: cli.router_rx_vlan,
        wan_tx_vlan: cli.wan_tx_vlan,
        router_tx_vlan: cli.router_tx_vlan,
        tx_pcp: cli.tx_pcp,
        dry_run: cli.dry_run,
        check_interval: cli.check_interval,
        bridge_check: !cli.no_bridge_check,
        mac_check: !cli.no_mac_check,
        expected_mac: cli.expected_mac,
        status_file: cli.status_path(),
        stats_interval: (!cli.stats_interval.is_zero()).then_some(cli.stats_interval),
        hexdump: cli.hexdump,
        router_power: cli.router_power,
        router_off_after: cli.router_off_after,
        wan_port: cli.wan_port,
        router_port: cli.router_port,
    };
    let notifier = systemd::Notifier::from_env(cli.sd_notify == cli::SdNotify::Auto);
    proxy::Proxy::new(config, &sys, wan_port, router_port, notifier).run()
}
