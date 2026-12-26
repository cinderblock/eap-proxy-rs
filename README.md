# eap-proxy

Use your own Linux router directly on AT&T fiber. AT&T requires 802.1X authentication on the line, and only the AT&T
gateway holds the certificate. `eap-proxy` relays 802.1X (EAPOL) frames between the fiber port and the AT&T gateway's
WAN port. The gateway sits on a spare port and only answers authentication; your router handles the address, routing,
and firewall.

It is a single static Rust binary with no runtime dependencies (no Python, `iproute2`, or `ping`), built for common
Linux router CPUs. It ports the Python [cinderblock/eap-proxy](https://github.com/cinderblock/eap-proxy) v2, which is in
production on a UniFi gateway and started from Jay Soffian's
[jaysoffian/eap_proxy](https://github.com/jaysoffian/eap_proxy). For background and a wiring diagram, see
[AT&T Fiber, Your Own Router](https://arbitraryshit.com/posts/att-fiber-own-router/).

**Status: v0.1, one real-hardware test so far.** On a UniFi UXG-Pro (`aarch64`) with a BGW320, a pre-release build
relayed a real AT&T login: after the fiber port was disabled for 45 seconds and enabled again, the internet returned
about 7 seconds later. It hasn't had long-term use yet, and two parts are untested on real hardware: waiting for a
disabled port (new in v0.1.0) and `--router-power`. In CI, `x86_64` runs the integration suite, and the other targets
only run `--self-test`, mostly under QEMU. Linux only for now; `src/sys.rs` defines the OS seam for a future BSD backend
(pfSense, OPNsense).

## Binaries

Download from [GitHub Releases](https://github.com/cinderblock/eap-proxy-rs/releases). Each release has a binary per
target, `SHA256SUMS`, and build provenance attestations
(`gh attestation verify eap-proxy-<target> --repo cinderblock/eap-proxy-rs`).

Each CI run builds a static musl binary for all 10 targets, checks that it is statically linked, and smoke-tests it
(natively on x86/x86_64, and under QEMU for the other 8 targets):

| `uname -m`              | Target                           | Router / CPU                                                  |
| ----------------------- | -------------------------------- | ------------------------------------------------------------- |
| `x86_64`                | `x86_64-unknown-linux-musl`      | 64-bit x86 PC routers, VMs                                    |
| `i686`                  | `i686-unknown-linux-musl`        | 32-bit x86 with SSE2                                          |
| `aarch64`               | `aarch64-unknown-linux-musl`     | UniFi UXG/UDM, OpenWrt Filogic (MT798x), Raspberry Pi 3/4/5   |
| `armv7l`, `armv8l`      | `armv7-unknown-linux-musleabihf` | Turris Omnia, Raspberry Pi 2, most 32-bit ARM OpenWrt         |
|                         | `armv7-unknown-linux-musleabi`   | The same, without a floating-point unit                       |
| `armv6l`                | `arm-unknown-linux-musleabihf`   | Raspberry Pi Zero/1                                           |
| `armv5tel`, `armv5tejl` | `armv5te-unknown-linux-musleabi` | Older ARM routers, and ARMv6 without a floating-point unit    |
| `riscv64`               | `riscv64gc-unknown-linux-musl`   | RISC-V boards                                                 |
| `mips`, `mips64`        | `mips-unknown-linux-musl`        | Big-endian MIPS32r2: OpenWrt ath79, EdgeRouter Lite           |
|                         | `mipsel-unknown-linux-musl`      | Little-endian MIPS32r2: OpenWrt ramips (MT7621), EdgeRouter X |

Run `uname -m` on the router and take the matching row. The binaries are static, so only the CPU and the kernel matter,
not the router's libc or whether its other programs are 32-bit. MIPS reports the same name for both byte orders, so
read the order from a program the router already runs:

```sh
case "$(dd if=/bin/sh bs=1 skip=5 count=1 2>/dev/null)" in
"$(printf '\001')") echo mipsel ;;
"$(printf '\002')") echo mips ;;
*) echo "can't tell" >&2 ;;
esac
```

Then check the binary on the router:

```sh
chmod +x eap-proxy-<target>
./eap-proxy-<target> --self-test
```

It tries the CPU instructions, kernel features, and sockets that the relay needs. It sends nothing and needs no port
names, so it's safe on a live router. The exit code is 0 for a pass, 1 for a failure, and 3 if the binary fits but needs
root to test the sockets. If it crashes or won't start, the binary doesn't match the CPU: on `armv7l`, try
`armv7-unknown-linux-musleabi`, and on `armv6l`, try `armv5te-unknown-linux-musleabi`.

## Setup

1. **Wire the ports:** connect the AT&T fiber or ONT to your router's WAN port (`WAN_PORT`), and connect the AT&T
   gateway's WAN/ONT port to a spare port on your router (`ROUTER_PORT`).
2. **Isolate `ROUTER_PORT`:** give it no IP address, no DHCP server, and **no bridge membership**. On UniFi OS, which
   bridges all LAN-role ports, configure it as a failover-only WAN with a static address that nothing answers.
3. **Configure `WAN_PORT`:** use DHCP with the **AT&T gateway's WAN MAC cloned**. Clone the source MAC from the
   gateway's EAPOL frames, not the label on the box; `eap-proxy` logs the right MAC if they differ. Match your
   circuit's VLAN framing (commonly VLAN 0 on residential GPON, or a numbered VLAN on business circuits).
4. **Run `eap-proxy`:** it needs root or `CAP_NET_RAW` (for packet sockets, raw ICMP pings, and `SO_BINDTODEVICE`):

   ```sh
   eap-proxy <WAN_PORT> <ROUTER_PORT>
   ```

   Service files in `dist/` handle startup and restarts:
   - `dist/eap-proxy.service`: systemd (Debian, UniFi OS) with `Type=notify`, a 90 s watchdog, `--wait-ifaces 60`,
     unprivileged `DynamicUser=yes` with `CAP_NET_RAW`, and `/etc/default/eap-proxy` for options. On UniFi OS, place
     the binary under `/data` so it survives firmware updates and update `ExecStart`.
   - `dist/eap-proxy.init`: OpenWrt and Turris OS (`procd`), with `--timestamps never` and `--wait-ifaces 60`. View
     logs with `logread -e eap-proxy`.

## Checking Health

- **Logs (stderr):** a healthy start logs the two ports, then `WAN up: ...` (after the login, if the line wasn't already
  up), and no errors. While the WAN is up, any EAPOL retries from the AT&T gateway are logged as `dropped (WAN is up)`.
  Pass `-q` or `--log-level warn` to hide those.
- **Configuration warnings:** logged at `error` level, recorded in `status.json`, and logged as `resolved:` once
  cleared. Warnings never stop the relay:
  - `ROUTER_PORT` is enslaved to a bridge (or other master).
  - The WAN interface's MAC differs from the AT&T gateway's MAC.
  - No IPv4 default route exists on `WAN_PORT` or an interface stacked on it.
  - `WAN_PORT` or `ROUTER_PORT` is administratively down (`ip link set <port> down`). `eap-proxy` waits and resumes once
    it's up again. It exits only if the interface is removed.
  - The `--router-power` command failed or timed out.
- **Status file:** written atomically whenever something changes, to `/run/eap-proxy/status.json` (or
  `/var/run/eap-proxy/status.json` where `/run` does not exist), unless `--no-status-file` is set. It records
  `version`, `pid`, `started`, port names, WAN state (up/down, device, address, gateway, and routing table),
  `router_mac`, `router_power` (`"on"`, `"off"`, or `null`), `last_relay`, `last_success`, `warnings`, and frame
  `counters`. The JSON has the same shape as Python v2's, so its heartbeat scripts work unchanged.

## Relay Rules and WAN Detection

- **AT&T to gateway:** always relayed.
- **Gateway to AT&T:** relayed while the WAN is down and dropped while it is up (default `--when-wan-up drop`).
  `--when-wan-up responses` also lets EAP Responses through while the WAN is up so an AT&T-initiated re-authentication
  can finish. `--when-wan-up all` (or `--relay-always`) relays all gateway frames.
- **EAPOL-Logoff from the gateway:** dropped by default, because a gateway reboot sends one and ends AT&T's session.
  `--relay-logoff` disables that guard and lets Logoff follow the gateway-to-AT&T rule.
- **WAN up:** `eap-proxy` finds the lowest-metric IPv4 unicast default route on `WAN_PORT` or any interface stacked on
  it (such as VLANs, discovered transitively across all routing tables unless `--route-table` or `--wan-iface` narrows
  it). The WAN is up when that interface has an IPv4 address and at least one `--ping-ip` target (default: the route's
  gateway) answers an ICMP echo sent out that interface from its address (2 attempts, 1 s timeout each by default).
- **Outage responsiveness:** while the cached WAN state is down, incoming gateway frames are relayed immediately
  without waiting for a ping. While cached as up, an incoming gateway frame triggers a fresh WAN check so a drop is
  noticed immediately. Periodic checks (every 30 s by default) and an immediate recheck after `EAP-Success` detect when
  the WAN comes back up.

## Options

Most options can also be set via `EAP_PROXY_<NAME>` environment variables (for example, `EAP_PROXY_WAN_PORT`,
`EAP_PROXY_ROUTER_PORT`, and `EAP_PROXY_WHEN_WAN_UP=responses`). The exceptions are `--dry-run` and the hidden
debugging flags (so a leftover environment file cannot take the line down), plus `-v`/`--verbose` and `-q`/`--quiet`
(use `EAP_PROXY_LOG_LEVEL` in environment files instead). Durations accept seconds (`30`, `0.3`) or a unit (`500ms`,
`2s`, `5m`). Run `eap-proxy --help` for full descriptions and defaults.

| Group              | Options (defaults in parentheses where notable)                                                                                                                                                                     |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Relay policy       | `--when-wan-up drop\|responses\|all` (`drop`), `--relay-always`, `--relay-logoff`, `--dry-run`                                                                                                                      |
| WAN detection      | `--wan-iface`, `--ping-ip gateway\|IP,...` (`gateway`), `--no-ping`, `--no-ping-bind`, `--ping-timeout` (`1s`), `--ping-attempts` (`2`), `--route-table ID\|all` (`all`)                                            |
| AT&T gateway power | `--router-power CMD`, `--router-off-after` (`10m`)                                                                                                                                                                  |
| VLAN framing       | `--wan-tx-vlan`, `--router-tx-vlan` (`none\|keep\|ID`, default `none`), `--tx-pcp` (`0`), `--wan-rx-vlan`, `--router-rx-vlan` (`any\|untagged\|ID`, default `any`)                                                  |
| Sockets            | `--vlan-aware`, `--promiscuous`, `--wait-ifaces` (`0`)                                                                                                                                                              |
| Checks             | `--check-interval` (`30s`), `--no-bridge-check`, `--no-mac-check`, `--expected-mac`                                                                                                                                 |
| Output             | `--status-file`, `--no-status-file`, `--log-format text\|json` (`text`), `--log-level` (`info`), `-v`, `-q`, `--timestamps auto\|always\|never` (`auto`), `--hexdump`, `--sd-notify auto\|off` (`auto`), `--stats-interval` (`0`) |

## Turning the AT&T Gateway Off

If the AT&T gateway is plugged into a switched outlet (a UniFi UXG-Pro has one built in), `--router-power CMD` runs
`CMD off` once the WAN has stayed up continuously for `--router-off-after` (default `10m`), and `CMD on` as soon as a
WAN check finds it down (every 30 s by default). `CMD` is your own program, run without a shell and in the background.
It must exit 0 within 30 s. A failure raises a warning and is retried after 30 s. Under `--dry-run`, `eap-proxy` logs
what it would run without invoking `CMD`.

**Untested on real hardware:** `--router-power` and `dist/uxg-outlet.sh` are new and have not been tested on real
hardware yet. `dist/uxg-outlet.sh` has only been tested against a stand-in for UniFi's `ubios-udapi-client`.

- **UXG-Pro:** `dist/uxg-outlet.sh` switches the gateway's built-in outlet locally through `ubios-udapi-client` and
  `jq`, so it doesn't need the WAN or the UniFi controller.
- **Longer outages:** AT&T requires a fresh login after a link loss, and recovery must wait for the AT&T gateway to
  boot.
- **Must work offline:** `CMD` cannot rely on a cloud service or active WAN access.
- **Nothing turns it back on when you stop:** stopping `eap-proxy` or removing `--router-power` while the gateway is off leaves
  it off; turn it back on yourself.
- **Service permissions:** `dist/eap-proxy.service` runs unprivileged (`DynamicUser=yes`, `NoNewPrivileges=yes`, and
  `CAP_NET_RAW` only), so `CMD` may need more access than the default unit grants.

## VLAN Tags on EAPOL

By default, `eap-proxy` binds packet sockets to EtherType `0x888E` so regular WAN traffic costs nothing. Because the
Linux kernel clears a VLAN 0 tag (and unmatched VLAN tags) before a protocol-bound socket sees the frame, incoming tags
are normally invisible and outgoing frames are sent untagged.

`--vlan-aware` instead binds to all traffic with a kernel classic-BPF filter that passes only EAPOL (untagged or with
an 802.1Q tag), keeping tags visible at a small per-frame CPU cost on both ports. It is turned on automatically
whenever `--wan-rx-vlan` or `--router-rx-vlan` is set to anything other than `any`, or when `--wan-tx-vlan` or
`--router-tx-vlan` is `keep`.

## Development

```sh
cargo test        # unit tests (Linux/WSL; on other OSes use: cargo check --target x86_64-unknown-linux-musl)
sh tests/run.sh   # integration tests (Linux/WSL): real binary, veth pairs, unprivileged network namespace
```

CI (`.github/workflows/ci.yml`) checks `cargo fmt` and `cargo clippy --locked --all-targets -- -D warnings`, runs both
test suites, and builds static binaries for all 10 targets with `cargo-zigbuild` (`mips` and `mipsel` use nightly
`-Zbuild-std`, as they are tier 3). It verifies each binary is statically linked, smoke-tests every build (natively on
x86/x86_64 and under `qemu-user` on the other 8 targets), and reruns the integration suite against the `x86_64` release
binary. Pushing a `v*` tag creates a GitHub Release with `SHA256SUMS` and build provenance attestations.

## License

BSD-3-Clause. See `LICENSE`.
