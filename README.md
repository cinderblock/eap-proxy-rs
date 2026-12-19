# eap-proxy (native)

Put your own Linux router directly on AT&T fiber. AT&T locks the line with 802.1X, and only the AT&T gateway has the
certificate. `eap-proxy` relays the 802.1X (EAPOL) frames between the fiber and the gateway's WAN port. The gateway
stays plugged into a spare port and only answers the line's login. Your router keeps everything else: the address, the
routing, and the firewall.

It's one static binary with no runtime dependencies (no Python, no iproute2), built for every common router CPU. It's a
Rust port of the Python [cinderblock/eap-proxy](https://github.com/cinderblock/eap-proxy) v2, which is in production on
a UniFi gateway, and that in turn started from [jaysoffian/eap_proxy](https://github.com/jaysoffian/eap_proxy).
Background, with a wiring diagram: [AT&T Fiber, Your Own Router](https://arbitraryshit.com/posts/att-fiber-own-router/).

**Status: v0.1, not yet run on real hardware.** It passes the Python version's integration suite (ported) plus new
tests, in a network namespace. Linux only so far. `src/sys.rs` is the seam for a BSD backend (pfSense, OPNsense).

## Binaries

Each CI run builds a static binary for every target below, smoke-tested under QEMU. Releases add `SHA256SUMS` and
GitHub build attestations (`gh attestation verify eap-proxy-<target> --repo cinderblock/eap-proxy-rs`).

| Target                           | For                                                          |
| -------------------------------- | ------------------------------------------------------------ |
| `x86_64-unknown-linux-musl`      | PC routers, VMs                                              |
| `i686-unknown-linux-musl`        | old 32-bit x86                                               |
| `aarch64-unknown-linux-musl`     | UniFi UXG/UDM, OpenWrt Filogic (MT798x), Raspberry Pi 3/4/5 |
| `armv7-unknown-linux-musleabihf` | Turris Omnia, Raspberry Pi 2, most 32-bit ARM OpenWrt        |
| `armv7-unknown-linux-musleabi`   | ARMv7 CPUs without a floating-point unit                     |
| `arm-unknown-linux-musleabihf`   | ARMv6: Raspberry Pi Zero/1                                   |
| `armv5te-unknown-linux-musleabi` | old ARM routers                                              |
| `riscv64gc-unknown-linux-musl`   | RISC-V boards                                                |
| `mips-unknown-linux-musl`        | big-endian MIPS: OpenWrt ath79, EdgeRouter Lite              |
| `mipsel-unknown-linux-musl`      | little-endian MIPS: OpenWrt ramips (MT7621), EdgeRouter X    |

`uname -m` narrows it down: `x86_64`, `aarch64`, `armv7l`, `mips`, and so on. It says `mips` for both byte orders. The
wrong one fails with an exec format error, so if `eap-proxy-<target> --version` fails, try the other. The binaries are
static, so your system's libc and float ABI don't matter, only the CPU and kernel.

## Setup

1. **Cabling:** the fiber or ONT goes to your WAN port (`WAN_PORT`). The AT&T gateway's WAN/ONT port goes to a spare
   port (`ROUTER_PORT`).
2. **`ROUTER_PORT`:** no IP address, no DHCP server, **in no bridge**. On UniFi OS, which bridges every LAN-role port,
   make it a WAN with a static address nothing answers, set as failover-only.
3. **Your WAN:** DHCP, with the **AT&T gateway's WAN MAC cloned**. Use the source MAC of the gateway's own EAPOL frames,
   not the sticker. eap-proxy warns with the right MAC if they differ. Use the circuit's VLAN framing: often VLAN 0 on
   residential GPON, sometimes a numbered VLAN on business circuits.
4. **Run it** as root, or with `CAP_NET_RAW`: `eap-proxy eth2 eth1`. The files in `dist/` set that up:
   - `eap-proxy.service`: systemd (Debian, UniFi OS), with a watchdog and `/etc/default/eap-proxy` for options.
   - `eap-proxy.init`: OpenWrt and Turris OS (procd).

An empty log apart from the startup lines is the healthy state. While the WAN is up, the gateway's frames are dropped.

## How it decides

- **AT&T → gateway:** always relayed.
- **Gateway → AT&T:** relayed only while the WAN is down. `--when-wan-up responses` also lets EAP Responses through
  while it's up, so a re-authentication AT&T starts can complete. `--when-wan-up all` relays everything.
- **Logoff from the gateway:** never relayed, unless you pass `--relay-logoff`. A gateway reboot sends one, and it ends
  AT&T's session.
- **WAN up** means the lowest-metric IPv4 default route on `WAN_PORT` or an interface stacked on it (its VLANs, found
  transitively, in any routing table) has an address, and its gateway answers a ping. The ping goes out that interface,
  from its address.
- **The relay never waits on a ping while the WAN is known to be down.**
- **Warnings** are logged and written to the status file, and the relay keeps going:
  - `ROUTER_PORT` is in a bridge.
  - The WAN's MAC isn't the gateway's.
  - There's no default route on the WAN port.

## Options

Every option can also be set in the environment as `EAP_PROXY_<NAME>`, for example `EAP_PROXY_WHEN_WAN_UP=responses`.
The exceptions are `--dry-run` and the hidden debugging options, so a leftover environment file can't take the line
down. Durations take `30`, `0.3`, `500ms`, `2s`, or `5m`. `eap-proxy --help` explains each option.

| Group         | Options                                                                                                   |
| ------------- | --------------------------------------------------------------------------------------------------------- |
| Relay policy  | `--when-wan-up drop\|responses\|all`, `--relay-always`, `--relay-logoff`, `--dry-run`                     |
| WAN detection | `--wan-iface`, `--ping-ip gateway\|IP,...`, `--no-ping`, `--no-ping-bind`, `--ping-timeout`, `--ping-attempts`, `--route-table` |
| Gateway power | `--router-power CMD`, `--router-off-after`                                                                |
| VLAN framing  | `--wan-tx-vlan`, `--router-tx-vlan` (`none\|keep\|ID`), `--tx-pcp`, `--wan-rx-vlan`, `--router-rx-vlan` (`any\|untagged\|ID`) |
| Sockets       | `--vlan-aware`, `--promiscuous`, `--wait-ifaces`                                                          |
| Checks        | `--check-interval`, `--no-bridge-check`, `--no-mac-check`, `--expected-mac`                               |
| Output        | `--status-file`, `--no-status-file`, `--log-format text\|json`, `--log-level`, `-v`, `-q`, `--timestamps`, `--hexdump`, `--sd-notify`, `--stats-interval` |

**Turning the AT&T gateway off:** with it on a switched outlet (a UXG-Pro has one built in), `--router-power CMD` runs
`CMD off` once the WAN has been up for `--router-off-after` (10 minutes), and `CMD on` as soon as it's down. `CMD` is
your own program: it switches the outlet and exits 0. A failure is a warning, and it's retried.
- **UXG-Pro:** use `dist/uxg-outlet.sh`, which switches the built-in outlet from the gateway itself.
- **Outages last longer:** AT&T wants a new login after a link loss, and the AT&T gateway has to boot first.
- **`CMD` must work while the WAN is down.** Don't go through a cloud service.
- **Nothing turns it back on** if you stop the proxy or drop the option while it's off. Do that yourself.
- `dist/eap-proxy.service` runs unprivileged, so `CMD` may need more access than that unit gives it.

**VLAN tags on EAPOL:** the kernel clears a VLAN 0 tag before a plain 802.1X socket sees the frame, so by default
incoming tags are invisible and frames go out untagged. `--vlan-aware` listens to all traffic through a kernel BPF
filter that passes only EAPOL, so tags are visible. That costs a little CPU per frame on both ports. It's turned on
automatically by the `--*-rx-vlan` filters and by `--*-tx-vlan keep`.

**Status file** (`/run/eap-proxy/status.json`, or `/var/run/...` where there's no `/run`):
- the WAN state, device, address, gateway, and routing table,
- the gateway's MAC, and its power if `--router-power` is set,
- the last relayed frame,
- the last EAP-Success,
- active warnings and counters.

It has the same shape as the Python version's, so its heartbeat scripts work unchanged.

## Development

```sh
cargo test                 # unit tests (any OS for check/clippy: --target x86_64-unknown-linux-musl)
sh tests/run.sh            # integration tests, Linux or WSL: real binary, veth pairs, unprivileged namespace
```

CI (`.github/workflows/ci.yml`) runs fmt, clippy with `-D warnings`, both test suites, and builds every target with
`cargo-zigbuild` (mips and mipsel with nightly `-Zbuild-std`, as they're tier 3). It checks each binary is static, runs
it under QEMU, and reruns the integration suite on the x86_64 release binary. A `v*` tag publishes a release.

## License

BSD-3-Clause.
