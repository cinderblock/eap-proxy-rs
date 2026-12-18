# eap-proxy-rs: a native eap_proxy

## Goal

A single static binary that relays AT&T's 802.1X (EAPOL) between the fiber port and the AT&T gateway, for any Linux
router: UniFi OS, OpenWrt and Turris OS, plain Debian, and so on. No Python or iproute2 needed. Built for every likely
router CPU. Behaviour is tunable from the command line (or the environment) without editing code.

Cameron, 2026-12-18: "start a new project, for an eap-proxy that is a native binary. build an output for all likely
targets. give the binary a plethora of cli args ... get Neon's input".

## Decisions

- **Rust, edition 2024**, `cargo clippy -D warnings` (stack default). Repo `cinderblock/eap-proxy-rs` (public: free CI,
  matches the public Python fork). Binary `eap-proxy`. License BSD-3-Clause, like the fork it ports.
- **Behaviour parity with the Python v2** (`cinderblock/eap-proxy`, in production on a UniFi gateway): same relay rules, WAN detection,
  warnings, status file, systemd notify and watchdog, journal priorities. Its namespace integration suite is ported.
- **Linux backend now, seam for others:** packet I/O and system queries sit behind traits (`PacketPort`, `System`). One
  real backend: Linux (`AF_PACKET`, netlink, sysfs). FreeBSD (pfSense, OPNsense) is a later backend, not built now.
- **No subprocesses:** routes and addresses come from rtnetlink, pings from a raw ICMP socket.
- **Static musl builds** via `cross`, one per target; mips and mipsel are tier 3 (nightly, `-Zbuild-std`).

## Targets

| Target                           | Typical hardware                                  |
| -------------------------------- | ------------------------------------------------- |
| `x86_64-unknown-linux-musl`      | PC routers, VMs                                   |
| `i686-unknown-linux-musl`        | old x86 boxes                                     |
| `aarch64-unknown-linux-musl`     | UniFi UXG/UDM, newer OpenWrt (Filogic), Pi 3/4/5  |
| `armv7-unknown-linux-musleabihf` | Turris Omnia, older Ubiquiti, Pi 2                |
| `arm-unknown-linux-musleabihf`   | ARMv6 (Pi Zero/1)                                 |
| `armv5te-unknown-linux-musleabi` | older ARM routers without an FPU                  |
| `riscv64gc-unknown-linux-musl`   | RISC-V boards                                     |
| `mips-unknown-linux-musl`        | big-endian MIPS OpenWrt (ath79), tier 3           |
| `mipsel-unknown-linux-musl`      | little-endian MIPS OpenWrt (ramips MT7621), tier 3 |

## CLI

`eap-proxy --help` and the README's Options section are the reference. Shaped by the Gemini 4 Neon review (2026-12-18):

- Taken: no `--strict` (no WAN route is a normal boot state); `--wan-rx-vlan`/`--router-rx-vlan` instead of one filter;
  `--ping-ip gateway|IP` replaces the target (as in v2) instead of `--gateway` plus extras; `--wan-state` hidden and
  loud; durations accept `0.3`/`500ms`; hazard flags (`--relay-logoff`, `--drop-from-wan`, `--wan-state`) warn at
  every start; `--dry-run` and `--drop-from-wan` not read from the environment; `--ping-attempts 2`; `--no-status-file`,
  `--wait-ifaces`; `--relay-always` conflicts with `--when-wan-up`; `--hexdump` logs at info; `-v`/`-q` conflict with
  `--log-level`; no config file (systemd `EnvironmentFile`, procd args); pings bound to the WAN device and address;
  no relay stall on pings (a cached "down" is trusted); stacked interfaces found transitively; `ICMP_FILTER`; IPv4
  header checks; `JOURNAL_STREAM` checked against stderr's device and inode; `/var/run` where there's no `/run`;
  cargo-zigbuild instead of cross; static and QEMU smoke checks; `armv7-unknown-linux-musleabi` added; size profile.
- Not taken: a second `ETH_P_8021Q` socket (tagged EAPOL still reaches the 0x888E socket; see Findings); the
  netlink-packet-route crate (hand-rolled dumps are ~150 lines with no dependencies); the `log` crate (the logger is
  ~100 lines either way); actions pinned by SHA (house rule: latest major version tags).

## Tests

- Unit: frame parsing, VLAN tag insert/strip, route choice, relay decisions, ICMP checksum, CLI validation.
- Integration: the Python fork's network-namespace suite, ported, driving the real binary (`unshare --map-root-user
  --net --mount`, no root). CI runs it on `ubuntu-latest`.

## Steps

1. [x] Plan, CLI draft, Gemini 4 Neon review of the design.
2. [x] Crate: frames, policy, Linux backend, main loop, CLI.
3. [x] Unit tests (25) and integration suite (25) green in WSL.
4. [x] CI: fmt, clippy, tests, zigbuild for every target, static and QEMU checks; release on tag with checksums and
       attestations.
5. [x] Repo https://github.com/cinderblock/eap-proxy-rs (public). CI green 2026-12-18 2:56 AM PST (10:56Z), run
       50279825772: all 10 targets build static and run under QEMU; ~340-420 KiB per binary as zipped artifacts.
6. [ ] Run on real hardware (current), then tag v0.1.0 for the first release.
7. [x] Linked from the Python fork (`6288f44`) and the blog post (`d162337`), live 2026-12-18. Both say it hasn't run on
   real hardware yet: drop that wording after step 6.
8. [ ] Gemini 4 Neon rewrites the README and reviews the two link sentences. Its quota was used up on 2026-12-18; a
   message to the thread is scheduled for 2026-12-19 2:00 PM PST (22:00Z).

## Findings

- **CI gotchas:** `mkdir dist` collided with the repo's `dist/` service files (output now in `out/`); the runner image
  no longer has `qemu-user-static` ("has no installation candidate"), `qemu-user` works.

- **A socket bound to EtherType 0x888E never sees VLAN tags.** The kernel moves the tag into skb metadata, delivers to
  `ETH_P_ALL` taps, then clears the tag (VID 0, or a VID with no VLAN device) before protocol-bound sockets get the
  frame. Proven by `test_rx_vlan_filter`: a VLAN 0-tagged frame arrived with no `TP_STATUS_VLAN_VALID`. So the Python
  v2's "EAPOL arrived tagged" log never fired. Fix: `--vlan-aware` binds `ETH_P_ALL` with a classic BPF filter for
  EAPOL (auto-on for rx filters and `tx keep`); the default stays protocol-bound (no cost on WAN traffic).
- **SO_BINDTODEVICE can't reach a local address,** so the namespace tests (gateway on `lo`) pass `--no-ping-bind`. The
  bound ping path is untested here.

## Open questions

## Things not to do

- No site names, real MACs or IPs in this public repo.
- No `ip`/`ping` subprocesses: the point is no runtime dependencies.
