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

9. [ ] Picking the right binary: proposal below, waiting on Neon's input (same scheduled message), then Cameron's yes.

10. [x] `--router-power CMD` and `--router-off-after` (2026-12-19), in this and the Python version: `CMD off` once the WAN
    has been up 10 minutes, `CMD on` when it's down. Runs in the background; failures warn and retry. 28 unit and 29
    integration tests pass, including one with no link on the gateway's port.
11. [ ] `dist/uxg-outlet.sh` for the UXG-Pro's built-in outlet: written (2026-12-19) and tested against a fake
    `ubios-udapi-client`. Not run on a real UXG yet.

## Proposal: picking the right binary (draft, not built)

Cameron's idea (2026-12-18): a longer README section or a `.sh` tool that finds the right binary, test-runs it, and tries
a few in succession from specific to generic.

1. **`eap-proxy --self-test`**: no port names needed, sends nothing on any port, exits 0 or says what failed. Exercises
   what the relay needs: an `AF_PACKET` socket on `lo` with the BPF filter, a netlink route dump, the raw ICMP socket,
   and the clock. `--version` alone only proves the binary loads: a CPU that's too old can still die later (SIGILL),
   and a kernel can lack packet sockets.
2. **`pick-binary.sh`**: POSIX sh, must run under BusyBox ash. `uname -m` gives an ordered candidate list, and the first
   one to pass `--self-test` wins. It prints the target and leaves the binary in the current directory. It doesn't
   install anything, start a service, or touch a port.
   - `x86_64`: x86_64, i686. `i?86`: i686. `aarch64`: aarch64, armv7 hf, armv7, armv5te. `riscv64`: riscv64gc.
   - `armv7l`/`armv8l`: armv7 hf, armv7, armv5te. `armv6l`: arm hf, armv5te. `armv5*`: armv5te.
   - `mips`/`mips64`: both byte orders, since `uname -m` doesn't say which. The wrong one fails to exec.
   - The fallbacks matter: a 64-bit CPU may run a 32-bit kernel, some ARMv7 chips have no FPU, and armv5te relies on
     kernel helpers that some newer ARM kernels leave out.
3. **README:** a short section: run the script, or use the table and `--self-test` by hand.

Download is verified against `SHA256SUMS`, and TLS is never skipped. The script needs a published release, because CI
artifacts need a GitHub login. `--self-test` doesn't.

Questions for Neon:
1. Download candidates one by one, or ship one tarball with all of them (about 4 MB, works offline, fewer TLS problems)?
2. Should `--self-test` fail, or only warn, when it isn't root and can't open raw sockets?
3. Is the script worth it over the table plus `--self-test`?

## Findings

- **README had the MIPS and float advice wrong** (fixed 2026-12-18): the EdgeRouter X is little-endian (MT7621), and both
  MIPS builds are soft-float (`rustc --print target-spec-json`: `+mips32r2,+soft-float`). They need a MIPS32r2 CPU.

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
- No `ip`/`ping` subprocesses: the point is no runtime dependencies. (The user's own `--router-power` program is the one
  thing it runs.)
