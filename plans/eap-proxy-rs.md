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
   - [x] `--self-test` on a UXG-Pro (aarch64, kernel 4.19.152), as root, 2026-12-20: every check ok, exit 0. The CI binary
     from `afc2cce`.
   - [x] Relay a real login in place of the Python version: 2026-12-20, same UXG-Pro and a BGW320. The fiber port was set
     admin-down for 45 s. After "up": AT&T's first Request about 3 s later, 10 Request/Response pairs, Success 2 s after
     the first one, internet back about 7 s after "up" (DHCP and IPv6 included).
   - Finding: setting WAN_PORT admin-down makes the socket report POLLERR (`poll event 0x8 on fd 3`), and the process exits
     with status 1. While the port stayed down, systemd restarted it 21 times (RestartSec=2) until the port was up. A
     plain unplug doesn't do this (carrier only). Fixed 2026-12-26 (`9ad7b13`): it
     warns, waits, and resumes; a removed interface still exits. Integration tests only, not real hardware yet.
   - [x] v0.1.0 on the same UXG-Pro, fiber port admin-down 45 s, 2026-12-26: the disabled-port wait worked. Then the first
     relayed Response failed to send, `No buffer space available (os error 105)`, 3 s after the port came up, and the
     process exited. systemd restarted it 10 s later, AT&T asked again, and the login passed: internet back 35 s after
     "up", not 7 s. The kernel log shows the fiber link flapping just before, a likely cause, not proven.
   - [x] v0.1.1 (released 2026-12-26): on ENOBUFS, retry for about 0.2 s, then drop the frame and carry on. Same test on
     the UXG-Pro: login passed, internet back 6 s after "up", no restart. Retries aren't logged, so whether the error
     came back is unknown.
   - [x] Tag v0.1.0: https://github.com/cinderblock/eap-proxy-rs/releases/tag/v0.1.0 (2026-12-26).
7. [x] Linked from the Python fork (`6288f44`) and the blog post (`d162337`), live 2026-12-18. Both said it hadn't run on
   real hardware yet: drop that wording after step 6.
8. [x] README rewritten by Gemini 4 Neon (2026-12-19), checked against the code. It also reworded the link in the
   Python README; the blog sentence stays as is.
9. [x] Picking the right binary: `--self-test` and the README table built 2026-12-20 (Cameron's yes, same day). No
   download script. Tested in WSL; CI runs it for every target.
10. [x] `--router-power CMD` and `--router-off-after` (2026-12-19), in this and the Python version: `CMD off` once the WAN
    has been up 10 minutes, `CMD on` when it's down. Runs in the background; failures warn and retry. 28 unit and 29
    integration tests pass, including one with no link on the gateway's port.
11. [ ] `dist/uxg-outlet.sh` for the UXG-Pro's built-in outlet: written (2026-12-19) and tested against a fake
    `ubios-udapi-client`. Not run on a real UXG yet.

## Proposal: picking the right binary (parts 1 and 2 built 2026-12-20)

Cameron's idea (2026-12-18): a longer README section or a `.sh` tool that finds the right binary, test-runs it, and tries
a few in succession from specific to generic. Reviewed by Gemini 4 Neon on 2026-12-19.

**Recommendation: build 1 and 2, skip the download script.** Almost every `uname -m` maps to exactly one binary, so
there's little to try in succession. The script's hard part would be downloading on BusyBox routers (TLS, CA bundles,
wrong clocks, `noexec`, small flash), for a step people do once, often by `scp` from a laptop. Revisit it if users
report trouble after v0.1.0.

### 1. `eap-proxy --self-test`

No port names. Handled before clap parses anything, and ignores `EAP_PROXY_*`, so a loaded environment file can't point it at real ports or run the power
command. One line per check, after a header with the version and target (a small `build.rs` exports `TARGET`; std only
knows `arm` or `mips`). The last line is `self-test: pass`, `pass (unprivileged)`, or `fail`.

- **CPU:** float maths, float formatting, atomics, and frame parsing and checksums, all kept from being optimized away.
  This catches a missing FPU, SSE2, or MIPS32r2, and ARM kernels without the helpers armv5te needs. `--version` alone
  can pass on those and crash later.
- **System:** clocks, the netlink route dump, and `/sys/class/net`.
- **Sockets (need `CAP_NET_RAW`):** a packet socket on `lo` with the BPF filter, and a raw ICMP socket. Both are opened
  and closed.
- **Safe on a live router:** never sends, never goes promiscuous, never writes the status file, never notifies systemd.
- **Exit codes:** 0 everything passed; 1 something failed; 3 the CPU and system are fine but it lacks `CAP_NET_RAW`
  (`EPERM` or `EACCES` only: a kernel without packet sockets or filters is a 1).
  2 is already clap's usage error.
- CI runs it under QEMU for each target, next to `--version`, and accepts 0 or 3. Try this first: `qemu-user` may not
  translate netlink or socket filters, above all for big-endian MIPS.

### 2. README: one table and a short check

| `uname -m`           | Binary                          | If `--self-test` crashes                                |
| -------------------- | ------------------------------- | ------------------------------------------------------- |
| `x86_64`             | `x86_64`                        |                                                         |
| `i686`               | `i686` (needs SSE2)             | older CPUs aren't supported                             |
| `aarch64`            | `aarch64`, even on a 32-bit OS  |                                                         |
| `armv7l`, `armv8l`   | `armv7…eabihf`                  | `armv7…eabi` (no FPU)                                   |
| `armv6l`             | `arm…eabihf`                    | `armv5te` (no FPU)                                      |
| `armv5tel`, `armv5tejl` | `armv5te`                    |                                                         |
| `riscv64`            | `riscv64gc`                     |                                                         |
| `mips`, `mips64`     | `mips` or `mipsel`, by byte order | pre-MIPS32r2 CPUs aren't supported                    |

Byte order, offline, from the header of a program the router already runs:

```sh
case "$(dd if=/bin/sh bs=1 skip=5 count=1 2>/dev/null)" in
"$(printf '\001')") echo mipsel ;;
"$(printf '\002')") echo mips ;;
*) echo "can't tell" >&2 ;;
esac
```

Then check it against `SHA256SUMS`, `chmod +x`, and run `--self-test`.

### 3. If the download script is ever built

- One binary at a time, not a bundle of all ten. Pin one release tag for both the binary and `SHA256SUMS`.
- `curl`, GNU `wget`, or `uclient-fetch` only: BusyBox `wget` may not verify TLS.
- Pick the hash out of `SHA256SUMS` by name: BusyBox `sha256sum -c` has no `--ignore-missing`.
- Check for `noexec` before downloading, and delete each failed binary before fetching the next.
- Trust only the `self-test:` output plus exit 0 or 3. `ash` may try to run a wrong-CPU binary as a shell script, so its
  exit code means little. A missing ARM kernel helper is a SIGSEGV, not a SIGILL.

Checked here: the targets' CPU features (`rustc --print target-spec-json`: i686 is `pentium4`, armv7 eabihf has
`+vfp3d16`, arm eabihf has `+vfp2`), and the byte-order line on a little-endian PC only. The rest is Neon's general
knowledge. No target covers a `mips64` kernel without 32-bit support.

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
