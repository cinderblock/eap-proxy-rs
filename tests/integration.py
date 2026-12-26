"""Integration tests: the real eap-proxy binary between two veth pairs. Linux only.

Run with tests/run.sh, which builds the binary and runs this inside a throwaway network and mount namespace (no root,
no changes to the host). Ported from the Python eap_proxy v2's suite. Addresses are documentation ranges and MACs are
made up.

    wan0 (fiber port)          <-> nid0 (AT&T's side), with VLAN wan0.2 on top
    rtr0 (AT&T gateway port)   <-> bgw0 (the AT&T gateway's WAN port)

As on UniFi OS, the WAN's default route is only in table 201, not in main.
"""

import json
import os
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

BIN = os.environ.get("EAP_PROXY_BIN", "target/debug/eap-proxy")
ETH_P_PAE = 0x888E
EAP_GROUP = bytes.fromhex("0180c2000003")
RTR_MAC = bytes.fromhex("021111111111")  # the AT&T gateway's WAN port
NID_MAC = bytes.fromhex("022222222222")  # AT&T's authenticator


def run(*args):
    subprocess.run(args, check=True)


def eapol(src, dst, ptype, body=b""):
    frame = dst + src + struct.pack("!HBBH", ETH_P_PAE, 2, ptype, len(body)) + body
    return frame.ljust(60, b"\0")


def eap_start(src=RTR_MAC):
    return eapol(src, EAP_GROUP, 1)


def eap_logoff(src=RTR_MAC):
    return eapol(src, EAP_GROUP, 2)


def eap_request_identity(ident=7):
    return eapol(NID_MAC, RTR_MAC, 0, struct.pack("!BBHB", 1, ident, 5, 1))


def eap_response_identity(ident=7):
    return eapol(RTR_MAC, NID_MAC, 0, struct.pack("!BBHB", 2, ident, 5, 1))


def eap_success(ident=7):
    return eapol(NID_MAC, RTR_MAC, 0, struct.pack("!BBH", 3, ident, 4))


def tag(frame, vlan, pcp=0):
    return frame[:12] + struct.pack("!HH", 0x8100, (pcp << 13) | vlan) + frame[12:]


@unittest.skipUnless(os.environ.get("EAP_PROXY_NETNS") == "1", "run inside tests/run.sh's namespace")
class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run("ip", "link", "set", "lo", "up")
        for a, b in (("wan0", "nid0"), ("rtr0", "bgw0")):
            run("ip", "link", "add", a, "type", "veth", "peer", "name", b)
            run("ip", "link", "set", a, "up")
            run("ip", "link", "set", b, "up")
        run("ip", "link", "add", "link", "wan0", "name", "wan0.2", "type", "vlan", "id", "2")
        run("ip", "link", "set", "wan0.2", "up")
        # The "gateway" is a local address, so pings to it get answered.
        run("ip", "addr", "add", "192.0.2.1/32", "dev", "lo")
        cls.tmp = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.lines = []
        self.proc = None
        self.status = os.path.join(self.tmp.name, "status-%s.json" % self._testMethodName)

    def tearDown(self):
        self.stop()
        for dev in ("wan0", "wan0.2"):
            run("ip", "addr", "flush", "dev", dev)
        subprocess.run(["ip", "route", "flush", "table", "201"], check=False, stderr=subprocess.DEVNULL)
        subprocess.run(["ip", "link", "del", "br9"], check=False, stderr=subprocess.DEVNULL)

    def stop(self):
        if self.proc:
            self.proc.terminate()
            code = self.proc.wait(5)
            self.proc.stderr.close()
            self.proc = None
            return code
        return None

    def wan_up(self, dev="wan0", gateway="192.0.2.1"):
        address = gateway.rsplit(".", 1)[0] + ".10"
        run("ip", "addr", "add", address + "/24", "dev", dev)
        run("ip", "route", "add", "default", "via", gateway, "dev", dev, "table", "201", "metric", "200")

    def start(self, *extra, env=None, ports=("wan0", "rtr0")):
        # Pings go to a local address here, which a socket bound to wan0 can't reach: --no-ping-bind.
        args = ("--status-file", self.status, "--check-interval", "0.3", "--ping-timeout", "200ms", "--no-ping-bind")
        self.proc = subprocess.Popen(
            (BIN,) + args + extra + ports,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        threading.Thread(target=self._read, daemon=True).start()
        self.wait_for("eap-proxy ")

    def _read(self):
        for line in self.proc.stderr:
            self.lines.append(line.rstrip())

    def wait_for(self, text, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if any(text in l for l in self.lines):
                return
            if self.proc.poll() is not None:
                break
            time.sleep(0.05)
        self.fail("no %r in proxy output:\n%s" % (text, "\n".join(self.lines)))

    def read_status(self, timeout=5, until=lambda s: True):
        deadline = time.time() + timeout
        while True:
            try:
                with open(self.status) as f:
                    status = json.load(f)
                if until(status):
                    return status
            except (FileNotFoundError, json.JSONDecodeError):
                pass
            if time.time() > deadline:
                self.fail("status never matched; last lines:\n" + "\n".join(self.lines))
            time.sleep(0.05)

    def sock(self, ifname):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))  # ETH_P_ALL: see tags too
        s.bind((ifname, 0))
        s.settimeout(1.5)
        self.addCleanup(s.close)
        return s

    def recv_eapol(self, s):
        """The next EAPOL frame on `s`, with any VLAN tag the kernel stripped put back in place."""
        while True:
            frame, ancdata, _, addr = s.recvmsg(2048, socket.CMSG_SPACE(32))
            if addr[2] == socket.PACKET_OUTGOING:
                continue
            for level, kind, data in ancdata:
                if level == 263 and kind == 8 and len(data) >= 20:  # SOL_PACKET, PACKET_AUXDATA
                    status, _, _, _, _, tci, _ = struct.unpack("IIIHHHH", data[:20])
                    if status & 0x10:
                        frame = frame[:12] + struct.pack("!HH", 0x8100, tci) + frame[12:]
            if ETH_P_PAE.to_bytes(2, "big") in (frame[12:14], frame[16:18]):
                return frame

    def relayed(self, send_on, recv_on, frame):
        rx = self.sock(recv_on)
        rx.setsockopt(263, 8, 1)
        self.sock(send_on).send(frame)
        return self.recv_eapol(rx)

    def assert_relayed(self, send_on, recv_on, frame):
        self.assertEqual(self.relayed(send_on, recv_on, frame)[:60], frame)

    def assert_not_relayed(self, send_on, recv_on, frame):
        with self.assertRaises(socket.timeout):
            self.relayed(send_on, recv_on, frame)

    # --- Ported from the Python v2 suite ------------------------------------------------------------------------

    def test_wan_down_relays_both_ways(self):
        self.start()
        self.wait_for("WAN down: no default route on wan0")
        self.assert_relayed("bgw0", "nid0", eap_start())
        self.assert_relayed("nid0", "bgw0", eap_request_identity())

    def test_wan_up_drops_router_frames(self):
        self.wan_up()
        self.start()
        self.wait_for("WAN up: wan0 192.0.2.10 via 192.0.2.1 (table 201)")
        self.assert_not_relayed("bgw0", "nid0", eap_start())
        self.wait_for("dropped (WAN is up)")
        self.assert_relayed("nid0", "bgw0", eap_request_identity())

    def test_wan_on_a_vlan_is_found(self):
        self.wan_up(dev="wan0.2")
        self.start()
        self.wait_for("WAN up: wan0.2 192.0.2.10 via 192.0.2.1")
        self.assert_not_relayed("bgw0", "nid0", eap_start())

    def test_wan_up_needs_a_gateway_that_answers(self):
        self.wan_up(gateway="198.51.100.1")
        self.start()
        self.wait_for("WAN down: 198.51.100.1 doesn't answer a ping")
        self.assert_relayed("bgw0", "nid0", eap_start())

    def test_wan_goes_up_later(self):
        self.start()
        self.wait_for("WAN down")
        self.wan_up()
        self.wait_for("WAN up: wan0")
        self.wait_for("resolved: no default route")

    def test_relay_always(self):
        self.wan_up()
        self.start("--relay-always")
        self.wait_for("WAN up")
        self.assert_relayed("bgw0", "nid0", eap_start())

    def test_logoff_dropped_unless_asked(self):
        self.start()
        self.assert_not_relayed("bgw0", "nid0", eap_logoff())
        self.wait_for("dropped (logoff)")
        self.stop()
        self.lines = []
        self.start("--relay-logoff")
        self.wait_for("--relay-logoff: a logoff")
        self.assert_relayed("bgw0", "nid0", eap_logoff())

    def test_router_port_in_a_bridge_warns(self):
        run("ip", "link", "add", "br9", "type", "bridge")
        run("ip", "link", "set", "rtr0", "master", "br9")
        self.start()
        self.wait_for("rtr0 is in bridge br9")
        status = self.read_status(until=lambda s: s["warnings"])
        self.assertTrue(any("bridge br9" in w for w in status["warnings"]))
        run("ip", "link", "set", "rtr0", "nomaster")
        self.wait_for("resolved: rtr0 is in bridge br9")

    def test_mac_clone_mismatch_warns(self):
        run("ip", "link", "set", "wan0", "address", "02:33:33:33:33:33")
        self.start()
        self.assert_relayed("bgw0", "nid0", eap_start())
        self.wait_for("wan0 has MAC 02:33:33:33:33:33 but the AT&T gateway's is 02:11:11:11:11:11")
        run("ip", "link", "set", "wan0", "address", "02:11:11:11:11:11")
        self.assert_relayed("bgw0", "nid0", eap_start())
        self.wait_for("resolved: wan0 has MAC")

    def test_status_file(self):
        self.wan_up()
        self.start()
        self.assert_relayed("nid0", "bgw0", eap_success())
        status = self.read_status(until=lambda s: s["last_success"])
        self.assertEqual(status["wan"]["dev"], "wan0")
        self.assertTrue(status["wan"]["up"])
        self.assertEqual(status["last_relay"]["from"], "wan0")
        self.assertEqual(status["last_relay"]["frame"], "EAP packet Success id 7")
        self.assertEqual(status["warnings"], [])
        self.assertEqual(status["counters"]["relayed_from_wan"], 1)

    def test_systemd_ready_and_watchdog(self):
        path = os.path.join(self.tmp.name, "notify")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        listener.bind(path)
        self.addCleanup(listener.close)
        listener.settimeout(3)
        env = dict(os.environ, NOTIFY_SOCKET=path, WATCHDOG_USEC="200000")
        self.start(env=env)
        messages = []
        while sum(m == "WATCHDOG=1" for m in messages) < 3:
            messages.append(listener.recv(1024).decode())
        self.assertIn("READY=1", messages)
        self.assertTrue(any(m.startswith("STATUS=WAN down") for m in messages))

    def test_journal_priorities(self):
        # JOURNAL_STREAM must name stderr's own device and inode to count.
        r, w = os.pipe()
        st = os.fstat(w)
        env = dict(os.environ, JOURNAL_STREAM="%d:%d" % (st.st_dev, st.st_ino))
        self.proc = subprocess.Popen(
            (BIN, "--status-file", self.status, "--check-interval", "0.3", "wan0", "rtr0"),
            stderr=w,
            env=env,
        )
        os.close(w)
        self.proc.stderr = os.fdopen(r)
        threading.Thread(target=self._read, daemon=True).start()
        self.wait_for("<4>WAN down")
        self.wait_for("<3>no default route on wan0")

    def test_sigterm_while_logging_exits(self):
        tx = self.sock("nid0")
        for _ in range(20):
            self.lines = []
            self.start()
            stop = threading.Event()

            def flood():
                while not stop.is_set():
                    tx.send(eap_request_identity())

            t = threading.Thread(target=flood)
            t.start()
            time.sleep(0.05)
            try:
                self.assertEqual(self.stop(), 0)
            finally:
                stop.set()
                t.join()

    # --- AT&T gateway power (both versions) ---

    def power_script(self, body=""):
        """A --router-power command that appends its argument to a file."""
        log = os.path.join(self.tmp.name, self._testMethodName + ".power")
        path = log + ".sh"
        with open(path, "w") as f:
            f.write("#!/bin/sh\necho \"$1\" >> '%s'\n%s\n" % (log, body))
        os.chmod(path, 0o755)

        def ran():
            try:
                with open(log) as f:
                    return f.read().split()
            except FileNotFoundError:
                return []

        return path, ran

    def test_router_power_follows_the_wan(self):
        path, ran = self.power_script()
        self.start("--router-power", path, "--router-off-after", "1")
        self.wait_for("the AT&T gateway is on")
        self.read_status(until=lambda s: s["router_power"] == "on")
        self.wan_up()
        self.wait_for("WAN up: wan0")
        self.assertEqual(ran(), ["on"])  # not off yet: the WAN has only just come up
        self.wait_for("the AT&T gateway is off")
        self.read_status(until=lambda s: s["router_power"] == "off")
        self.lines = []
        run("ip", "addr", "flush", "dev", "wan0")
        self.wait_for("the AT&T gateway is on")
        self.assertEqual(ran(), ["on", "off", "on"])

    def test_router_power_failure_warns_and_relay_goes_on(self):
        path, _ = self.power_script("exit 3")
        self.start("--router-power", path)
        self.wait_for("switching the AT&T gateway's power:")
        status = self.read_status(until=lambda s: s["warnings"])
        self.assertIsNone(status["router_power"])
        self.assert_relayed("bgw0", "nid0", eap_start())

    def test_slow_router_power_does_not_hold_up_the_relay(self):
        path, _ = self.power_script("exec sleep 5")
        self.start("--router-power", path)
        self.wait_for("turning the AT&T gateway on")
        self.assert_relayed("bgw0", "nid0", eap_start())

    def test_gateway_powered_off_has_no_link(self):
        self.addCleanup(run, "ip", "link", "set", "bgw0", "up")
        self.start()
        run("ip", "link", "set", "bgw0", "down")  # rtr0 loses carrier
        self.sock("nid0").send(eap_request_identity())
        self.wait_for("Request id 7")
        run("ip", "link", "set", "bgw0", "up")
        time.sleep(0.5)
        self.assert_relayed("bgw0", "nid0", eap_start())

    # --- Disabled ports (Rust version) ---

    def disable(self, dev):
        self.addCleanup(run, "ip", "link", "set", dev, "up")
        run("ip", "link", "set", dev, "down")

    def test_disabled_port_is_waited_for(self):
        for dev in ("wan0", "rtr0"):
            with self.subTest(dev):
                self.lines = []
                self.start()
                self.assert_relayed("bgw0", "nid0", eap_start())
                self.disable(dev)
                self.wait_for(dev + " is disabled")
                self.read_status(until=lambda s: any("disabled" in w for w in s["warnings"]))
                time.sleep(1.5)
                self.assertIsNone(self.proc.poll())
                run("ip", "link", "set", dev, "up")
                self.wait_for("resolved: %s is disabled" % dev)
                time.sleep(0.5)
                self.assert_relayed("bgw0", "nid0", eap_start())
                self.assert_relayed("nid0", "bgw0", eap_request_identity())
                self.assertEqual(self.stop(), 0)

    def test_frame_for_a_disabled_port_is_dropped(self):
        # veth takes a disabled port's peer down too, but not the other pair.
        self.start()
        self.disable("wan0")
        self.wait_for("wan0 is disabled")
        self.sock("bgw0").send(eap_start())
        self.wait_for("dropped (port disabled)")
        self.assertIsNone(self.proc.poll())

    def test_full_transmit_queue_drops_the_frame(self):
        run("tc", "qdisc", "add", "dev", "wan0", "root", "pfifo", "limit", "0")  # refuses every frame: ENOBUFS
        self.addCleanup(
            subprocess.run, ["tc", "qdisc", "del", "dev", "wan0", "root"], check=False, stderr=subprocess.DEVNULL
        )
        self.start()
        self.sock("bgw0").send(eap_start())
        self.wait_for("dropped (transmit queue full)")
        run("tc", "qdisc", "del", "dev", "wan0", "root")
        self.assert_relayed("bgw0", "nid0", eap_start())
        self.assertIsNone(self.proc.poll())

    def test_starts_with_a_disabled_port(self):
        self.disable("wan0")
        self.start()
        self.wait_for("wan0 is disabled")
        run("ip", "link", "set", "wan0", "up")
        self.wait_for("resolved: wan0 is disabled")
        time.sleep(0.5)
        self.assert_relayed("bgw0", "nid0", eap_start())
        self.assert_relayed("nid0", "bgw0", eap_request_identity())

    def test_removed_port_exits(self):
        run("ip", "link", "add", "gone0", "type", "veth", "peer", "name", "gone1")
        run("ip", "link", "set", "gone0", "up")
        self.start(ports=("wan0", "gone0"))
        run("ip", "link", "del", "gone0")
        self.assertEqual(self.proc.wait(5), 1)
        self.proc.stderr.close()
        self.proc = None

    # --- New in the Rust version ----------------------------------------------------------------------------------

    def test_responses_relayed_while_up(self):
        self.wan_up()
        self.start("--when-wan-up", "responses")
        self.wait_for("WAN up")
        self.assert_relayed("bgw0", "nid0", eap_response_identity())
        self.assert_not_relayed("bgw0", "nid0", eap_start())

    def test_tx_vlan_tags_frames(self):
        self.start("--wan-tx-vlan", "0", "--tx-pcp", "3")
        got = self.relayed("bgw0", "nid0", eap_start())
        self.assertEqual(got[12:16], struct.pack("!HH", 0x8100, 3 << 13))
        self.assertEqual(got[16:60], eap_start()[12:56])

    def test_tagged_input_relayed_untagged_by_default(self):
        self.start()
        got = self.relayed("nid0", "bgw0", tag(eap_request_identity(), 0, 3))
        self.assertEqual(got[:60], eap_request_identity())

    def test_rx_vlan_filter(self):
        self.start("--wan-rx-vlan", "untagged")
        self.assert_not_relayed("nid0", "bgw0", tag(eap_request_identity(), 0))
        self.wait_for("dropped (--wan-rx-vlan)")
        self.assert_relayed("nid0", "bgw0", eap_request_identity())

    def test_keep_preserves_the_tag(self):
        self.start("--router-tx-vlan", "keep")
        self.wait_for("VLAN-aware sockets")
        got = self.relayed("nid0", "bgw0", tag(eap_request_identity(), 0, 3))
        self.assertEqual(got[12:16], struct.pack("!HH", 0x8100, 3 << 13))

    def test_vlan_aware_ignores_other_traffic(self):
        self.start("--vlan-aware", "--hexdump")
        rx = self.sock("bgw0")
        self.sock("nid0").send(bytes.fromhex("ffffffffffff") + NID_MAC + bytes.fromhex("0806") + bytes(46))  # ARP
        self.assert_relayed("nid0", "bgw0", eap_request_identity())
        self.assertFalse(any("0806" in l[40:] and "bytes:" in l for l in self.lines))
        rx.close()

    def test_dry_run_sends_nothing(self):
        self.start("--dry-run")
        self.assert_not_relayed("nid0", "bgw0", eap_request_identity())
        self.wait_for("(dry run: not sent)")

    def test_ping_ip_replaces_the_gateway(self):
        self.wan_up(gateway="198.51.100.1")
        self.start("--ping-ip", "192.0.2.1")
        self.wait_for("WAN up: wan0")

    def test_no_ping(self):
        self.wan_up(gateway="198.51.100.1")
        self.start("--no-ping")
        self.wait_for("WAN up: wan0")

    def test_json_logs(self):
        self.start("--log-format", "json")
        self.wait_for('"msg":"WAN down')
        line = next(l for l in self.lines if "WAN down" in l)
        self.assertEqual(json.loads(line)["level"], "warn")

    def test_missing_interface_waits_then_fails(self):
        proc = subprocess.run(
            (BIN, "--wait-ifaces", "300ms", "nope0", "rtr0"), stderr=subprocess.PIPE, text=True, timeout=10
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("no such interface: nope0", proc.stderr)

    def self_test(self, *extra, prefix=()):
        # Settings that would stop a normal start: --self-test must not read them.
        env = dict(os.environ, EAP_PROXY_WHEN_WAN_UP="nonsense", EAP_PROXY_STATUS_FILE=self.status)
        return subprocess.run(
            (*prefix, BIN, "--self-test", *extra), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            timeout=10, env=env,
        )

    def test_self_test(self):
        proc = self.self_test()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout.splitlines()[-1], "self-test: pass")
        self.assertFalse(os.path.exists(self.status))

    def test_self_test_without_cap_net_raw(self):
        proc = self.self_test(prefix=("setpriv", "--inh-caps=-net_raw", "--bounding-set=-net_raw"))
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)
        self.assertIn("cpu: ok\nsystem: ok\n", proc.stdout)
        self.assertIn("self-test: pass (unprivileged)", proc.stdout)

    def test_self_test_takes_nothing_else(self):
        self.assertEqual(self.self_test("wan0", "rtr0").returncode, 2)

    def test_same_port_twice(self):
        proc = subprocess.run((BIN, "wan0", "wan0"), stderr=subprocess.PIPE, text=True, timeout=10)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("must differ", proc.stderr)


if __name__ == "__main__":
    unittest.main()
