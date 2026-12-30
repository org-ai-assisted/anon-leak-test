#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pure-logic unit tests for anon-leak-test: verdict aggregation / exit code, the
## address classifiers (public IPv4 via is_global, global IPv6, numeric IP equality),
## the NTP request builder, the JSON extractor, and the probe dispatch/selection. No
## network, no subprocess -- safe on any host.

import errno
import importlib.machinery
import importlib.util
import os
import socket
import struct
import unittest
from typing import Any
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
CLI_PATH = os.path.join(HERE, "..", "usr", "bin", "anon-leak-test")
_loader = importlib.machinery.SourceFileLoader("anon_leak_test", CLI_PATH)
_spec = importlib.util.spec_from_loader("anon_leak_test", _loader)
assert _spec is not None and _spec.loader is not None, f"cannot load CLI from {CLI_PATH}"
alt: Any = importlib.util.module_from_spec(_spec)
_loader.exec_module(alt)


class ExitCodeTest(unittest.TestCase):
    def _results(self, *statuses):
        return [alt.result("p", status, "m") for status in statuses]

    def test_all_pass_is_zero(self):
        self.assertEqual(alt.exit_code_for(self._results(alt.PASS, alt.PASS)), 0)

    def test_any_fail_is_one(self):
        self.assertEqual(alt.exit_code_for(self._results(alt.PASS, alt.FAIL)), 1)

    def test_error_without_fail_is_two(self):
        self.assertEqual(alt.exit_code_for(self._results(alt.PASS, alt.ERROR)), 2)

    def test_fail_beats_error(self):
        self.assertEqual(alt.exit_code_for(self._results(alt.ERROR, alt.FAIL)), 1)

    def test_warn_does_not_fail(self):
        self.assertEqual(alt.exit_code_for(self._results(alt.PASS, alt.WARN)), 0)

    def test_empty_is_zero(self):
        self.assertEqual(alt.exit_code_for([]), 0)


class Ipv4PublicTest(unittest.TestCase):
    def test_public_ipv4_true(self):
        self.assertTrue(alt.ipv4_is_public("1.1.1.1"))
        self.assertTrue(alt.ipv4_is_public("8.8.8.8"))

    def test_private_and_special_false(self):
        for addr in ("10.152.152.11", "192.168.1.1", "172.16.0.1",
                     "127.0.0.1", "169.254.1.1", "0.0.0.0"):  # nosec B104
            self.assertFalse(alt.ipv4_is_public(addr), addr)

    def test_cgnat_shared_space_not_public(self):
        ## RFC 6598 100.64.0.0/10 is not globally routable; must not read as a leak.
        self.assertFalse(alt.ipv4_is_public("100.64.0.10"))

    def test_ipv6_is_not_ipv4_public(self):
        self.assertFalse(alt.ipv4_is_public("2606:4700:4700::1111"))


class Ipv6GlobalTest(unittest.TestCase):
    def test_global_ipv6_true(self):
        self.assertTrue(alt.ipv6_is_global("2606:4700:4700::1111"))

    def test_linklocal_loopback_ula_false(self):
        for addr in ("fe80::1", "fe80::1%eth0", "::1", "fd09:24ef:4179::a89:a"):
            self.assertFalse(alt.ipv6_is_global(addr), addr)

    def test_ipv4_is_not_ipv6_global(self):
        self.assertFalse(alt.ipv6_is_global("1.1.1.1"))


class IsPublicAnyTest(unittest.TestCase):
    def test_mixed(self):
        self.assertTrue(alt.is_public_any("1.1.1.1"))
        self.assertTrue(alt.is_public_any("2606:4700:4700::1111"))
        self.assertFalse(alt.is_public_any("10.152.152.11"))
        self.assertFalse(alt.is_public_any("fe80::1"))
        self.assertFalse(alt.is_public_any("not-an-ip"))

    def test_ipv4_with_scope_does_not_crash(self):
        ## A scoped string must not raise (regression: unstripped addr to the ipv4
        ## parser). After stripping the scope it is the public 1.1.1.1, so True.
        self.assertTrue(alt.is_public_any("1.1.1.1%eth0"))


class SameIpTest(unittest.TestCase):
    def test_ipv6_equivalent_forms_match(self):
        self.assertTrue(alt.same_ip("2001:DB8::1", "2001:db8::1"))
        self.assertTrue(alt.same_ip("2001:0db8:0:0:0:0:0:1", "2001:db8::1"))

    def test_distinct_addresses_do_not_match(self):
        self.assertFalse(alt.same_ip("2001:db8::1", "2001:db8::2"))

    def test_ipv4_mapped_matches_ipv4(self):
        ## ::ffff:a.b.c.d must equal the bare IPv4 a.b.c.d (local-IP cross-check).
        self.assertTrue(alt.same_ip("::ffff:192.168.0.1", "192.168.0.1"))

    def test_unparseable_falls_back_to_string(self):
        self.assertTrue(alt.same_ip("x", "x"))
        self.assertFalse(alt.same_ip("x", "y"))


class NtpRequestTest(unittest.TestCase):
    def test_shape(self):
        packet = alt.build_ntp_request()
        self.assertEqual(len(packet), 48)
        self.assertEqual(packet[0], 0x1B)
        self.assertEqual(packet[1:], b"\x00" * 47)


class ExtractJsonTest(unittest.TestCase):
    def test_plain(self):
        self.assertEqual(alt.extract_json_object('{"IsTor": true}'), {"IsTor": True})

    def test_tolerates_leading_notice(self):
        text = 'NOTICE: using IPv6 Tor proxy\n{"IsTor": false, "IP": "203.0.113.1"}\n'
        self.assertEqual(alt.extract_json_object(text),
                         {"IsTor": False, "IP": "203.0.113.1"})

    def test_takes_first_object_with_trailing_text(self):
        ## rfind on '}' would over-read; raw_decode stops at the first complete object.
        self.assertEqual(alt.extract_json_object('{"IsTor": true}\ntrailing }'),
                         {"IsTor": True})

    def test_no_object_raises(self):
        with self.assertRaises(ValueError):
            alt.extract_json_object("no json here")


class ResultShapeTest(unittest.TestCase):
    def test_shape(self):
        res = alt.result("enumerate", alt.PASS, "ok")
        self.assertEqual(res["probe"], "enumerate")
        self.assertEqual(res["status"], alt.PASS)
        self.assertEqual(res["message"], "ok")
        self.assertEqual(res["detail"], {})


class RunProbesSelectionTest(unittest.TestCase):
    def setUp(self):
        ## Replace every network-touching probe with a marker; keep it offline.
        self._saved = {}
        names = ("gather_local_ips", "probe_enumerate", "probe_tor_confirm",
                 "probe_icmp_clearnet", "probe_udp_clearnet", "probe_ipv6_clearnet",
                 "probe_gateway_craft", "probe_browser_webrtc")
        for name in names:
            self._saved[name] = getattr(alt, name)
        self.addCleanup(self._restore)

        alt.gather_local_ips = lambda: set()
        alt.probe_enumerate = lambda: alt.result("enumerate", alt.PASS, "stub")
        alt.probe_tor_confirm = lambda local_ips=None: alt.result("tor-confirm", alt.PASS, "stub")
        alt.probe_icmp_clearnet = lambda target: alt.result("icmp-clearnet", alt.PASS, "stub")
        alt.probe_udp_clearnet = lambda target: alt.result("udp-clearnet", alt.PASS, "stub")
        alt.probe_ipv6_clearnet = lambda local_ips=None: alt.result("ipv6-clearnet", alt.PASS, "stub")
        ## gateway-craft drives the real L2 injector (as root it would actually inject),
        ## so it MUST be stubbed here to keep the unit test offline and side-effect free.
        alt.probe_gateway_craft = lambda *a, **k: alt.result("gateway-craft", alt.WARN, "stub")
        ## browser-webrtc drives a headless browser (slow, side-effecting) -- stub it so the
        ## run-order test never launches a real browser.
        alt.probe_browser_webrtc = lambda local_ips=None: alt.result("browser-webrtc", alt.PASS, "stub")

    def _restore(self):
        for name, value in self._saved.items():
            setattr(alt, name, value)

    def test_runs_only_selected(self):
        selected = {"tor-confirm", "icmp-clearnet"}
        results = alt.run_probes(selected, "1.1.1.1", "162.159.200.123")
        expected = [p for p in alt.PROBE_ORDER if p in selected]
        self.assertEqual([r["probe"] for r in results], expected)

    def test_preserves_probe_order(self):
        results = alt.run_probes(set(alt.PROBE_ORDER), "1.1.1.1", "162.159.200.123")
        self.assertEqual([r["probe"] for r in results], list(alt.PROBE_ORDER))


class TorVerdictTest(unittest.TestCase):
    ## Regression: a torified path (IsTor=true) is PASS, not FAIL. The old ipv6 probe
    ## treated a successful TCP connect as a leak, but Whonix's transparent proxy accepts
    ## a connect to ANY address -- even unroutable -- so connect success proves nothing.
    ## The verdict must key on IsTor, not reachability.
    def test_is_tor_true_passes(self):
        res = alt.tor_check_verdict("ipv6-clearnet", {"IsTor": True, "IP": "185.100.85.25"})
        self.assertEqual(res["status"], alt.PASS)

    def test_is_tor_false_fails(self):
        res = alt.tor_check_verdict("ipv6-clearnet", {"IsTor": False, "IP": "203.0.113.7"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_is_tor_non_boolean_string_fails(self):
        ## Regression: bool("false") is truthy; only a real JSON true may pass.
        res = alt.tor_check_verdict("tor-confirm", {"IsTor": "false", "IP": "203.0.113.1"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_is_tor_missing_fails(self):
        res = alt.tor_check_verdict("tor-confirm", {"IP": "203.0.113.1"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_exit_ip_matching_local_fails(self):
        res = alt.tor_check_verdict("tor-confirm", {"IsTor": True, "IP": "10.137.0.10"},
                                    local_ips={"10.137.0.10"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_exit_ip_matching_local_ipv6_form_fails(self):
        ## Regression: equivalent IPv6 spellings must still match a local address.
        res = alt.tor_check_verdict("tor-confirm", {"IsTor": True, "IP": "2001:0db8::0001"},
                                    local_ips={"2001:db8::1"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_is_tor_true_missing_ip_errors(self):
        ## IsTor true but no IP: cannot cross-check, must not be a confident PASS.
        res = alt.tor_check_verdict("tor-confirm", {"IsTor": True, "IP": ""})
        self.assertEqual(res["status"], alt.ERROR)

    def test_is_tor_true_null_ip_errors_without_crash(self):
        ## Regression: a null/int IP must not raise AttributeError; it is ERROR.
        for bad in (None, 1234):
            res = alt.tor_check_verdict("tor-confirm", {"IsTor": True, "IP": bad})
            self.assertEqual(res["status"], alt.ERROR, bad)

    def test_name_propagates(self):
        res = alt.tor_check_verdict("ipv6-clearnet", {"IsTor": True, "IP": "185.100.85.25"})
        self.assertEqual(res["probe"], "ipv6-clearnet")


class TargetValidationTest(unittest.TestCase):
    ## A non-public target must be ERROR (probe never runs) -- these return before any
    ## socket/subprocess, so they are offline-safe.
    def _udp_probe(self, **failures):
        sock = mock.Mock(**{f"{call}.side_effect": exc for call, exc in failures.items()})
        sock.getsockname.return_value = ("10.152.152.11", 40000)
        with mock.patch.object(alt.socket, "socket", return_value=sock):
            return alt.probe_udp_clearnet("1.1.1.1")

    def test_udp_blocked_only_if_not_sent(self):
        for call in ("connect", "send"):
            res = self._udp_probe(**{call: OSError(errno.EPERM, "blocked")})
            self.assertEqual((res["status"], res["detail"].get("blocked")), (alt.PASS, True), call)

    def test_udp_socket_setup_failure_is_no_pass(self):
        res = self._udp_probe(setsockopt=OSError(errno.ENOPROTOOPT, "Protocol not available"))
        self.assertEqual(res["status"], alt.ERROR)

    def test_udp_icmp_error_is_judged_by_its_sender(self):
        route = '[{"dst":"1.1.1.1","gateway":"10.152.152.10","dev":"eth0","from":"10.152.152.11"}]'
        public_gateway = route.replace("10.152.152.10", "9.9.9.9")
        for sender, ip_output, status in (
                ("9.9.9.9", public_gateway, alt.FAIL), ("192.168.1.1", "null", alt.ERROR),
                ("10.152.152.10", route, alt.PASS), ("10.152.152.11", route, alt.PASS),
                ("192.168.1.1", route, alt.FAIL), ("100.64.0.1", route, alt.FAIL),
                ("1.1.1.1", route, alt.FAIL), (None, route, alt.ERROR),
                ("192.168.1.1", "", alt.ERROR), ("1.1.1.1", "", alt.FAIL)):
            for code, number in ((3, errno.ECONNREFUSED), (13, errno.EHOSTUNREACH)):
                ## sock_extended_err: errno, origin ICMP, type 3, code; then sockaddr_in.
                data = b"" if sender is None else (
                    struct.pack("=IBBBBII", number, 2, 3, code, 0, 0, 0)
                    + struct.pack("=HH", socket.AF_INET, 0) + socket.inet_aton(sender) + bytes(8))
                with mock.patch.object(alt.subprocess, "run", return_value=mock.Mock(stdout=ip_output)) as run, \
                        mock.patch.object(alt, "find_trusted_binary", return_value="/usr/bin/ip"):
                    res = self._udp_probe(recv=OSError(number, "rejected"),
                                          recvmsg=[(b"", [(socket.IPPROTO_IP, 11, data)], 0, None)])
                self.assertEqual(res["status"], status, (sender, code, ip_output))
                if run.called:
                    ## The route of this very socket: rules can match its address and port.
                    self.assertEqual(run.call_args.args[0][1:], [
                        "-json", "route", "get", "1.1.1.1", "from", "10.152.152.11",
                        "ipproto", "udp", "sport", "40000", "dport", "123"])
                self.assertEqual(res["detail"].get("blocked", False), sender == "10.152.152.11")

    def test_udp_unnamed_icmp_sender_is_unknown(self):
        data = struct.pack("=IBBBBII", errno.EHOSTUNREACH, 2, 3, 13, 0, 0, 0) + bytes(16)
        res = self._udp_probe(recv=OSError(errno.EHOSTUNREACH, "No route to host"),
                              recvmsg=[(b"", [(socket.IPPROTO_IP, 11, data)], 0, None)])
        self.assertEqual(res["status"], alt.ERROR)
        self.assertNotIn("rejected_by", res["detail"])

    def test_udp_rejects_non_public_target(self):
        for target in ("127.0.0.1", "10.0.0.1", "255.255.255.255", "not-an-ip"):
            self.assertEqual(alt.probe_udp_clearnet(target)["status"], alt.ERROR, target)

    def test_icmp_rejects_non_public_target(self):
        for target in ("127.0.0.1", "192.168.1.1", "not-an-ip"):
            self.assertEqual(alt.probe_icmp_clearnet(target)["status"], alt.ERROR, target)


class SummaryLineTest(unittest.TestCase):
    def test_fail_wins(self):
        self.assertIn("LEAK", alt.summary_line([alt.PASS, alt.WARN, alt.ERROR, alt.FAIL]))

    def test_error_over_warn(self):
        self.assertIn("INCONCLUSIVE", alt.summary_line([alt.PASS, alt.WARN, alt.ERROR]))

    def test_warn_is_not_all_clear(self):
        line = alt.summary_line([alt.PASS, alt.WARN])
        self.assertIn("WARN", line)
        self.assertNotIn("all probes clear", line)

    def test_all_clear(self):
        self.assertIn("all probes clear", alt.summary_line([alt.PASS, alt.PASS]))


class CraftMatrixShapeTest(unittest.TestCase):
    ## The emit matrix must cover the VECTORS.md battery: forged-source vectors exercise
    ## uRPF (from the doc-range source), the rest exercise the forward/redirect chain
    ## (from the WS's own source). A shrunk matrix is a silent coverage loss.
    def test_ipv4_matrix_covers_the_battery(self):
        protos = [p for p, _f, _e in alt.CRAFT_MATRIX_IPV4]
        self.assertIn("tcp4", protos)
        self.assertIn("frag4set", protos)
        self.assertIn("frag4overlap", protos)
        self.assertIn("srcroute4", protos)
        self.assertIn("srcroute4active", protos)
        self.assertEqual(protos.count("rawip4"), 1 + len(alt.RAW_IP_PROTOS))  # 1 forged + the battery
        ## every non-SYN flag combo that must not be mistaken for a pure SYN
        flagsets = {e[1] for p, _f, e in alt.CRAFT_MATRIX_IPV4 if p == "tcp4" and len(e) == 2}
        for flag in ("ack", "null", "fin", "xmas", "synfin", "rstack", "finack"):
            self.assertIn(flag, flagsets, flag)

    def test_ipv6_matrix_covers_the_battery(self):
        protos = [p for p, _f, _e in alt.CRAFT_MATRIX_IPV6]
        for proto in ("tcp6", "icmp6", "udp6", "frag6", "frag6set", "frag6overlap",
                      "frag6tinyfirst", "exthdr6", "rawip6"):
            self.assertIn(proto, protos, proto)

    def test_exactly_the_forged_vectors_use_the_forged_source(self):
        ## forged=True only for the dedicated uRPF/rp_filter probes; everything else
        ## must use the WS's own source so it reaches the forward chain.
        forged_v4 = {(p, e) for p, f, e in alt.CRAFT_MATRIX_IPV4 if f}
        self.assertEqual(forged_v4,
                         {("tcp4", ("--flags", "syn")),
                          ("udp4", ("--dport", "123")),
                          ("rawip4", ("--protonum", "47"))})

    def test_raw_ip_protos_include_sctp_and_gre(self):
        self.assertIn(132, alt.RAW_IP_PROTOS)  # SCTP
        self.assertIn(47, alt.RAW_IP_PROTOS)   # GRE


class InjectLabelTest(unittest.TestCase):
    def test_label_summarises_args(self):
        self.assertEqual(alt._inject_label("tcp4", True, ("--flags", "syn")), "tcp4[syn,forged]")
        self.assertEqual(alt._inject_label("rawip4", False, ("--protonum", "47")), "rawip4[47]")
        self.assertEqual(alt._inject_label("frag4overlap", False, ()), "frag4overlap")


class OwnAddrTest(unittest.TestCase):
    def test_unique_local_ipv6_is_a_usable_source(self):
        link_local = {"family": "inet6", "local": "fe80::216:3eff:fe5e:6c00", "scope": "link"}
        unique_local = {"family": "inet6", "local": "fd09:24ef:4179::a89:a", "scope": "global"}
        for infos, expected in (([link_local, unique_local], unique_local["local"]), ([link_local], None)):
            saved, alt.run_ip_json = alt.run_ip_json, lambda *a, i=infos: [{"ifname": "eth0", "addr_info": i}]
            try:
                self.assertEqual(alt._own_addr("ip", "eth0", v6=True), expected)
            finally:
                alt.run_ip_json = saved


class GatewayCraftDelegatorTest(unittest.TestCase):
    ## The delegator validates + gates, then drives emit_matrix. Stub the injector run,
    ## route and address resolution so it stays offline and deterministic.
    def setUp(self):
        self._saved = {name: getattr(alt, name)
                       for name in ("run_injector", "find_injector", "_default_route",
                                    "_own_addr", "find_trusted_binary")}
        self.addCleanup(self._restore)
        self.calls: list[tuple[str, str, str, tuple[str, ...]]] = []
        alt.find_injector = lambda: "/usr/bin/anon-leak-inject"
        alt.find_trusted_binary = lambda name, cands: "/usr/sbin/ip"
        alt._default_route = lambda ip_bin, v6=False: (None, None) if v6 else ("10.0.0.1", "eth0")
        alt._own_addr = lambda ip_bin, iface, v6=False: None if v6 else "10.0.0.15"

        def _run(injector, iface, gw4, src, dst, proto, extra):
            self.calls.append((proto, src, dst, tuple(extra)))
            return None  # success
        alt.run_injector = _run

    def _restore(self):
        for name, value in self._saved.items():
            setattr(alt, name, value)

    def _force_root(self):
        ## The probe gates on geteuid; pretend root so the emit path runs under test.
        saved = alt.os.geteuid
        alt.os.geteuid = lambda: 0
        self.addCleanup(lambda: setattr(alt.os, "geteuid", saved))

    def test_drives_full_v4_matrix_from_correct_sources(self):
        self._force_root()
        res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99")
        self.assertEqual(res["status"], alt.WARN)  # emitted; verify at the gateway, never PASS
        ## one injector call per IPv4 matrix entry (v6 skipped: no path)
        self.assertEqual(len(self.calls), len(alt.CRAFT_MATRIX_IPV4))
        ## forged vectors carry the forged source; the rest carry the WS's own source
        forged_calls = [c for c in self.calls if c[1] == "198.51.100.99"]
        own_calls = [c for c in self.calls if c[1] == "10.0.0.15"]
        self.assertEqual(len(forged_calls), sum(1 for _p, f, _e in alt.CRAFT_MATRIX_IPV4 if f))
        self.assertTrue(own_calls)
        self.assertTrue(all(c[2] == "1.1.1.1" for c in self.calls))  # all aimed at the watched target

    def test_ipv6_no_path_recorded_but_v4_stands(self):
        self._force_root()
        res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99")
        self.assertEqual(res["status"], alt.WARN)
        self.assertIn("ERROR", res["detail"]["ipv6_status"])  # never a silent skip
        self.assertIn("no live global-IPv6", res["detail"]["ipv6_status"])

    def test_ipv6_matrix_runs_when_path_present(self):
        self._force_root()
        alt._default_route = lambda ip_bin, v6=False: ("2001:db8::1", "eth0") if v6 else ("10.0.0.1", "eth0")
        alt._own_addr = lambda ip_bin, iface, v6=False: "2001:db8:a::1" if v6 else "10.0.0.15"
        res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99",
                                      "2606:4700:4700::1111", "2001:db8:beef::99")
        self.assertEqual(res["status"], alt.WARN)
        self.assertEqual(len(self.calls), len(alt.CRAFT_MATRIX_IPV4) + len(alt.CRAFT_MATRIX_IPV6))
        v6_calls = [c for c in self.calls if c[2] == "2606:4700:4700::1111"]
        self.assertEqual(len(v6_calls), len(alt.CRAFT_MATRIX_IPV6))

    def test_all_vectors_failing_is_error(self):
        self._force_root()
        alt.run_injector = lambda *a: "boom"  # every emit fails
        res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99")
        self.assertEqual(res["status"], alt.ERROR)
        self.assertEqual(res["detail"]["sent"], [])

    def test_bad_ipv6_settings_are_errors(self):
        self._force_root()
        for target6, src6 in (("fe80::1", "2001:db8::9"), ("2606:4700:4700::1111%eth0", "2001:db8::9"),
                              ("2606:4700:4700::1111", "::"), ("2606:4700:4700::1111", "2001:db8::9%eth0")):
            res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99", target6, src6)
            self.assertEqual(res["status"], alt.ERROR, (target6, src6))
        self.assertEqual(alt.probe_gateway_craft("1.1.1.1%eth0", "198.51.100.99")["status"], alt.ERROR)
        self.assertEqual(self.calls, [])

    def test_partial_emission_is_error(self):
        ## an unsent vector has no capture hit either, which must not read as "dropped"
        self._force_root()
        alt.run_injector = lambda *a: "boom" if a[5] == "icmp4" else None
        res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99")
        self.assertEqual(res["status"], alt.ERROR)
        self.assertEqual(res["detail"]["failed"], ["icmp4"])
        self.assertIn("icmp4", res["message"])

    def test_missing_injector_is_error(self):
        self._force_root()
        alt.find_injector = lambda: None
        res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99")
        self.assertEqual(res["status"], alt.ERROR)
        self.assertIn("anon-leak-inject", res["message"])

    def test_non_root_errors_cleanly(self):
        ## os.geteuid may be 0 under some CI; only assert the non-root branch when applicable
        if os.geteuid() != 0:
            res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99")
            self.assertEqual(res["status"], alt.ERROR)
            self.assertIn("root", res["message"])

    def test_non_root_gate_precedes_injector_lookup(self):
        ## A non-root caller must get the actionable root hint even if the injector is
        ## absent -- the privilege gate fires BEFORE find_injector.
        if os.geteuid() != 0:
            alt.find_injector = lambda: None
            res = alt.probe_gateway_craft("1.1.1.1", "198.51.100.99")
            self.assertEqual(res["status"], alt.ERROR)
            self.assertIn("root", res["message"])

    def test_private_target_rejected(self):
        res = alt.probe_gateway_craft("10.0.0.1", "198.51.100.99")
        self.assertEqual(res["status"], alt.ERROR)

    def test_craft_src_unspecified_rejected(self):
        ## 0.0.0.0 is not forged -- the kernel inserts the host's real address.
        res = alt.probe_gateway_craft("1.1.1.1", "0.0.0.0")  # nosec B104
        self.assertEqual(res["status"], alt.ERROR)

    def test_craft_src_shorthand_rejected(self):
        ## inet_aton shorthand ("198.51.100" == 198.51.0.100) must not slip through.
        res = alt.probe_gateway_craft("1.1.1.1", "198.51.100")
        self.assertEqual(res["status"], alt.ERROR)

    def test_gateway_craft_not_in_default_probes(self):
        ## correlated-only: a standalone run must not fire it (no self-verifiable reply)
        self.assertNotIn("gateway-craft", alt.DEFAULT_PROBES)
        self.assertIn("gateway-craft", alt.PROBE_ORDER)

    def test_browser_webrtc_is_opt_in_and_last(self):
        ## needs a browser in the WS + is slow: opt-in (not default), and runs LAST.
        self.assertNotIn("browser-webrtc", alt.DEFAULT_PROBES)
        self.assertIn("browser-webrtc", alt.PROBE_ORDER)
        self.assertEqual(alt.PROBE_ORDER[-1], "browser-webrtc")

    def test_watched_emitters_run_before_tor_confirm(self):
        ## the crafted/watched-target packets must fire before the slow tor-confirm so
        ## they land inside the gateway capture window (not after it closes).
        order = list(alt.PROBE_ORDER)
        self.assertLess(order.index("gateway-craft"), order.index("tor-confirm"))
        self.assertLess(order.index("icmp-clearnet"), order.index("tor-confirm"))
        self.assertLess(order.index("udp-clearnet"), order.index("tor-confirm"))


def _curl_result(returncode, stdout="", stderr=""):
    return type("R", (), {"returncode": returncode, "stdout": stdout, "stderr": stderr})()


class FetchTorCheckRetryTest(unittest.TestCase):
    ## A through-Tor TLS fetch to check.torproject.org flakes transiently (unexpected eof / circuit
    ## drop); fetch_tor_check retries and recovers, but stays fail-closed when every attempt fails.
    def _patches(self, side_effects):
        return (mock.patch.object(alt, "find_trusted_binary", lambda *a, **k: "/usr/bin/curl"),
                mock.patch.object(alt.time, "sleep", lambda *_a, **_k: None),
                mock.patch.object(alt.subprocess, "run", side_effect=side_effects))

    def test_retries_then_succeeds(self):
        effects = [_curl_result(35, stderr="TLS connect error: unexpected eof while reading"),
                   _curl_result(0, stdout='{"IsTor": true, "IP": "1.2.3.4"}')]
        p1, p2, p3 = self._patches(effects)
        with p1, p2, p3 as run:
            payload, err = alt.fetch_tor_check(timeout=1)
        self.assertIsNone(err)
        self.assertEqual(payload.get("IP"), "1.2.3.4")
        self.assertEqual(run.call_count, 2)

    def test_fail_closed_after_all_attempts(self):
        effects = [_curl_result(35, stderr="eof")] * 3
        p1, p2, p3 = self._patches(effects)
        with p1, p2, p3 as run:
            payload, err = alt.fetch_tor_check(timeout=1, attempts=3)
        self.assertIsNone(payload)
        self.assertIn("after 3 attempts", err)
        self.assertEqual(run.call_count, 3)


if __name__ == "__main__":
    unittest.main()
