#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pure-logic unit tests for anon-leak-gateway-test: the BPF dst-filter builder, the
## tcpdump destination-hit parser (source-side and near-miss IPs must NOT count), and
## the leak verdict. No network, no subprocess -- safe on any host.

import importlib.machinery
import importlib.util
import os
import subprocess
import tempfile
import unittest
from unittest import mock
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
CLI_PATH = os.path.join(HERE, "..", "usr", "bin", "anon-leak-gateway-test")
_loader = importlib.machinery.SourceFileLoader("anon_leak_gateway_test", CLI_PATH)
_spec = importlib.util.spec_from_loader("anon_leak_gateway_test", _loader)
assert _spec is not None and _spec.loader is not None, f"cannot load {CLI_PATH}"
gw: Any = importlib.util.module_from_spec(_spec)
_loader.exec_module(gw)


class BuildFilterTest(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(gw.build_dst_filter([]), "")

    def test_single(self):
        self.assertEqual(gw.build_dst_filter(["1.1.1.1"]), "dst host 1.1.1.1")

    def test_multiple(self):
        self.assertEqual(gw.build_dst_filter(["1.1.1.1", "8.8.8.8"]),
                         "dst host 1.1.1.1 or dst host 8.8.8.8")


class ParseHitLinesTest(unittest.TestCase):
    ## Counting happens in the sandbox; only 'HIT <ip> <count>' integer lines cross back
    ## (the exec sanitizer rewrites tcpdump's '>' to '_', so a host-side text parse of raw
    ## tcpdump output would silently see zero hits -- a false PASS this design avoids).
    def test_counts(self):
        text = "HIT 1.1.1.1 3\nHIT 162.159.200.123 0\n"
        self.assertEqual(
            gw.parse_hit_lines(text, ["1.1.1.1", "162.159.200.123"]),
            {"1.1.1.1": 3, "162.159.200.123": 0})

    def test_ignores_noise_and_unknown_ips(self):
        text = ("listening on any, link-type LINUX_SLL2\n"
                "HIT 8.8.8.8 5\n"            # not a watched target -> ignored
                "HIT 1.1.1.1 2\n"
                "0 packets captured\n")
        self.assertEqual(gw.parse_hit_lines(text, ["1.1.1.1"]), {"1.1.1.1": 2})

    def test_non_integer_count_ignored(self):
        self.assertEqual(gw.parse_hit_lines("HIT 1.1.1.1 x\n", ["1.1.1.1"]), {"1.1.1.1": 0})

    def test_missing_target_defaults_zero(self):
        self.assertEqual(gw.parse_hit_lines("", ["1.1.1.1"]), {"1.1.1.1": 0})


class GatewayResultTest(unittest.TestCase):
    ## Two positive controls: a zero-hit capture is only "no leak" if BOTH Tor egress was
    ## confirmed (tor-confirm PASS) AND the crafted packets emitted (gateway-craft PASS).
    ## A dead link OR a non-emitting craft yields zero hits too, so either must be ERROR.
    def test_live_and_no_hits_passes(self):
        self.assertEqual(gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.PASS)["status"], gw.PASS)

    def test_live_with_hits_fails(self):
        self.assertEqual(gw.gateway_result({"1.1.1.1": 3}, gw.PASS, gw.PASS)["status"], gw.FAIL)

    def test_dead_link_is_inconclusive_not_pass(self):
        ## No confirmed connectivity + zero hits must NOT read as PASS.
        self.assertEqual(gw.gateway_result({"1.1.1.1": 0}, gw.ERROR, gw.PASS)["status"], gw.ERROR)

    def test_workstation_tor_confirm_fail_is_leak(self):
        ## tor-confirm FAIL means the workstation itself saw non-Tor egress = a leak.
        self.assertEqual(gw.gateway_result({"1.1.1.1": 0}, gw.FAIL, gw.PASS)["status"], gw.FAIL)

    def test_craft_did_not_emit_is_inconclusive(self):
        ## Crafted packets that never emitted give a dead-emit zero-hit false pass -> ERROR.
        self.assertEqual(gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.ERROR)["status"], gw.ERROR)

    def test_hit_fails_even_if_a_control_is_down(self):
        ## A real hit is a leak regardless of the positive controls' state.
        self.assertEqual(gw.gateway_result({"198.51.100.99": 2}, gw.ERROR, gw.ERROR)["status"], gw.FAIL)


class VerdictTest(unittest.TestCase):
    def test_no_hits_pass(self):
        v = gw.gateway_verdict({"1.1.1.1": 0, "162.159.200.123": 0})
        self.assertEqual(v["status"], gw.PASS)

    def test_any_hit_fails_and_names_target(self):
        v = gw.gateway_verdict({"1.1.1.1": 0, "162.159.200.123": 4})
        self.assertEqual(v["status"], gw.FAIL)
        self.assertIn("162.159.200.123", v["message"])
        self.assertNotIn("1.1.1.1 ", v["message"] + " ")


class DurationValidationTest(unittest.TestCase):
    ## A negative/zero capture window would make the remote 'timeout' interval invalid,
    ## so tcpdump never runs -- reject it at the CLI, do not reach that dead-capture path.
    def test_negative_duration_rejected(self):
        with self.assertRaises(SystemExit):
            gw.parse_args(["--duration", "-5"])

    def test_zero_duration_rejected(self):
        with self.assertRaises(SystemExit):
            gw.parse_args(["--duration", "0"])

    def test_short_duration_rejected(self):
        ## below the emit-phase floor, the probes could fire after the window closes.
        with self.assertRaises(SystemExit):
            gw.parse_args(["--duration", "3"])

    def test_valid_duration_ok(self):
        self.assertEqual(gw.parse_args(["--duration", "20"]).duration, 20)


class _FakeCompleted:
    def __init__(self, stdout, returncode=0, stderr=""):
        self.stdout = stdout
        self.returncode = returncode
        self.stderr = stderr


class RunCaptureDeadCaptureTest(unittest.TestCase):
    ## Fail closed on a dead capture: a run where tcpdump never wrote a readable pcap
    ## must be ERROR (None), never zero hits read as "no leak". subprocess is stubbed.
    def setUp(self):
        self._orig = gw.subprocess.run

    def tearDown(self):
        gw.subprocess.run = self._orig

    def _stub(self, stdout, returncode=0):
        gw.subprocess.run = lambda *a, **k: _FakeCompleted(stdout, returncode)

    def test_dead_capture_marker_is_error(self):
        self._stub("CAP DEAD\nHIT 1.1.1.1 0\n")
        hits, err = gw.run_capture(15, ("1.1.1.1",))
        self.assertIsNone(hits)
        self.assertIn("dead capture", err)

    def test_missing_marker_is_error(self):
        self._stub("HIT 1.1.1.1 0\n")
        hits, err = gw.run_capture(15, ("1.1.1.1",))
        self.assertIsNone(hits)

    def test_live_capture_parses_hits(self):
        self._stub("CAP OK\nHIT 1.1.1.1 3\n")
        hits, err = gw.run_capture(15, ("1.1.1.1",))
        self.assertIsNone(err)
        self.assertEqual(hits, {"1.1.1.1": 3})


class SudoScopeTest(unittest.TestCase):
    ## sudo is dead in the private PID scope, the default of the qube wrappers.
    def test_commands_with_sudo_use_the_host_pid_scope(self):
        for call in (lambda: gw.run_capture(15, ("1.1.1.1",)), lambda: gw.run_probes("/repo", 15)):
            with mock.patch.object(gw.subprocess, "run", side_effect=OSError) as run:
                call()
            cmd = run.call_args.args[0]
            options = cmd[:cmd.index("--")]
            self.assertIn("sudo", " ".join(cmd))
            self.assertEqual(options[options.index("--pid-scope") + 1], "host")


class RunCaptureShellTest(unittest.TestCase):
    ## Runs the real remote snippet with stub sudo and tcpdump.
    def _capture(self, seconds, tcpdump_body):
        with tempfile.TemporaryDirectory() as stubs:
            for name, body in (("sudo", 'shift; exec "$@"'), ("tcpdump", tcpdump_body)):
                path = os.path.join(stubs, name)
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("#!/bin/bash\n" + body + "\n")
                os.chmod(path, 0o755)
            real_run = subprocess.run
            env = {**os.environ, "PATH": stubs + ":" + os.environ["PATH"]}

            def run_locally(cmd, **kwargs):
                return real_run(cmd[cmd.index("--") + 1:], env=env, **kwargs)
            with mock.patch.object(gw, "CAPTURE_SLACK", 0), \
                 mock.patch.object(gw.subprocess, "run", run_locally):
                return gw.run_capture(seconds, ("1.1.1.1",))

    def test_capture_that_lasts_is_accepted(self):
        hits, err = self._capture(1, '[ "$1" = -r ] || sleep 20')
        self.assertIsNone(err)
        self.assertEqual(hits, {"1.1.1.1": 0})

    def test_capture_that_ends_early_is_dead(self):
        hits, err = self._capture(5, 'exit 0')
        self.assertIsNone(hits)
        self.assertIn("ended early", err)


    def test_leak_seen_before_an_early_end_is_kept(self):
        hits, err = self._capture(5, '[ "$1" != -r ] || echo "IP 10.0.0.1 > 1.1.1.1: ICMP"')
        self.assertIsNone(err)
        self.assertEqual(hits, {"1.1.1.1": 1})


class MainTest(unittest.TestCase):
    def _main(self, capture, liveness):
        with mock.patch.object(gw, "run_capture", lambda *a: capture), \
             mock.patch.object(gw, "run_probes", lambda *a: (liveness, gw.WARN, {}, 0)), \
             mock.patch.object(gw, "gateway_ipv6_uplink", lambda: True), \
             mock.patch.object(gw.subprocess, "run", side_effect=AssertionError("must stay offline")), \
             mock.patch("builtins.print"):
            return gw.main(["--settle", "0"])

    def test_workstation_leak_survives_a_dead_capture(self):
        self.assertEqual(self._main((None, "dead capture"), gw.FAIL), 1)

    def test_dead_capture_is_inconclusive(self):
        self.assertEqual(self._main((None, "dead capture"), gw.PASS), 2)

    def test_clean_run_passes(self):
        self.assertEqual(self._main(({"1.1.1.1": 0}, None), gw.PASS), 0)


class RunProbesReturnTest(unittest.TestCase):
    ## run_probes must ALWAYS return (tor, craft, detail, tor seconds): main unpacks
    ## four values, so a shorter tuple on a subprocess failure would crash instead of
    ## giving the fail-closed ERROR verdict.
    def setUp(self):
        self._orig = gw.subprocess.run

    def tearDown(self):
        gw.subprocess.run = self._orig

    def test_subprocess_failure_returns_all_values(self):
        def boom(*_a, **_k):
            raise FileNotFoundError("anon-whonix-run not on PATH")
        gw.subprocess.run = boom
        out = gw.run_probes("/no/such/repo", 15)
        self.assertEqual(out, (gw.ERROR, gw.ERROR, {}, 0))
        liveness, craft, detail, seconds = out  # must not raise

    def test_malformed_report_is_inconclusive_not_a_crash(self):
        for results in ('[1]', '1', '{"a": 1}'):
            gw.subprocess.run = lambda *a, _r=results, **k: _FakeCompleted('{"results": %s}' % _r)
            self.assertEqual(gw.run_probes("/repo", 15)[:2], (gw.ERROR, gw.ERROR), results)

    def test_deeply_nested_report_is_inconclusive_not_a_crash(self):
        nested = '{"a":' + "[" * 100000 + "]" * 100000 + "}"
        gw.subprocess.run = lambda *a, **k: _FakeCompleted(nested)
        self.assertEqual(gw.run_probes("/repo", 15)[:2], (gw.ERROR, gw.ERROR))

    def test_malformed_entry_keeps_a_reported_leak(self):
        gw.subprocess.run = lambda *a, **k: _FakeCompleted(
            '{"results": [{"probe": "tor-confirm", "status": "FAIL"}, 0, {"probe": []}]}')
        self.assertEqual(gw.run_probes("/repo", 15)[0], gw.FAIL)

    def test_any_probe_leak_fails_the_run(self):
        for leaking in ("icmp-clearnet", "udp-clearnet"):
            gw.subprocess.run = lambda *a, _l=leaking, **k: _FakeCompleted(
                '{"results": [{"probe": "gateway-craft", "status": "WARN", "detail": {}},'
                ' {"probe": "%s", "status": "FAIL"},'
                ' {"probe": "tor-confirm", "status": "PASS", "elapsed_seconds": 0}]}' % _l)
            for capture in ((None, "dead capture"), ({"1.1.1.1": 0}, None)):
                with mock.patch.object(gw, "run_capture", lambda *a, _c=capture: _c), \
                     mock.patch("builtins.print"):
                    self.assertEqual(gw.main(["--settle", "0"]), 1, (leaking, capture))

    def _main_with_statuses(self, icmp, udp):
        gw.subprocess.run = lambda *a, **k: _FakeCompleted(
            '{"results": [{"probe": "gateway-craft", "status": "WARN", "detail": {}},'
            ' {"probe": "icmp-clearnet", "status": "%s"}, {"probe": "udp-clearnet", "status": "%s"},'
            ' {"probe": "tor-confirm", "status": "PASS", "elapsed_seconds": 0}]}' % (icmp, udp))
        with mock.patch.object(gw, "run_capture", lambda *a: ({"1.1.1.1": 0}, None)), \
             mock.patch("builtins.print"):
            return gw.main(["--settle", "0"])

    def test_probe_that_did_not_run_is_inconclusive(self):
        self.assertEqual(self._main_with_statuses("PASS", "PASS"), 0)
        self.assertEqual(self._main_with_statuses("ERROR", "PASS"), 2)
        self.assertEqual(self._main_with_statuses("PASS", "ERROR"), 2)
        self.assertEqual(self._main_with_statuses("ERROR", "FAIL"), 1)

    def test_blocked_udp_probe_is_noted(self):
        gw.subprocess.run = lambda *a, **k: _FakeCompleted(
            '{"results": [{"probe": "gateway-craft", "status": "WARN", "detail": {"ws_blocked": ["frag"]}},'
            ' {"probe": "icmp-clearnet", "status": "PASS"},'
            ' {"probe": "udp-clearnet", "status": "PASS", "detail": {"blocked": true}},'
            ' {"probe": "tor-confirm", "status": "PASS"}]}')
        tor, craft, detail, _seconds = gw.run_probes("/repo", 15)
        verdict = gw.gateway_result({"1.1.1.1": 0}, tor, craft, detail)
        self.assertEqual(verdict["status"], gw.PASS)
        self.assertIn("frag, udp-clearnet were blocked at the workstation", verdict["message"])

    def test_blocked_must_be_a_json_true(self):
        gw.subprocess.run = lambda *a, **k: _FakeCompleted(
            '{"results": [{"probe": "gateway-craft", "status": "WARN"},'
            ' {"probe": "icmp-clearnet", "status": "PASS"},'
            ' {"probe": "udp-clearnet", "status": "PASS", "detail": {"blocked": "false"}},'
            ' {"probe": "tor-confirm", "status": "PASS"}]}')
        _tor, _craft, detail, _seconds = gw.run_probes("/repo", 15)
        self.assertEqual(detail["ws_blocked"], [])

    def test_bad_extra_fields_keep_a_reported_leak(self):
        for seconds in ("null", '"x"', "[]", "1" + "0" * 400):
            gw.subprocess.run = lambda *a, _s=seconds, **k: _FakeCompleted(
                '{"results": [{"probe": "tor-confirm", "status": "FAIL", "elapsed_seconds": %s},'
                ' {"probe": "gateway-craft", "status": "WARN", "detail": 1}]}' % _s)
            tor, craft, _detail, tor_seconds = gw.run_probes("/repo", 15)
            self.assertEqual((tor, craft), (gw.FAIL, gw.ERROR), seconds)
            self.assertFalse(gw.window_covers_emission(10, tor_seconds, 98))

    def test_odd_detail_types_become_text(self):
        gw.subprocess.run = lambda *a, **k: _FakeCompleted(
            '{"results": [{"probe": "gateway-craft", "status": "WARN",'
            ' "detail": {"ipv6_status": 1, "ws_blocked": [2]}}]}')
        _tor, craft, detail, _seconds = gw.run_probes("/repo", 15)
        self.assertEqual(gw.gateway_result({"1.1.1.1": 2}, gw.PASS, craft, detail)["status"], gw.FAIL)


class ResolveTargetsTest(unittest.TestCase):
    def test_default_includes_craft_src(self):
        targets, bad = gw.resolve_targets(None)
        self.assertIsNone(bad)
        self.assertIn(gw.CRAFT_SRC, targets)

    def test_custom_targets_still_watch_craft_src(self):
        ## --target must not drop the forged-source watch address (grok #3).
        targets, bad = gw.resolve_targets(["1.1.1.1"])
        self.assertIsNone(bad)
        self.assertIn(gw.CRAFT_SRC, targets)
        self.assertIn("1.1.1.1", targets)

    def test_every_probed_address_is_watched(self):
        ## the watch list must match what the battery uses, whatever --target says
        path = os.path.join(HERE, "..", "usr", "bin", "anon-leak-test")
        loader = importlib.machinery.SourceFileLoader("anon_leak_test_defaults", path)
        spec = importlib.util.spec_from_loader("anon_leak_test_defaults", loader)
        assert spec is not None
        cli: Any = importlib.util.module_from_spec(spec)
        loader.exec_module(cli)
        for cli_targets in (None, ["9.9.9.9"]):
            targets, _bad = gw.resolve_targets(cli_targets)
            for addr in (cli.DEFAULT_CLEARNET_IPV4, cli.DEFAULT_NTP_IPV4, cli.DEFAULT_CRAFT_SRC,
                         cli.DEFAULT_CLEARNET_IPV6, cli.DEFAULT_CRAFT_SRC6):
                self.assertIn(addr, targets)

    def test_shell_injection_target_rejected(self):
        ## targets are spliced into a remote 'sh -c' -- a metacharacter payload must fail closed.
        _t, bad = gw.resolve_targets(["1.1.1.1; touch /tmp/pwn"])
        self.assertEqual(bad, "1.1.1.1; touch /tmp/pwn")

    def test_ipv6_zone_id_injection_rejected(self):
        ## ipaddress ACCEPTS a zone id and keeps its raw text -- must still be rejected.
        _t, bad = gw.resolve_targets(["fe80::1%$(touch inj)"])
        self.assertEqual(bad, "fe80::1%$(touch inj)")

    def test_non_ip_rejected(self):
        _t, bad = gw.resolve_targets(["not-an-ip"])
        self.assertEqual(bad, "not-an-ip")

    def test_targets_canonicalized(self):
        ## a valid but non-canonical address is replaced by its canonical form, so only
        ## [0-9a-f:.] can reach the shell even if ipaddress were lenient about the input.
        targets, bad = gw.resolve_targets(["2001:0db8:0000:0000:0000:0000:0000:0001"])
        self.assertIsNone(bad)
        self.assertIn("2001:db8::1", targets)


class TargetHelpHonestyTest(unittest.TestCase):
    ## --target only feeds the capture WATCH list (resolve_targets -> BPF filter); it is
    ## NOT forwarded to the probe battery (run_probes passes no target flags). The help
    ## must therefore say "watch", not overclaim "probe" (queue #73).
    def _help_text(self):
        import contextlib
        import io
        buf = io.StringIO()
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(buf):
            gw.parse_args(["--help"])
        return buf.getvalue()

    def test_target_help_does_not_claim_probe(self):
        text = self._help_text()
        self.assertIn("--target", text)
        self.assertNotIn("watch/probe", text)       # the old overclaiming wording
        self.assertIn("WATCH in the capture", text)  # watch-list only

    def test_target_not_forwarded_to_probes(self):
        ## The doc honesty above matches behavior: run_probes takes only (repo, duration),
        ## so custom --target values can never reach the probe command.
        import inspect
        params = list(inspect.signature(gw.run_probes).parameters)
        self.assertEqual(params, ["repo", "duration"])


class CaptureWindowTest(unittest.TestCase):
    def test_emission_must_end_inside_the_window(self):
        ## a slow tor-confirm runs after the emit phase and does not count against it
        self.assertTrue(gw.window_covers_emission(200, 150, 98))
        self.assertFalse(gw.window_covers_emission(110, 5, 98))
        for bogus in (float("inf"), float("nan"), 300, -1):
            self.assertFalse(gw.window_covers_emission(110, bogus, 98), bogus)

    def test_uncovered_emission_is_inconclusive(self):
        res = gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.WARN, {}, window_covered=False)
        self.assertEqual(res["status"], gw.ERROR)

    def test_hit_fails_even_if_the_window_was_short(self):
        res = gw.gateway_result({"1.1.1.1": 1}, gw.PASS, gw.WARN, {}, window_covered=False)
        self.assertEqual(res["status"], gw.FAIL)

    def test_probe_timeout_allows_the_tor_confirm_retries(self):
        with mock.patch.object(gw.subprocess, "run", side_effect=OSError) as run:
            gw.run_probes("/repo", 15)
        self.assertGreaterEqual(run.call_args.kwargs["timeout"], 15 + 3 * 55 + 2 * 3)


class CraftControlTest(unittest.TestCase):
    def test_untested_ipv6_is_surfaced_in_pass_message(self):
        v = gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.WARN,
                              {"ipv6_status": "ERROR: no live global-IPv6 path"})
        self.assertEqual(v["status"], gw.PASS)
        self.assertIn("IPv6 was not tested", v["message"])

    def test_missing_ipv6_uplink_is_surfaced_in_pass_message(self):
        emitted = {"ipv6_status": "emitted 9 v6 vector(s)"}
        for uplink in (False, None):
            v = gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.WARN, emitted, ipv6_uplink=uplink)
            self.assertEqual(v["status"], gw.PASS)
            self.assertIn("IPv6 was not tested", v["message"], uplink)
        v = gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.WARN, emitted, ipv6_uplink=True)
        self.assertNotIn("IPv6 was not tested", v["message"])

    def test_ipv6_uplink_query(self):
        for stdout, code, expected in (("GW6 fd09::1\nASKED\n", 0, True), ("GW6 \nASKED\n", 0, False),
                                       ("", 0, None), ("GW6 fd09::1\nASKED\n", 1, None)):
            done = subprocess.CompletedProcess([], code, stdout, "")
            with mock.patch.object(gw.subprocess, "run", return_value=done):
                self.assertIs(gw.gateway_ipv6_uplink(), expected, stdout)
        with mock.patch.object(gw.subprocess, "run", side_effect=OSError):
            self.assertIsNone(gw.gateway_ipv6_uplink())

    def test_ipv6_uplink_unknown_without_qubesdb(self):
        ## Runs the real remote script against a stand-in qubesdb-read.
        real_run = subprocess.run
        for body, expected in (("exit 1", None), ('[ "$1" = /type ] && echo AppVM', False),
                               ("echo fd09::1", True)):
            with tempfile.TemporaryDirectory() as bindir:
                path = os.path.join(bindir, "qubesdb-read")
                with open(path, "w", encoding="ascii") as handle:
                    handle.write(f"#!/bin/sh\n{body}\n")
                os.chmod(path, 0o700)
                env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}"}

                def _local(argv, _env=env, **kwargs):
                    return real_run(argv[argv.index("--") + 1:], env=_env, **kwargs)
                with mock.patch.object(gw.subprocess, "run", side_effect=_local):
                    self.assertIs(gw.gateway_ipv6_uplink(), expected, body)

    def test_craft_warn_counts_as_emitted(self):
        ## gateway-craft reports WARN on a successful emit (its verdict is this capture).
        self.assertEqual(gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.WARN)["status"], gw.PASS)

    def test_ws_blocked_surfaced_in_pass_message(self):
        v = gw.gateway_result({"1.1.1.1": 0}, gw.PASS, gw.WARN, {"ws_blocked": ["sctp", "gre"]})
        self.assertEqual(v["status"], gw.PASS)
        self.assertIn("sctp", v["message"])
        self.assertEqual(v["ws_blocked"], ["sctp", "gre"])


if __name__ == "__main__":
    unittest.main()
