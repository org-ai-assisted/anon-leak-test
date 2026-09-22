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
import unittest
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


if __name__ == "__main__":
    unittest.main()
