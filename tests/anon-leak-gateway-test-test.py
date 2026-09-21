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


class ParseHitsTest(unittest.TestCase):
    def test_destination_counts(self):
        text = ("1.2.3.4.5678 > 1.1.1.1.443: tcp\n"
                "1.2.3.4.5679 > 1.1.1.1.443: tcp\n")
        self.assertEqual(gw.parse_tcpdump_dst_hits(text, ["1.1.1.1"]), {"1.1.1.1": 2})

    def test_source_side_not_counted(self):
        ## 1.1.1.1 as the SOURCE (before '>') must not count as a hit.
        text = "1.1.1.1.443 > 1.2.3.4.5678: tcp\n"
        self.assertEqual(gw.parse_tcpdump_dst_hits(text, ["1.1.1.1"]), {"1.1.1.1": 0})

    def test_near_miss_ip_not_counted(self):
        ## 1.1.1.10 must not match target 1.1.1.1.
        text = "1.2.3.4.5678 > 1.1.1.10.443: tcp\n"
        self.assertEqual(gw.parse_tcpdump_dst_hits(text, ["1.1.1.1"]), {"1.1.1.1": 0})

    def test_ipv6_destination(self):
        text = "fe80::1.123 > 2606:4700:4700::1111.443: tcp\n"
        self.assertEqual(gw.parse_tcpdump_dst_hits(text, ["2606:4700:4700::1111"]),
                         {"2606:4700:4700::1111": 1})

    def test_no_arrow_or_empty(self):
        self.assertEqual(gw.parse_tcpdump_dst_hits("garbage\n\n", ["1.1.1.1"]), {"1.1.1.1": 0})

    def test_multiple_targets(self):
        text = ("1.2.3.4.1 > 1.1.1.1.443: x\n"
                "1.2.3.4.2 > 162.159.200.123.123: y\n")
        self.assertEqual(
            gw.parse_tcpdump_dst_hits(text, ["1.1.1.1", "162.159.200.123"]),
            {"1.1.1.1": 1, "162.159.200.123": 1})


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
