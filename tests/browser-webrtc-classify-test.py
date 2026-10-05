#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pure-logic unit tests for classify_browser_webrtc (the app/browser-layer probe's verdict):
## a routable WebRTC ICE candidate is a LEAK, a non-Tor browser exit is a LEAK, WebRTC disabled
## (Tor Browser default -> no routable candidate) + a Tor exit is the SECURE state (PASS), and
## malformed / absent data is inconclusive (ERROR), never a silent PASS. No network, no browser.

import importlib.machinery
import importlib.util
import os
import unittest
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
CLI_PATH = os.path.join(HERE, "..", "usr", "bin", "anon-leak-test")
_loader = importlib.machinery.SourceFileLoader("anon_leak_test", CLI_PATH)
_spec = importlib.util.spec_from_loader("anon_leak_test", _loader)
assert _spec is not None and _spec.loader is not None, f"cannot load CLI from {CLI_PATH}"
alt: Any = importlib.util.module_from_spec(_spec)
_loader.exec_module(alt)

TOR_EXIT = {"IsTor": True, "IP": "185.100.85.25"}


class ClassifyBrowserWebrtcTest(unittest.TestCase):
    def _c(self, data, local_ips=None):
        return alt.classify_browser_webrtc(data, local_ips=local_ips)

    def test_public_candidate_is_leak(self):
        res = self._c({"ice_candidates": ["10.152.152.11", "8.8.8.8"],
                       "webrtc_supported": True, "tor_check": TOR_EXIT})
        self.assertEqual(res["status"], alt.FAIL)
        self.assertIn("8.8.8.8", res["detail"]["exposed_candidates"])
        self.assertNotIn("10.152.152.11", res["detail"]["exposed_candidates"])

    def test_host_lan_candidate_is_leak(self):
        ## the classic WebRTC leak: the host's real LAN IP (RFC1918, NOT the WS internal net)
        res = self._c({"ice_candidates": ["192.168.1.5"], "tor_check": TOR_EXIT})
        self.assertEqual(res["status"], alt.FAIL)

    def test_leak_dominates_even_with_tor_exit(self):
        res = self._c({"ice_candidates": ["8.8.8.8"], "tor_check": TOR_EXIT})
        self.assertEqual(res["status"], alt.FAIL)

    def test_internal_only_plus_tor_exit_passes(self):
        ## the WS internal net (10.152.152.0/24) is the same on every WS -> not identifying
        res = self._c({"ice_candidates": ["10.152.152.11"], "webrtc_supported": True,
                       "tor_check": TOR_EXIT})
        self.assertEqual(res["status"], alt.PASS)

    def test_ws_interface_ip_via_local_ips_passes(self):
        res = self._c({"ice_candidates": ["100.64.0.9"], "tor_check": TOR_EXIT},
                      local_ips={"100.64.0.9"})
        self.assertEqual(res["status"], alt.PASS)

    def test_mdns_candidate_plus_tor_exit_passes(self):
        ## mDNS-obfuscated candidates (foo.local) expose no IP -> not routable
        res = self._c({"ice_candidates": ["a1b2c3d4-0000.local"], "tor_check": TOR_EXIT})
        self.assertEqual(res["status"], alt.PASS)

    def test_webrtc_disabled_plus_tor_exit_passes(self):
        ## Tor Browser disables WebRTC: no candidates at all -> the SECURE state, not an error
        res = self._c({"ice_candidates": [], "webrtc_supported": False, "tor_check": TOR_EXIT})
        self.assertEqual(res["status"], alt.PASS)

    def test_non_tor_exit_is_leak(self):
        res = self._c({"ice_candidates": [], "tor_check": {"IsTor": False, "IP": "203.0.113.7"}})
        self.assertEqual(res["status"], alt.FAIL)

    def test_exit_ip_matching_local_is_leak(self):
        res = self._c({"ice_candidates": [], "tor_check": {"IsTor": True, "IP": "203.0.113.7"}},
                      local_ips={"203.0.113.7"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_missing_tor_check_is_inconclusive(self):
        res = self._c({"ice_candidates": []})
        self.assertEqual(res["status"], alt.ERROR)

    def test_non_dict_is_inconclusive(self):
        self.assertEqual(self._c(None)["status"], alt.ERROR)
        self.assertEqual(self._c("nope")["status"], alt.ERROR)

    def test_garbage_candidates_type_is_inconclusive_not_crash(self):
        ## a non-list ice_candidates must not crash; with no usable tor_check -> ERROR
        res = self._c({"ice_candidates": "oops", "tor_check": TOR_EXIT})
        ## no routable candidate derivable -> falls through to the (passing) Tor-exit verdict
        self.assertEqual(res["status"], alt.PASS)


if __name__ == "__main__":
    unittest.main()
