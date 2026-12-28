#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Pure-logic unit tests for classify_browser_webrtc (the app/browser-layer probe's verdict):
## a routable WebRTC ICE candidate is a LEAK, a PRESENT non-Tor browser exit is a LEAK, WebRTC
## disabled (Tor Browser default -> no routable candidate) is the SECURE state (PASS) even without
## an in-browser exit check (CORS-blocked + redundant with the network-layer tor-confirm); only a
## non-dict payload is inconclusive (ERROR), never a silent PASS. No network, no browser.

import importlib.machinery
import importlib.util
import json
import os
import socket
import subprocess
import unittest
from unittest import mock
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
        if isinstance(data, dict):
            data = {"ice_gathering": "complete", **data}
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

    def test_own_interface_ip_off_the_ws_net_is_leak(self):
        ## being the WS's own address does not make it non-identifying
        res = self._c({"ice_candidates": ["100.64.0.9"], "tor_check": TOR_EXIT},
                      local_ips={"100.64.0.9"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_incomplete_gathering_is_inconclusive(self):
        for state in ("failed", "timeout", None):
            res = self._c({"ice_candidates": [], "webrtc_supported": True,
                           "ice_gathering": state, "tor_check": TOR_EXIT})
            self.assertEqual(res["status"], alt.ERROR, state)

    def test_incomplete_gathering_still_reports_a_leak(self):
        res = self._c({"ice_candidates": ["8.8.8.8"], "webrtc_supported": True,
                       "ice_gathering": "timeout"})
        self.assertEqual(res["status"], alt.FAIL)

    def test_incomplete_gathering_still_reports_a_non_tor_exit(self):
        res = self._c({"ice_candidates": [], "webrtc_supported": True, "ice_gathering": "timeout",
                       "tor_check": {"IsTor": False, "IP": "203.0.113.7"}})
        self.assertEqual(res["status"], alt.FAIL)

    def test_absent_webrtc_needs_no_gathering(self):
        res = self._c({"ice_candidates": [], "webrtc_supported": False, "ice_gathering": None})
        self.assertEqual(res["status"], alt.PASS)
        self.assertIn("NOT checked", res["message"])

    def test_ipv4_mapped_form_is_judged_as_its_ipv4(self):
        for addr, status in (("::ffff:10.152.152.11", alt.PASS), ("::ffff:192.168.1.5", alt.FAIL)):
            res = self._c({"ice_candidates": [addr], "tor_check": TOR_EXIT})
            self.assertEqual(res["status"], status, addr)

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

    def test_missing_tor_check_passes_on_clean_webrtc(self):
        ## The in-browser exit check is CORS-blocked + redundant with the network-layer tor-confirm;
        ## a clean WebRTC result (no routable candidate) is the secure state, not inconclusive.
        res = self._c({"ice_candidates": [], "webrtc_supported": False})
        self.assertEqual(res["status"], alt.PASS)

    def test_exposed_candidate_fails_even_without_tor_check(self):
        ## A real WebRTC host-IP leak is still a FAIL regardless of the (absent) exit check.
        res = self._c({"ice_candidates": ["8.8.8.8"]})
        self.assertEqual(res["status"], alt.FAIL)

    def test_non_dict_is_inconclusive(self):
        self.assertEqual(self._c(None)["status"], alt.ERROR)
        self.assertEqual(self._c("nope")["status"], alt.ERROR)

    def test_garbage_candidates_type_is_inconclusive_not_crash(self):
        bad: list[Any] = ["oops", None, {}]
        for cands in bad:
            res = self._c({"ice_candidates": cands, "tor_check": TOR_EXIT})
            self.assertEqual(res["status"], alt.ERROR)

    def test_garbage_candidates_keep_a_non_tor_exit(self):
        res = self._c({"ice_candidates": "oops", "tor_check": {"IsTor": False, "IP": "203.0.113.7"}})
        self.assertEqual(res["status"], alt.FAIL)


class MarionetteProtocolTest(unittest.TestCase):
    ## Feeds canned server bytes through a real socket pair.
    @staticmethod
    def _frame(obj):
        text = json.dumps(obj)
        return f"{len(text)}:{text}".encode()

    def _run(self, *frames):
        client, server = socket.socketpair()
        self.addCleanup(server.close)
        server.sendall(b"".join(frames))
        server.shutdown(socket.SHUT_WR)
        with mock.patch.object(alt.socket, "create_connection", lambda *a, **k: client):
            return alt.marionette_run_script("x", 20)

    def _replies(self, script_result):
        replies: list[Any] = [{"hello": 1}, [1, 1, None, {}], [1, 2, None, {}], [1, 3, None, script_result]]
        return [self._frame(obj) for obj in replies]

    def test_coalesced_frames_and_unrelated_ones(self):
        frames = self._replies({"value": {"a": 1}})
        frames.insert(1, self._frame([1, 0, None, {}]))
        self.assertEqual(self._run(*frames, self._frame([1, 4, None, {}])), ({"a": 1}, None))

    def test_garbage_after_the_result_keeps_the_result(self):
        self.assertEqual(self._run(*self._replies({"value": {"a": 1}}), b"5:{bad!"),
                         ({"a": 1}, None))

    def test_malformed_replies_are_errors(self):
        for frames in (self._replies("text"), [b"-1:{}"], [b"99999999999999"]):
            value, err = self._run(*frames)
            self.assertIsNone(value)
            self.assertTrue(err)

    def test_failed_browser_is_not_waited_for(self):
        value, err = alt.marionette_run_script("x", 60, lambda: True)
        self.assertIsNone(value)
        self.assertIn("exited", err)


class FindBrowserTest(unittest.TestCase):
    ## find_browser order: ANON_LEAK_BROWSER override > first existing absolute candidate >
    ## $PATH lookup of torbrowser/firefox-esr/firefox (so a `torbrowser` not at /usr/bin is found).
    def _run(self, env=None, exists=(), which_map=None):
        which_map = which_map or {}
        with mock.patch.dict(alt.os.environ, env or {}, clear=True), \
             mock.patch.object(alt.os.path, "exists", lambda p: p in exists), \
             mock.patch.object(alt.shutil, "which", lambda n: which_map.get(n)):
            return alt.find_browser()

    def test_env_override_wins(self):
        self.assertEqual(self._run(env={"ANON_LEAK_BROWSER": "/opt/tb/firefox"},
                                   exists=("/usr/bin/torbrowser",)), "/opt/tb/firefox")

    def test_absolute_candidate(self):
        self.assertEqual(self._run(exists=("/usr/bin/torbrowser",)), "/usr/bin/torbrowser")

    def test_path_search_finds_torbrowser(self):
        ## the WS case: torbrowser on PATH but not at /usr/bin -> found via which, not missed.
        self.assertEqual(self._run(which_map={"torbrowser": "/usr/local/bin/torbrowser"}),
                         "/usr/local/bin/torbrowser")

    def test_none_when_absent(self):
        self.assertIsNone(self._run())


class MarionettePortTest(unittest.TestCase):
    def test_foreign_listener_is_refused_before_launch(self):
        with socket.create_server(("127.0.0.1", 0)) as server, \
             mock.patch.object(alt, "MARIONETTE_ADDR", server.getsockname()), \
             mock.patch.object(alt, "find_browser", lambda: "/bin/false"), \
             mock.patch.object(alt.subprocess, "Popen") as popen:
            res = alt.probe_browser_webrtc(timeout=1)
        self.assertEqual(res["status"], alt.ERROR)
        popen.assert_not_called()


class HarnessTest(unittest.TestCase):
    ## Runs the real harness script against stubbed browser APIs.
    def _run(self, stubs, budget_ms=1000):
        with open(alt.find_harness(), encoding="utf-8") as handle:
            harness = handle.read()
        program = (stubs + "\nconst harness = new Function(" + json.dumps(harness) + ");\n"
                   "harness(" + str(budget_ms) + ", (out) => {"
                   " console.log(JSON.stringify(out)); process.exit(0); });\n")
        done = subprocess.run(["node", "-"], input=program, capture_output=True, text=True,
                              timeout=30, check=True)
        return json.loads(done.stdout)

    PEER = ("globalThis.RTCPeerConnection = class { createDataChannel() {} close() {}"
            " setLocalDescription() { %s } createOffer() { return %s; } };")
    FETCH_OK = "globalThis.fetch = async () => ({ json: async () => ({ IsTor: true, IP: '1.2.3.4' }) });"
    FETCH_STALLS = "globalThis.fetch = () => new Promise(() => {});"
    ONE_CANDIDATE = "this.onicecandidate({ candidate: { address: '8.8.8.8' } });"

    def test_completed_gathering(self):
        out = self._run(self.PEER % (self.ONE_CANDIDATE + "this.onicecandidate({});",
                                     "Promise.resolve({})") + self.FETCH_OK)
        self.assertEqual(out["ice_gathering"], "complete")
        self.assertEqual(out["ice_candidates"], ["8.8.8.8"])
        self.assertTrue(out["tor_check"]["IsTor"])

    def test_rejected_offer_is_failed(self):
        out = self._run(self.PEER % ("", "Promise.reject(new Error('no'))") + self.FETCH_OK)
        self.assertEqual(out["ice_gathering"], "failed")
        self.assertEqual(alt.classify_browser_webrtc(out)["status"], alt.ERROR)

    def test_stalled_gathering_and_fetch_still_return_candidates(self):
        out = self._run(self.PEER % (self.ONE_CANDIDATE, "Promise.resolve({})") + self.FETCH_STALLS)
        self.assertEqual(out["ice_gathering"], "timeout")
        self.assertIsNone(out["tor_check"])
        self.assertEqual(alt.classify_browser_webrtc(out)["status"], alt.FAIL)

    def test_clock_step_does_not_move_the_deadline(self):
        ## the clock jumps back an hour after the harness has read it once
        step = "const real = Date.now; let n = 0; Date.now = () => real() - (n++ ? 3600000 : 0);"
        out = self._run(step + self.PEER % (self.ONE_CANDIDATE, "Promise.resolve({})")
                        + self.FETCH_STALLS)
        self.assertEqual(out["ice_candidates"], ["8.8.8.8"])


class BrowserTimeoutTest(unittest.TestCase):
    ## browser_timeout: explicit arg wins; else ANON_LEAK_BROWSER_TIMEOUT (positive int); else default.
    def _t(self, env=None, explicit=None):
        with mock.patch.dict(alt.os.environ, env or {}, clear=True):
            return alt.browser_timeout(explicit)

    def test_default(self):
        self.assertEqual(self._t(), 120)

    def test_env_override(self):
        self.assertEqual(self._t(env={"ANON_LEAK_BROWSER_TIMEOUT": "300"}), 300)

    def test_explicit_wins_over_env(self):
        self.assertEqual(self._t(env={"ANON_LEAK_BROWSER_TIMEOUT": "300"}, explicit=45), 45)

    def test_garbage_env_falls_back(self):
        self.assertEqual(self._t(env={"ANON_LEAK_BROWSER_TIMEOUT": "nope"}), 120)
        self.assertEqual(self._t(env={"ANON_LEAK_BROWSER_TIMEOUT": "0"}), 120)
        self.assertEqual(self._t(env={"ANON_LEAK_BROWSER_TIMEOUT": "-5"}), 120)


if __name__ == "__main__":
    unittest.main()
