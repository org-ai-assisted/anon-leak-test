// App/browser-layer leak harness for anon-leak-test's browser-webrtc probe. Driven over Tor
// Browser's marionette channel (an internal 127.0.0.1 automation port, NOT subject to the page
// proxy -- unlike a localhost HTTP collector, which Tor Browser routes through Tor and so cannot
// reach). Run as an ExecuteAsyncScript body: the LAST argument is the resolve callback; we call it
// with the result object. Gathers WebRTC ICE candidates (a STUN server would force a server-
// reflexive candidate exposing the public IP if WebRTC is NOT locked down -- Tor Browser disables
// WebRTC, the secure state) and does a doileak-style exit-IP check over the browser's own Tor path.
"use strict";
const resolve = arguments[arguments.length - 1];
const stun = "stun:stun.l.google.com:19302";
const torCheckUrl = "https://check.torproject.org/api/ip";
const out = { ice_candidates: [], tor_check: null, webrtc_supported: false, errors: [] };

(async function () {
  try {
    if (typeof RTCPeerConnection !== "undefined") {
      out.webrtc_supported = true;
      const pc = new RTCPeerConnection({ iceServers: [{ urls: stun }] });
      pc.createDataChannel("probe");
      const seen = new Set();
      await new Promise((done) => {
        let settled = false;
        const finish = () => { if (!settled) { settled = true; done(); } };
        pc.onicecandidate = (e) => {
          if (!e.candidate) return finish();            // null candidate = gathering complete
          const c = e.candidate;
          let addr = c.address || "";
          if (!addr && c.candidate) addr = (c.candidate.split(" ")[4] || "");
          if (addr) seen.add(addr);
        };
        pc.createOffer()
          .then((o) => pc.setLocalDescription(o))
          .catch((err) => { out.errors.push("offer: " + err); finish(); });
        setTimeout(finish, 5000);                        // bound gathering
      });
      out.ice_candidates = Array.from(seen);
      try { pc.close(); } catch (e) { /* ignore */ }
    }
  } catch (err) { out.errors.push("webrtc: " + err); }

  try {
    const resp = await fetch(torCheckUrl, { cache: "no-store" });
    out.tor_check = await resp.json();
  } catch (err) { out.errors.push("torcheck: " + err); }

  resolve(out);
})();
