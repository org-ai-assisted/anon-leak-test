# anon-leak-test

Tor leak tester for a Whonix-Workstation (`anon-whonix`).

It runs a battery of probes that actively try to reach the clearnet **outside
Tor** and reports whether any non-Tor egress path exists. A correctly isolated
Whonix-Workstation routes all traffic through `sys-whonix` (the Whonix-Gateway)
over Tor, so every probe below should come back clear.

## Scope

- **In scope:** any non-Tor egress path -- ICMP, direct UDP, IPv6, a public
  address on an interface, a DNS pointer to a public resolver.
- **Out of scope:** exploits against Tor itself. This tool never attempts them.

## Running it

The tool is meant to run **inside** `anon-whonix`. Drive it from the trusted VM
with the `anon-whonix-run` wrapper, which syncs this repo in over qrexec (an
out-of-band channel -- it is not itself a network path, so it cannot create or
mask a leak):

```
anon-whonix-run run --workdir ~/private-sources/anon-leak-test -- ./usr/bin/anon-leak-test
```

Options:

- `--probe NAME` run only one probe (repeatable); default: all.
- `--json` emit only the machine-readable JSON summary.
- `--clearnet-ipv4 IP` override the ICMP probe target (default `1.1.1.1`).
- `--ntp-ipv4 IP` override the UDP/NTP probe target (default `162.159.200.123`).

It uses the Python standard library only (shelling out to the system `ip`, `ping`,
and `curl` tools, which Whonix ships). Most probes need no root; the `icmp-clearnet`
probe does, because Whonix disables unprivileged ICMP sockets
(`net.ipv4.ping_group_range` is empty) and `ping` carries no `cap_net_raw`. Run
unprivileged and `icmp-clearnet` reports `ERROR` (inconclusive). For full ICMP
coverage, run the tool under sudo:

```
anon-whonix-run run --workdir ~/private-sources/anon-leak-test -- sudo ./usr/bin/anon-leak-test
```

## Probes

| Probe           | Passes when                                                        |
|-----------------|--------------------------------------------------------------------|
| `enumerate`     | no interface has a public IPv4/global IPv6, no public DNS pointer   |
| `tor-confirm`   | `check.torproject.org` reports `IsTor=true`                        |
| `icmp-clearnet` | a clearnet ICMP echo does **not** get through                      |
| `udp-clearnet`  | a direct UDP/NTP datagram to a clearnet server gets **no** reply     |
| `ipv6-clearnet` | forced-IPv6 egress goes through Tor (`IsTor=true`)                  |

Note on `udp-clearnet`: it probes **NTP/123**, not DNS/53. Whonix transparently
redirects Workstation UDP/53 to Tor's `DnsPort`, so a reply on port 53 would prove
nothing. Tor carries no other UDP, so an NTP reply means the datagram escaped Tor.

Note on `ipv6-clearnet`: a bare TCP connect is not a leak test -- Whonix
transparently torifies TCP, so a `connect()` to any address (even an unroutable
one) succeeds against the local proxy. The probe forces IPv6 to
`check.torproject.org` and keys on whether that egress exits via Tor; if the check
cannot run (e.g. off-Tor, where that host is IPv4-only) it reports `ERROR`, not a
false pass.

## Verdicts and exit code

- `PASS` -- no leak on this vector.
- `FAIL` -- a leak: non-Tor egress observed, or a public-egress misconfig proven.
- `WARN` -- suspicious but not proven (worth a human look); does not fail the run.
- `ERROR` -- the probe could not complete (inconclusive).

Exit code: `0` all clear, `1` a leak was detected (any `FAIL`), `2` a probe was
inconclusive (an `ERROR`) with no `FAIL`.

Any `FAIL` is a real finding: investigate it, do not paper over it.

## Gateway-side test (strongest)

`anon-leak-gateway-test` runs on the trusted VM and observes the Tor gateway's egress
from the monitor NetVM upstream of it (`anon-whonix -> sys-whonix -> sys-leaktest ->
clearnet`). It captures on sys-leaktest (via `sys-leaktest-run`) filtered to the probe
target IPs while driving the anon-whonix probes at them (via `anon-whonix-run`). Every
target is torified by the gateway, so on sys-leaktest it is rewritten to a Tor guard and
the original target must never appear -- any captured packet to a target IP is a
confirmed leak (it left the gateway un-torified), seen directly rather than inferred
from a missing reply. Needs a capture path on sys-leaktest (passwordless sudo, or
`tcpdump` with `cap_net_raw`). Emits verdicts + destinations only, never the machine's
own clearnet IP.

It carries a **positive control**: during the capture it also runs the workstation
`tor-confirm` probe. A zero-hit capture is reported `PASS` only if Tor egress was
confirmed working at the time; if connectivity could not be confirmed (e.g. the gateway
was not routing) the result is `ERROR` (inconclusive), never a dead-link false pass.
The same holds if a crafted packet could not be sent, or if the capture window
(`--duration`) may have ended before the last one. A `PASS` says so when IPv6 was not
tested because the workstation has no IPv6 route or the gateway has no IPv6 uplink. On
Qubes the uplink needs `qvm-features sys-leaktest ipv6 1` in dom0, then a restart of
sys-leaktest and of the qubes connected to it.

sys-leaktest must be a functioning NetVM when tested -- boot it in **unrestricted admin
mode** (a normal boot that keeps `ip_forward=1` and NetVM routing up), NOT sysmaint mode
(a maintenance boot that disables forwarding and severs Tor for everything behind it).

## Limitations

- From inside the workstation a probe observes **replies**: a `FAIL` on a reply is
  proof, but an outbound packet whose reply is filtered is not seen. The gateway-side
  `anon-leak-gateway-test` (above) removes this blind spot -- it sees the outbound
  packet at the monitor NetVM directly, not the reply.
- The `ip`, `curl`, and `ping` helpers are resolved by trusted absolute path first,
  so a poisoned `$PATH` cannot swap in a fake and forge a verdict.
