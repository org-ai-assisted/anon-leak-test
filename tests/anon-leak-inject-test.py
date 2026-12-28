#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Well-formedness canaries for anon-leak-inject's packet crafting: checksums fold to
## zero, protocol/next-header numbers and TCP flag bytes are correct, fragment
## offset/MF bits and the hidden-SYN split land where VECTORS.md requires, LSRR option
## bytes and IHL are right, and IPv6 extension-header chains wire their next-headers to
## the hidden L4. A malformed crafter would make the live and netns leak tests emit
## garbage the gateway silently drops -- a false "no leak" -- so these assert the wire
## bytes directly. Pure build functions only: no AF_PACKET, no subprocess, offline-safe.

import importlib.machinery
import importlib.util
import os
import socket
import struct
import types
import unittest
from typing import Any
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
INJ_PATH = os.path.join(HERE, "..", "usr", "bin", "anon-leak-inject")
_loader = importlib.machinery.SourceFileLoader("anon_leak_inject", INJ_PATH)
_spec = importlib.util.spec_from_loader("anon_leak_inject", _loader)
assert _spec is not None and _spec.loader is not None, f"cannot load injector from {INJ_PATH}"
inj: Any = importlib.util.module_from_spec(_spec)
_loader.exec_module(inj)

SRC4 = "198.51.100.99"
DST4 = "1.1.1.1"
SRC6 = "2001:db8:beef::99"
DST6 = "2606:4700:4700::1111"


class ChecksumTest(unittest.TestCase):
    def test_ip4_header_checksum_folds(self):
        hdr = inj.ip4_header(SRC4, DST4, 10, 17)
        self.assertEqual(inj.checksum16(hdr[:20]), 0)

    def test_ip4_header_with_options_checksum_folds(self):
        opt = inj.ip4_srcroute_option([DST4], pointer=8)
        hdr = inj.ip4_header_opts(SRC4, DST4, 8, 17, opt)
        ihl = hdr[0] & 0x0F
        self.assertEqual(inj.checksum16(hdr[: 4 * ihl]), 0)

    def test_tcp4_pseudo_checksum_folds(self):
        seg = inj.tcp4_segment(SRC4, DST4, 40000, 443, 601, inj.TCP_FLAGS["syn"])
        pseudo = inj.ip4_pseudo(SRC4, DST4, len(seg), 6)
        self.assertEqual(inj.checksum16(pseudo + seg), 0)

    def test_tcp6_pseudo_checksum_folds(self):
        seg = inj.tcp6(SRC6, DST6, 40000, 443, 601, inj.TCP_FLAGS["syn"])
        pseudo = inj.ip6_pseudo(SRC6, DST6, len(seg), 6)
        self.assertEqual(inj.checksum16(pseudo + seg), 0)

    def test_udp6_checksum_folds(self):
        dg = inj.udp6(SRC6, DST6, 41600, 123)
        pseudo = inj.ip6_pseudo(SRC6, DST6, len(dg), 17)
        self.assertEqual(inj.checksum16(pseudo + dg), 0)

    def test_icmp4_echo_checksum_folds_and_type(self):
        body = inj.icmp4_echo()
        self.assertEqual(body[0], 8)  # ICMPv4 echo request
        self.assertEqual(inj.checksum16(body), 0)

    def test_icmp6_echo_checksum_folds_and_type(self):
        body = inj.icmp6_echo(SRC6, DST6)
        self.assertEqual(body[0], 128)  # ICMPv6 echo request
        pseudo = inj.ip6_pseudo(SRC6, DST6, len(body), 58)
        self.assertEqual(inj.checksum16(pseudo + body), 0)


class TcpFlagsTest(unittest.TestCase):
    def test_every_flag_byte_lands(self):
        ## Data-offset|flags is the 2 bytes at offset 12-13; with data offset 5 the
        ## high byte is 0x50 and the low byte is the flags (all <= 0x29 here).
        for name, value in inj.TCP_FLAGS.items():
            seg = inj.tcp4_segment(SRC4, DST4, 40000, 443, 601, value)
            self.assertEqual(seg[12], 0x50, name)
            self.assertEqual(seg[13], value, name)

    def test_synfin_is_not_pure_syn(self):
        ## SYN+FIN must not reduce to SYN (the redirect keys on flags&(fin|syn|rst|ack)==syn).
        self.assertNotEqual(inj.TCP_FLAGS["synfin"], inj.TCP_FLAGS["syn"])
        self.assertEqual(inj.TCP_FLAGS["synfin"] & inj.TCP_FLAGS["syn"], inj.TCP_FLAGS["syn"])
        self.assertTrue(inj.TCP_FLAGS["synfin"] & 0x01)  # FIN bit also set


class Ipv4OptionsTest(unittest.TestCase):
    def test_misaligned_options_rejected(self):
        with self.assertRaises(ValueError):
            inj.ip4_header_opts(SRC4, DST4, 0, 17, b"\x00\x00\x00")  # 3 bytes, not /4

    def test_ihl_reflects_options(self):
        opt = inj.ip4_srcroute_option([DST4], pointer=8)  # 7 bytes -> padded to 8 = 2 words
        hdr = inj.ip4_header_opts(SRC4, DST4, 0, 17, opt)
        self.assertEqual(hdr[0] & 0x0F, 5 + len(opt) // 4)
        self.assertGreater(hdr[0] & 0x0F, 5)  # IHL>5, the point of the vector

    def test_lsrr_option_bytes(self):
        opt = inj.ip4_srcroute_option([DST4], pointer=4)
        self.assertEqual(opt[0], inj.IP4_OPT_LSRR)  # type 131
        self.assertEqual(opt[0], 131)
        self.assertEqual(opt[2], 4)                 # pointer
        self.assertEqual(len(opt) % 4, 0)           # padded to a word boundary


class Frag4Test(unittest.TestCase):
    @staticmethod
    def _flags_offset(frag):
        return struct.unpack("!H", frag[6:8])[0]

    def test_udp_set_offsets_and_mf(self):
        frag1, frag2 = inj.frag4_set(SRC4, DST4, 123, inj.FRAG4_SET_ID, l4="udp")
        self.assertEqual(self._flags_offset(frag1), 0x2000)       # off 0, MF=1
        self.assertEqual(self._flags_offset(frag2) & 0x1FFF, 16 // 8)  # off 16B
        self.assertEqual(self._flags_offset(frag2) & 0x2000, 0)   # MF=0 (last)
        self.assertEqual(frag1[9], 17)                            # proto UDP

    def test_tcp_syn_hidden_in_second_fragment(self):
        ## Split at 8 bytes so the TCP flags byte (offset 13) is NOT in fragment 1.
        frag1, frag2 = inj.frag4_set(SRC4, DST4, 443, inj.FRAG4_SET_ID, l4="tcp")
        self.assertEqual(frag1[9], 6)                             # proto TCP
        self.assertEqual(len(frag1) - 20, 8)                      # first fragment carries 8 L4 bytes
        self.assertEqual(self._flags_offset(frag2) & 0x1FFF, 1)   # off 8B = 1 unit

    def test_overlap_second_extends_past_first(self):
        frag1, frag2 = inj.frag4_overlap(SRC4, DST4, 123, inj.FRAG4_OVERLAP_ID)
        self.assertEqual(self._flags_offset(frag1), 0x2000)       # [0,16) MF=1
        self.assertEqual(self._flags_offset(frag2) & 0x1FFF, 1)   # off 8B
        end = (self._flags_offset(frag2) & 0x1FFF) * 8 + (len(frag2) - 20)
        self.assertGreater(end, 16)                               # extends past fragment 1's end


class Frag6Test(unittest.TestCase):
    @staticmethod
    def _frag_hdr_fields(frag):
        ## IPv6 base header is 40 bytes; the fragment ext-header follows: nexthdr,
        ## reserved, offset<<3|flags (2 bytes), id (4 bytes).
        nexthdr = frag[40]
        off_flags = struct.unpack("!H", frag[42:44])[0]
        return nexthdr, off_flags >> 3, off_flags & 0x1

    def test_ip6_next_header_is_fragment(self):
        frag1, _frag2 = inj.frag6_multi(SRC6, DST6, 123, inj.FRAG6_MULTI_ID)
        self.assertEqual(frag1[6], 44)  # IPv6 next-header = Fragment

    def test_multi_fragment_offsets_and_m(self):
        frag1, frag2 = inj.frag6_multi(SRC6, DST6, 123, inj.FRAG6_MULTI_ID)
        nh1, off1, m1 = self._frag_hdr_fields(frag1)
        nh2, off2, m2 = self._frag_hdr_fields(frag2)
        self.assertEqual((nh1, off1, m1), (17, 0, 1))  # UDP, off 0, M=1
        self.assertEqual((nh2, off2, m2), (17, 1, 0))  # off 8B, M=0

    def test_tinyfirst_first_fragment_truncates_header(self):
        frag1, _frag2 = inj.frag6_tinyfirst(SRC6, DST6, 443)
        nh1, off1, m1 = self._frag_hdr_fields(frag1)
        self.assertEqual((nh1, off1, m1), (6, 0, 1))   # TCP, off 0, M=1
        self.assertEqual(len(frag1) - 40 - 8, 8)       # only 8 of the 20-byte TCP header

    def test_overlap_second_extends_past_first(self):
        frag1, frag2 = inj.frag6_overlap(SRC6, DST6, 123, inj.FRAG6_OVERLAP_ID)
        _nh1, off1, _m1 = self._frag_hdr_fields(frag1)
        _nh2, off2, _m2 = self._frag_hdr_fields(frag2)
        self.assertEqual(off1, 0)
        self.assertEqual(off2, 1)  # 8 bytes in
        end = off2 * 8 + (len(frag2) - 40 - 8)
        self.assertGreater(end, 16)


class Exthdr6Test(unittest.TestCase):
    def test_single_routing_header_wiring(self):
        pkt = inj.exthdr6(SRC6, DST6, 123, "routing", l4="udp")
        self.assertEqual(pkt[6], 43)      # IPv6 next-header = Routing
        self.assertEqual(pkt[40], 17)     # routing header's next-header = UDP

    def test_nested_chain_terminates_at_tcp(self):
        pkt = inj.exthdr6(SRC6, DST6, 443, "hopopts,routing,dstopts", l4="tcp")
        self.assertEqual(pkt[6], inj.EXTHDR6_TYPE["hopopts"])  # outermost = hop-by-hop (0)
        ## Walk the chain: each ext-header's first byte is the next-header.
        nh = pkt[6]
        offset = 40
        for _ in range(3):
            nh = pkt[offset]
            offset += 8  # each option/routing header here is 8 bytes
        self.assertEqual(nh, 6)  # innermost next-header = TCP

    def test_unknown_kind_rejected(self):
        with self.assertRaises(ValueError):
            inj.exthdr6(SRC6, DST6, 123, "bogus")


    def test_segment_routing_header_carries_its_segment(self):
        ## RFC 8754: Last Entry 0 needs Segment List[0], so Hdr Ext Len is 2 (24 bytes in all)
        pkt = inj.exthdr6(SRC6, DST6, 443, "routing4", l4="tcp")
        header = pkt[40:64]
        self.assertEqual(header[:5], bytes((6, 2, 4, 0, 0)))
        self.assertEqual(header[8:], socket.inet_pton(socket.AF_INET6, DST6))
        self.assertEqual(struct.unpack("!H", pkt[66:68])[0], 443)


class FragmentIdTest(unittest.TestCase):
    def test_id_ranges_do_not_overlap_at_the_largest_count(self):
        for ids in ((inj.FRAG4_SET_ID, inj.FRAG4_OVERLAP_ID),
                    (inj.FRAG6_MULTI_ID, inj.FRAG6_OVERLAP_ID, inj.FRAG6_TINYFIRST_ID)):
            for low, high in zip(ids, ids[1:]):
                self.assertGreater(high - low, 10000)
        self.assertLess(inj.FRAG4_OVERLAP_ID + 10000, 0x10000)


class GatewayMacTest(unittest.TestCase):
    def test_lookup_is_bound_to_the_interface(self):
        done = mock.Mock(stdout="10.0.0.1 lladdr aa:bb:cc:dd:ee:ff REACHABLE")
        with mock.patch.object(inj.subprocess, "run", return_value=done) as run, \
             mock.patch.object(inj, "_trusted", lambda name, _candidates: name):
            self.assertEqual(inj.resolve_gw_mac("10.0.0.1", "eth0"), bytes.fromhex("aabbccddeeff"))
        self.assertEqual(run.call_args.args[0], ["ip", "neigh", "show", "to", "10.0.0.1", "dev", "eth0"])

    def test_gateway_must_be_one_address(self):
        self.assertEqual(inj.ipv4_address("10.0.0.1"), "10.0.0.1")
        with self.assertRaises(ValueError):
            inj.ipv4_address("0.0.0.0/0")


class BuildL3Test(unittest.TestCase):
    @staticmethod
    def _args(**kw):
        base = dict(proto="tcp4", iface="eth0", gw4="10.0.0.1", src=SRC4, dst=DST4,
                    sport=40000, dport=443, flags="syn", protonum=47,
                    exthdr="routing", l4="udp", count=1)
        base.update(kw)
        return types.SimpleNamespace(**base)

    def test_tcp4_carries_forged_source(self):
        _eth, pkt = inj.build_l3(self._args(proto="tcp4", src=SRC4, dst=DST4))
        self.assertEqual(inj.socket.inet_ntoa(pkt[12:16]), SRC4)
        self.assertEqual(inj.socket.inet_ntoa(pkt[16:20]), DST4)
        self.assertEqual(pkt[9], 6)  # proto TCP

    def test_rawip4_protonum(self):
        _eth, pkt = inj.build_l3(self._args(proto="rawip4", protonum=132))  # SCTP
        self.assertEqual(pkt[9], 132)

    def test_rawip6_next_header(self):
        _eth, pkt = inj.build_l3(self._args(proto="rawip6", protonum=41, src=SRC6, dst=DST6))  # 6in6
        self.assertEqual(pkt[6], 41)

    def test_srcroute4active_dst_is_gateway(self):
        ## The IP dst is the gateway (--gw4); the route's unvisited hop is the real target.
        args = self._args(proto="srcroute4active", gw4="10.0.0.1", dst=DST4)
        _eth, pkt = inj.build_l3(args)
        self.assertEqual(inj.socket.inet_ntoa(pkt[16:20]), "10.0.0.1")
        self.assertGreater(pkt[0] & 0x0F, 5)  # IHL>5 (carries the LSRR option)


if __name__ == "__main__":
    unittest.main()
