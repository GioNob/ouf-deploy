import socket
import struct
import unittest
from unittest.mock import patch

import test_semantic_provider_r3_adapter_transition as transition
from vm.g3.adapter_switch_dns import (
    LEASE_DNS_PORT, LEASE_DNS_TTL, LEASE_RESOLVER, PROVIDER_ADDRESS,
    dns_response, observe_with_denial, provider_questions,
)


class AdapterSwitchDnsTests(unittest.TestCase):
    name = b"\x07adapter\x07example\x00"
    request_header = bytes.fromhex("1234 0100 0001 0000 0000 0000")
    def test_a_keeps_the_ipv4_record(self):
        question = self.name + bytes.fromhex("0001 0001")
        reply = dns_response(self.request_header + question, {self.name}, PROVIDER_ADDRESS)
        self.assertEqual(reply, bytes.fromhex("1234 8180 0001 0001 0000 0000") + question
                         + bytes.fromhex("c00c 0001 0001 0000001e 0004 c0000009"))


class AdapterSwitchLeaseDnsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        transition.setUpModule()
        origin, _, returning = transition.fixture(sealed=False)
        docs = origin["documents"]
        compose = transition.C
        cls.dns = compose.contract_module(docs["versions/39/source/tools/semantic_lease_recovery/dns.py"],
                                          "vm_d115_lease_dns")
        profile = compose.document(docs["versions/39/supervisor/dns-profile.json"])
        cls.timeout = profile["timeoutSeconds"]
        cls.max_lease = profile["maxLeaseSeconds"]
        owner = compose.document(returning["files"]["coordinator"])
        flows = owner["kernel"]["providerFlows"]
        cls.requests = [(flow["endpoint"], 4, flow["allowedPrivateAddresses"]) for flow in flows]
        cls.questions = provider_questions(flows)

    def observe(self, reports, *, legacy_aaaa=False):
        def udp(family, peer, query, *_):
            calls.append((family, peer, query[12:-4], struct.unpack("!H", query[-4:-2])[0]))
            if legacy_aaaa and query[-4:] == b"\x00\x1c\x00\x01":
                return query[:2] + bytes.fromhex("8180 0001 0000 0000 0000") + query[12:]
            return dns_response(query, self.questions, PROVIDER_ADDRESS)

        calls = []
        with patch.object(self.dns, "_udp_response", udp):
            observations = observe_with_denial(self.dns, reports.append)(
                self.requests, [LEASE_RESOLVER], LEASE_DNS_PORT, self.timeout, self.max_lease)
        self.assertCountEqual(calls, [(socket.AF_INET, (LEASE_RESOLVER, LEASE_DNS_PORT), name, kind)
                                      for name in self.questions for kind in (1, 28)])
        return observations

    def test_emitted_39_dns_accepts_ipv4_and_authority_soa(self):
        reports = []
        observations = self.observe(reports)
        self.assertEqual(reports, [])
        self.assertEqual([row["hostname"] for row in observations], ["fixture0.invalid", "fixture1.invalid"])
        for row in observations:
            self.assertEqual(row["usableAddresses"], [PROVIDER_ADDRESS])
            self.assertEqual(row["minimumObservedTtlSeconds"], LEASE_DNS_TTL)
            aaaa = row["observations"][0]["types"]["AAAA"]
            self.assertTrue(aaaa["negative"])
            self.assertEqual(aaaa["addresses"], [])
            self.assertEqual(aaaa["ttls"], [LEASE_DNS_TTL])

    def test_receipt_keeps_underlying_denial_for_legacy_aaaa(self):
        reports = []
        with self.assertRaisesRegex(self.dns.DNSDenied, "^DNS_UNAVAILABLE$"):
            self.observe(reports, legacy_aaaa=True)
        self.assertEqual(reports, [{"code": "DNS_UNAVAILABLE", "missedResolvers": [
            {"resolver": LEASE_RESOLVER, "code": "DNS_EMPTY_ANSWER_WITHOUT_NEGATIVE_PROOF"}]}])
