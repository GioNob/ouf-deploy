import unittest

from vm.g3.adapter_switch_dns import dns_response


class AdapterSwitchDnsTests(unittest.TestCase):
    name = b"\x07adapter\x07example\x00"
    request_header = bytes.fromhex("1234 0100 0001 0000 0000 0000")
    address = "192.0.0.9"

    def test_aaaa_is_noerror_with_no_records(self):
        question = self.name + bytes.fromhex("001c 0001")
        reply = dns_response(self.request_header + question, {self.name}, self.address)
        self.assertEqual(reply, bytes.fromhex("1234 8180 0001 0000 0000 0000") + question)

    def test_a_keeps_the_ipv4_record(self):
        question = self.name + bytes.fromhex("0001 0001")
        reply = dns_response(self.request_header + question, {self.name}, self.address)
        self.assertEqual(reply, bytes.fromhex("1234 8180 0001 0001 0000 0000") + question
                         + bytes.fromhex("c00c 0001 0001 0000001e 0004 c0000009"))
