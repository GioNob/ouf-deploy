"""DNS replies for the IPv4-only G3 adapter switch fixture."""
import struct
from ipaddress import IPv4Address
from urllib.parse import urlsplit


LEASE_RESOLVER = "127.0.0.1"
LEASE_DNS_PORT = 15353
LEASE_DNS_TTL = 30
PROVIDER_ADDRESS = "192.0.0.9"


def provider_questions(flows):
    return {
        b"".join(bytes([len(label)]) + label.encode("ascii")
                 for label in urlsplit(flow["endpoint"]).hostname.split(".")) + b"\0"
        for flow in flows
    }


def dns_response(query, questions, address):
    a_question = struct.pack("!HH", 1, 1)
    aaaa_question = struct.pack("!HH", 28, 1)
    question_type = query[-4:]
    if query[12:-4] not in questions or question_type not in (a_question, aaaa_question):
        return None

    if question_type == a_question:
        records = struct.pack("!HHHIH", 0xc00c, 1, 1, LEASE_DNS_TTL, 4) + IPv4Address(address).packed
        header = struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    else:
        # R3 requires an authority SOA to accept AAAA NODATA. Its owner
        # is the queried name, and both SOA TTL and MINIMUM are positive.
        soa = b"\x02ns\xc0\x0c\x0ahostmaster\xc0\x0c" + struct.pack("!5I", 1, 60, 60, 600, LEASE_DNS_TTL)
        records = struct.pack("!HHHIH", 0xc00c, 6, 1, LEASE_DNS_TTL, len(soa)) + soa
        header = struct.pack("!5H", 0x8180, 1, 0, 1, 0)
    return query[:2] + header + query[12:] + records


def observe_with_denial(dns, report):
    observe_many = dns.observe_many

    def observe(*args, **kwargs):
        try:
            return observe_many(*args, **kwargs)
        except dns.DNSDenied as error:
            report({"code": str(error), "missedResolvers": getattr(error, "missed_resolvers", [])})
            raise

    return observe
