"""DNS replies for the IPv4-only G3 adapter switch fixture."""
import struct
from ipaddress import IPv4Address


def dns_response(query, questions, address):
    a_question = struct.pack("!HH", 1, 1)
    aaaa_question = struct.pack("!HH", 28, 1)
    question_type = query[-4:]
    if query[12:-4] not in questions or question_type not in (a_question, aaaa_question):
        return None

    records = b""
    if question_type == a_question:
        records = struct.pack("!HHHIH", 0xc00c, 1, 1, 30, 4) + IPv4Address(address).packed
    # AAAA is NOERROR with no answer records for this IPv4-only peer.
    header = struct.pack("!5H", 0x8180, 1, int(bool(records)), 0, 0)
    return query[:2] + header + query[12:] + records
