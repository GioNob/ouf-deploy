"""Local probe contract. A privileged local agent must query the live process.
No expected hash is sent. Never infer loaded state from files or a TLS handshake.
"""
import json
import os
import socket
import struct

if __package__:
    from .flow import MissingAck, NegativeAck
else:
    from flow import MissingAck, NegativeAck


def request(role, authority, challenge):
    return dict(schema="ouf.tls-ack.v1", role=role, authority=authority, challenge=challenge)


def exchange(query):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as channel:
        channel.settimeout(3)
        channel.connect("/run/ouf-certificati/ack.sock")
        _, uid, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid != 0:
            raise MissingAck
        channel.sendall(json.dumps(query).encode("ascii"))
        packet, _, flags, _ = channel.recvmsg(65536)
        if flags & socket.MSG_TRUNC:
            raise MissingAck
        return json.loads(packet)


def confirm(role, authority, leaf, issuer, anchors, *, challenge=None, staging=False, trust_only=False):
    """SHA-256 of DER, sorted trust set limited to this authority.
    Trust-only clients have null leaf/issuer. Only a dual-trust staging barrier
    may accept the local supervisor's proof of stopped + fenced cold start.
    """
    query = request(role, authority, challenge or os.urandom(16).hex())
    try:
        answer = exchange(query)
    except (OSError, ValueError) as error:
        raise MissingAck from error
    if not isinstance(answer, dict) or any(answer.get(k) != v for k, v in query.items()):
        raise MissingAck
    if staging and answer == dict(query, status="stopped-fenced", anchors=sorted(anchors)):
        return
    if answer.get("status") != "running":
        raise MissingAck
    if staging and (leaf is not None or trust_only):
        # The old process may still serve an expired generation. At this
        # barrier only loaded trust matters. Never use this for retirement.
        if set(answer) == {*query, "status", "leafSha256", "issuerSha256", "anchors"} and (
                answer["issuerSha256"] in anchors and answer["anchors"] == sorted(anchors)):
            return
    if answer != dict(query, status="running", leafSha256=leaf, issuerSha256=issuer,
                      anchors=sorted(anchors)):
        raise NegativeAck


def observation(leaf, issuer, anchors):
    return dict(leafSha256=leaf, issuerSha256=issuer, anchors=sorted(anchors))


def quorum(authority, expected):
    """The local supervisor must snapshot the entire running cohort at once.
    It must discard the snapshot if any process epoch changes during collection.
    No expected value is sent. No v1 per-role fallback, fence or saved receipt.
    """
    query = dict(schema="ouf.tls-quorum.v1", challenge=os.urandom(16).hex(),
                 authority=authority, roles=sorted(expected))
    try:
        answer = exchange(query)
    except (OSError, ValueError) as error:
        raise MissingAck from error
    if not expected or answer != dict(query, status="running", loaded=expected):
        raise MissingAck
