"""Closed v1 release and return contract. Qualification is supplied by the release owner."""
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Protocol


VERSION = "ouf.change-frame.v1"


def digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode("ascii")).hexdigest()


def pin(value):
    return type(value) is str and value != "0"*64 and bool(re.fullmatch("[0-9a-f]{64}", value))


def name(value):
    return type(value) is str and bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def release_pin(release):
    require(type(release) is dict and release.keys() == {
        "image", "configurationSha256", "switches", "expectedSchema"}, "invalid release")
    image, switches = release["image"], release["switches"]
    require(type(image) is str and image.startswith("sha256:") and pin(image[7:])
            and pin(release["configurationSha256"]) and name(release["expectedSchema"])
            and type(switches) is dict and all(name(k) and type(v) is bool for k, v in switches.items()),
            "invalid release fields")
    return digest(release)


@dataclass(frozen=True)
class Change:
    module: str
    site: str
    role: str
    max_seconds: int
    source: str
    target: str
    source_digest: str
    target_digest: str
    qualification: str
    returning: bool

    def __post_init__(self):
        require(name(self.module) and name(self.role) and type(self.returning) is bool
                and all(pin(v) for v in (self.site, self.source, self.target, self.source_digest,
                                         self.target_digest, self.qualification))
                and self.source != self.target, "invalid change binding")
        require(type(self.max_seconds) is int and 0 < self.max_seconds < 2**31, "invalid maxSeconds")


def from_profile(profile, module, target):
    """Resolve exactly one qualified pair, in either direction, on the evolved schema."""
    require(type(profile) is dict and profile.keys() == {
        "contract", "module", "siteSha256", "maxSeconds", "current", "releases", "qualification"}
        and profile["contract"] == VERSION and profile["module"] == module, "invalid profile")
    q, releases = profile["qualification"], profile["releases"]
    require(type(q) is dict and q.keys() == {
        "module", "predecessor", "successor", "forwardRole", "returnRole",
        "compatibilitySha256", "urgentReturnSha256"}
        and q["module"] == module and name(q["forwardRole"]) and name(q["returnRole"])
        and q["forwardRole"] != q["returnRole"] and pin(q["compatibilitySha256"])
        and pin(q["urgentReturnSha256"]), "missing return qualification")
    current = profile["current"]
    require(type(releases) is dict and name(target) and name(current) and target != current
            and current in releases and target in releases, "unknown release")
    old, new = releases[current], releases[target]
    source, destination = release_pin(old), release_pin(new)
    require(old["expectedSchema"] == new["expectedSchema"], "incompatible schema")
    pair = q["predecessor"], q["successor"]
    require(pair in ((source, destination), (destination, source)), "unqualified pair")
    returning = destination == q["predecessor"]
    return Change(module, profile["siteSha256"], q["returnRole" if returning else "forwardRole"],
                  profile["maxSeconds"], source, destination, old["configurationSha256"],
                  new["configurationSha256"], digest(q), returning)


class Adapter(Protocol):
    """A trusted module under the deploy lock. Status must be a fresh observation."""
    contract: str
    module: str

    def beginDrain(self, initial: dict, seconds: int) -> dict: ...
    def status(self, *, successor: bool, deadline: float | None) -> dict: ...
    def authorizeUrgentReturn(self, initial: dict, failure: dict) -> dict: ...
    def proveQuiet(self, observation: dict) -> bool: ...
    def verifyFrame(self, initial: dict, urgent_event: str | None) -> bool: ...
    def activateFrame(self, first: dict, target: str, urgent_event: str | None,
                      deadline: float) -> dict: ...
