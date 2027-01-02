"""D-213 grant and issuer-key renewal. One independent transition per output."""
import json
from pathlib import Path
import time
import urllib.request

from tools import issuer_public_key as keys
from tools.semantic_lease_recovery.bounded_recovery import Permanent, Temporary
from . import renewal_state as state
from .renewal_state import Retry


def keeper_profile(storage):
    folder = storage["root"]+"/"+storage["spaces"]["onboarding.config"]["name"]
    return dict(member="catalog", publicKeyFile=folder+"/issuer.pem")


def metadata(path):
    try:
        s = Path(path).lstat()
        return [s.st_dev, s.st_ino, s.st_mtime_ns, s.st_ctime_ns, s.st_size, s.st_mode]
    except OSError:
        return None


class GrantErrors(urllib.request.HTTPErrorProcessor):
    """Preserve the server's wait before HttpsGrant normalizes transport failures."""
    def https_response(self, request, response):
        if response.code == 200:
            return response
        with response:
            delay = keys.retry_after(response.headers.get("Retry-After"), time.time())
            if response.code in (400, 401, 403):
                try:
                    code = json.loads(response.read(4096)).get("error")
                except (ValueError, AttributeError):
                    code = None
                if code not in ("temporarily_unavailable", "server_error"):
                    error = Permanent("AUTHORITY_REVOKED" if code == "invalid_client" else "PERMANENT_FAILURE")
                    error.retry_after = delay
                    raise error
            reason = "RATE_LIMITED" if response.code == 429 else "SERVICE_UNAVAILABLE"
            raise Temporary(reason, retry_after=delay)


def grant(profile, scope, target, context):
    from tools.semantic_policy_token_owner.producer import (
        Binding, CredentialFile, HttpsGrant, NoRedirect, token_response)
    binding = Binding(profile["endpoint"], profile["client"], scope, str(target.parent), target.name,
                      profile["gid"], minimum_remaining=16)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(),
                                         urllib.request.HTTPSHandler(context=context), GrantErrors())
    client = HttpsGrant(lambda: (time.time(), time.monotonic()), context, opener)
    try:
        secret = CredentialFile(profile["credential"]).read()
    except (OSError, Permanent):
        raise Retry("CONFIG", refused=True) from None
    try:
        response = client.request(binding, secret, time.monotonic()+10)
    except Temporary as exc:
        raise Retry("RATE" if exc.code == "RATE_LIMITED" else "IAM", after=exc.retry_after) from None
    except Permanent as exc:
        reason = "CLIENT" if exc.code == "AUTHORITY_REVOKED" else "DENIED"
        raise Retry(reason, refused=True, after=getattr(exc, "retry_after", 0)) from None
    if not isinstance(response, dict) or not {"access_token", "expires_in", "token_type"} <= response.keys():
        raise Retry("IAM")
    try:
        token, seconds = token_response(response, binding)
        if set(response.get("scope", "").split()) != set(scope.split()):
            raise ValueError
        return token, seconds
    except (Permanent, ValueError, AttributeError):
        raise Retry("CLAIMS", refused=True) from None


def verified(keeper, token):
    try:
        return keeper.verified_key(token)
    except keys.Wait as exc:
        if exc.reason == "ISSUER_HTTP_429":
            raise Retry("RATE", after=exc.delay) from None
        if exc.reason.startswith("ISSUER_HTTP_") or exc.reason == "ISSUER_UNREACHABLE":
            raise Retry("IAM", refused=exc.reason in ("ISSUER_HTTP_401", "ISSUER_HTTP_403"),
                        after=exc.delay) from None
        if exc.state == "REFUSED":
            raise Retry("SIGNATURE", refused=True) from None
        raise Retry("KEY") from None


def payload(token):
    return json.loads(keys.unbase64(token.split(".")[1]))


def attempt(profile, member, scope, context, check_profile, setup_error=None):
    from . import renew
    target = Path(profile["directory"])/member
    config = profile.get("keeper", {})
    key = Path(config["publicKeyFile"]) if member == config.get("member") else None
    gid = profile["gid"]

    def inputs():
        # No secret-derived identifiers. An atomic replacement or a permission
        # change is enough to wake a refused identity before its next probe.
        return state.fingerprint([profile, metadata(profile["credential"]), metadata(profile["ca"])])

    def files():
        return [metadata(target)] + ([metadata(key)] if key else [])

    original = inputs()

    def work(previous):
        if setup_error:
            raise setup_error
        before = files()
        started = time.monotonic()
        if profile["endpoint"] != profile["issuer"]+"/protocol/openid-connect/token":
            raise Retry("CONFIG", refused=True)
        keeper = keys.Keeper(dict(issuer=profile["issuer"], caFile=profile["ca"], groupId=gid,
                                  tokenFile=str(target), publicKeyFile=str(key) if key else None),
                             context=context)
        token, seconds = grant(profile, scope, target, context)
        try:
            claims = payload(token)
            issued, expires = claims["iat"], claims["exp"]
            if (type(issued) is not int or type(expires) is not int or claims.get("typ") != "Bearer"
                    or not 0 < expires-issued <= 3600 or seconds > expires-issued+5):
                raise ValueError
            if issued > time.time()+5 or expires <= time.time()+15 or claims.get("nbf", 0) > time.time():
                raise Retry("CLOCK")
            renew.check_claims(token, profile, scope, time.time())
        except (ValueError, KeyError, TypeError, IndexError, AttributeError):
            raise Retry("CLAIMS", refused=True) from None
        raw = verified(keeper, token)
        # Re-read the actual file too: the previous process could have died
        # after rename and before committing CURRENT.
        floor = previous["iat"]
        if before[0]:
            try:
                old = payload(target.read_text("ascii"))
                if type(old["iat"]) is int and old["exp"] > time.time():
                    floor = max(floor, old["iat"])
            except (ValueError, KeyError, TypeError, IndexError):
                pass
        if issued < floor or (issued == floor and expires < previous["exp"]):
            raise Retry("STALE")

        def guard():
            if not check_profile() or inputs() != original or metadata(target) != before[0]:
                raise Retry("CHANGED", refused=True)
            now = time.time()
            if time.monotonic()-started > 30 or not now-35 <= issued <= now+5 or expires <= now+15:
                raise Retry("STALE")

        def commit():
            # The replacement token is already staged and fsynced here.
            guard()
            if not key:
                return
            # One writer for the single-PEM interface. No other grant, cached
            # JWT or installer snapshot can move it back to a passive key.
            from tools.semantic_policy_token_owner.producer import protected_directory
            with protected_directory(key.parent, gid=gid, mode=0o750):
                if key.is_symlink() or metadata(key) != before[1]:
                    raise Retry("CHANGED", refused=True)
                try:
                    keeper.publish(raw, guard)
                except keys.Wait:
                    raise Retry("STORAGE") from None
            guard()

        renew.publish(target, token, gid, commit)
        # With the managed realm (900 s), begin after 45 s, leaving ~855 s.
        delay = min(profile["interval"], (expires-time.time())/4)
        return issued, expires, max(1, delay), files()

    return state.transition(state.record(profile, member), original, work,
                            lambda row: not setup_error and row.get("files") == files())


def cycle(profile, context, check_profile, prepare=None):
    # An explicit invalid_client applies to every scope of this credential.
    # Serialize just this role so that a second worker cannot start another
    # scope while the first is recording the refusal.
    try:
        with state.locked(state.record(profile, "@client")):
            setup_error = None
            # Only inside the turn: a token that another worker is publishing changes
            # the folder, and the protected check would take it for tampering.
            if prepare:
                try:
                    context = prepare()
                except Retry as exc:
                    setup_error = exc
            return run_members(profile, context, check_profile, setup_error)
    except OSError:
        return 75


def run_members(profile, context, check_profile, setup_error):
    pending = False
    # Oldest attempt first. If systemd has to reap a stalled connection, the
    # next invocation starts with the siblings it did not reach.
    def last_attempt(member):
        try:
            row = json.loads(state.record(profile, member).read_bytes())
            return -1 if row["reason"] == "CLIENT" else float(row["at"])
        except (OSError, ValueError, TypeError, KeyError):
            return 0

    for member in sorted(profile["files"], key=last_attempt):
        scope = profile["files"][member]
        try:
            if not attempt(profile, member, scope, context, check_profile, setup_error):
                if state.reason(state.record(profile, member)) == "CLIENT":
                    return 75
                pending = True
        except Exception:
            # Even a busy lock or an unwritable journal must not starve siblings.
            pending = True
    return 75 if pending or setup_error else 0
