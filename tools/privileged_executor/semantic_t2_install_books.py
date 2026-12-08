"""Validate the configured Semantic T2 release pairs before A2 installation."""

import json
from pathlib import Path
import re


def validate(cfg, roles, last, stamps, families, manifests, check, safe, book_file, delivery_pin):
    wait = cfg.get("r3RenewalWaitSeconds", 15)
    check(type(wait) is int and 1 <= wait <= 60, "R3_RENEWAL_WAIT_PROFILE")
    semantic = cfg.get("semantic", {})
    check(type(semantic) is dict and semantic.keys() <= {"reviewBatch"}, "SEMANTIC_REVIEW_BATCH_PROFILE")
    if "reviewBatch" in semantic:
        batch = semantic["reviewBatch"]
        check(type(batch) is dict and batch.keys() == {"enabled"} and type(batch["enabled"]) is bool,
              "SEMANTIC_REVIEW_BATCH_PROFILE")
    base = cfg["semanticT2Base"]
    quota_window = "r3QuotaBooks" in cfg
    releases = base.get("releases", {})
    check(isinstance(releases, dict), "SEMANTIC_T2_RELEASE_PROFILE")
    legacy_last = last
    if releases:
        legacy_return = "issue-42" in roles and "41" not in releases
        legacy_last = 44 if quota_window else (42 if legacy_return else 43)
    check(legacy_last == 44 if quota_window else legacy_last in (42, 43), "SEMANTIC_T2_PROFILE")
    check(all(isinstance(base[key], str) and re.fullmatch("[0-9a-f]{64}", base[key])
              for key in stamps), "SEMANTIC_T2_PROFILE")

    reserved = ({41, 42} if legacy_last == 42 else {41}) if "books" in base else set()
    if quota_window:
        reserved.update((43, 44))
    release_images = {}
    release_versions = set()
    for origin, books in releases.items():
        check(re.fullmatch(r"[1-9][0-9]{1,2}", origin) and 40 < int(origin) <= last - 2
              and isinstance(books, dict)
              and set(books) == {"site", "python", "delivery", "d042", "volatileSource"},
              "SEMANTIC_T2_RELEASE_PROFILE")
        for name in ("site", "python", "d042"):
            book_file(books[name], "SEMANTIC_T2_BOOK_BINDING")
        site = json.loads(Path(books["site"]["path"]).read_bytes())
        check(site["schema"] == "ouf.semantic-provider-r3-t2-book-site.v2"
              and re.fullmatch(r"sha256:[0-9a-f]{64}", site["image"]),
              "SEMANTIC_T2_RELEASE_SITE_DRIFT")
        release_images[int(origin)] = site["image"]
        book_file(site["baseAuthorization"], "SEMANTIC_T2_BOOK_BINDING")
        check(json.loads(Path(site["baseAuthorization"]["path"]).read_bytes())["sequence"]
              == int(origin), "SEMANTIC_T2_RELEASE_SITE_DRIFT")
        volatile = Path(books["volatileSource"])
        check(volatile.is_absolute() and volatile.is_dir(), "SEMANTIC_T2_VOLATILE_SOURCE")
        safe(volatile)
        family = "t2-release-" + origin
        manifests[family] = delivery_pin(books, "SEMANTIC_T2_BOOK_DELIVERY")
        pair = {int(origin) + 1, int(origin) + 2}
        check(not pair.intersection(reserved | release_versions)
              and (not quota_window or min(pair) > legacy_last), "SEMANTIC_T2_RELEASE_BOOK_OCCUPIED")
        families.update(dict.fromkeys(pair, family))
        release_versions.update(pair)
    if release_images:
        check(release_images[max(release_images)] == cfg["nextSuccessorImage"]["ci"]["imageId"],
              "SEMANTIC_T2_RELEASE_SITE_DRIFT")
    return legacy_last, release_versions
