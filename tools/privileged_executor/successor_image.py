"""Semantic CI image admission and Flyway review for the existing A2 cutover."""
from pathlib import Path
import tempfile

from mandate import Held, digest, need
from module_release.contract import CI_COORDINATES, NAME, SEMANTIC_SCHEMA, Held as ReleaseHeld, matches, package, validate_ci
from module_release.docker import Docker
from module_release.provenance import select_artifact, verify_tested_tree


def inventory(entries):
    need(isinstance(entries, list) and all(isinstance(row, (str, dict)) and row for row in entries),
         "MIGRATION_INVENTORY_REQUIRED")
    stamps = {digest(row) for row in entries}
    need(len(stamps) == len(entries), "DUPLICATE_MIGRATION")
    return stamps


def admit(cfg, journal, source_get, *, row_archive=None, image_change=None):
    spec = cfg["successorImage"]
    ci = spec["ci"]
    repo = ci["repository"]
    try:
        need(set(ci) == set(CI_COORDINATES), "SEMANTIC_CI_PROFILE_REQUIRED")
        validate_ci(ci)
        if ci["manifestSchema"] == SEMANTIC_SCHEMA:
            need(spec["migrationsField"] == "flywayMigrations", "SEMANTIC_MIGRATION_MANIFEST_FIELD")
        need(repo.split("/")[-1] == "ouf-semantic-registry" and matches(NAME, ci["workflow"])
             and type(ci["pullRequest"]) is int and ci["pullRequest"] > 0
             and matches(NAME, ci["manifestSchema"]) and matches(NAME, spec["migrationsField"])
             and Path(spec["inbox"]).is_absolute(), "SEMANTIC_CI_PROFILE_REQUIRED")
        previous = inventory(spec["predecessorMigrations"])
        selected = select_artifact(reviewed_publisher(spec, row_archive, image_change), ci["runId"], ci["artifactId"], source_get,
                                   artifact_prefix="semantic-registry-governed-image")
        need(all(selected[k] == value for k, value in ci.items()), "SEMANTIC_CI_PINS_CHANGED")
        with tempfile.TemporaryFile(dir=journal.path) as archive:
            facts = package(spec, archive, migrations_field=spec["migrationsField"], semantic_pair=image_change is not None)
            verify_tested_tree(selected, facts, source_get)
            current = reviewed_inventory(spec, facts, row_archive, image_change)
            need(previous <= current, "PREDECESSOR_MIGRATIONS_CHANGED")
            added = [row for row in facts["migrations"] if digest(row) not in previous]
            approved = {"ci": ci, **facts, "newMigrations": added}
            archive.seek(0)
            runtime = Docker({"dockerSocket": cfg["socket"], "ci": ci})
            journal.effect("load-image", approved, lambda: runtime.load(archive, facts))
            return approved
    except ReleaseHeld as exc:
        raise Held(str(exc)) from None


def migration_review(plan, stage):
    image = plan.get("successorImage")
    if "committedFrom" in plan and "databaseMigration" in stage:
        return None
    if "databaseMigration" in stage:
        return digest({"mode": "governed-sql", "stage": digest(stage), "plan": digest(plan)})
    if image and image["newMigrations"]:
        return digest({"mode": "spring-flyway", "stage": digest(stage), "plan": digest(plan),
                       "imageId": image["ci"]["imageId"], "newMigrations": image["newMigrations"]})
    return None


def live_manifest(cfg, image):
    specs = [cfg[k] for k in ("nextSuccessorImage", "successorImage")
             if k in cfg and cfg[k]["ci"]["imageId"] == image]
    need(len(specs) == 1 and specs[0]["migrationsField"] == "flywayMigrations"
         and specs[0]["ci"]["manifestSchema"] == SEMANTIC_SCHEMA
         and specs[0]["ci"]["repository"].split("/")[-1] == "ouf-semantic-registry", "LIVE_SEMANTIC_MANIFEST_REQUIRED")
    try:
        return package(specs[0], migrations_field="flywayMigrations")["migrations"]
    except ReleaseHeld as exc:
        raise Held(str(exc)) from None


def publisher(ci, row_archive):
    if row_archive is None:
        return ci
    from semantic_t2_install_books import ROW_BRANCH, row_ci
    row_ci(ci, None, need)
    return dict(ci, sourceBranch=ROW_BRANCH)


def admitted_inventory(spec, facts, row_archive):
    if row_archive is not None:
        need(facts["archiveSha256"] == row_archive and facts["migrations"] == spec["predecessorMigrations"],
             "SEMANTIC_ROW_MODEL_DRIFT")
    return inventory(facts["migrations"])


def reviewed_publisher(spec, archive, change):
    ci = spec["ci"]
    if change is None:
        return publisher(ci, archive)
    from semantic_t2_install_books import ci_inventory, image_pair
    image_pair(change, need)
    candidate = change["target"]
    need(ci == candidate["ci"] and archive == candidate["archiveSha256"]
         and spec["predecessorMigrations"] == ci_inventory(change["source"]), "SEMANTIC_ROW_MODEL_DRIFT")
    return dict(ci, sourceBranch=candidate["sourceBranch"])


def reviewed_inventory(spec, facts, archive, change):
    if change is not None:
        from semantic_t2_install_books import ci_inventory
        candidate = change["target"]
        need(facts["testedCommit"] == candidate["testedCommit"], "SEMANTIC_CI_PINS_CHANGED")
        spec = dict(spec, predecessorMigrations=ci_inventory(candidate))
    return admitted_inventory(spec, facts, archive)
