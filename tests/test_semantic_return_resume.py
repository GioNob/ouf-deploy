"""A new Semantic release after a closed return finds the returned SQL tail."""
import hashlib
import shutil
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path[:0] = [str(ROOT / "tools" / subdir) for subdir in
                ("privileged_executor", "semantic_provider_r3", "semantic_application_cutover")]
import mandate
import pipeline
import semantic_database as database
import store
from semantic_t2_install_books import sql_rows


def keep(path, value, *, replace=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    store.save(path, value, replace=replace)


def item(n, text=""):
    name = f"V{n}__step_{n}.sql"
    return {"name": name, "sha256": hashlib.sha256((name + text).encode()).hexdigest(), "checksum": n * 7}


class FakeDatabase:
    db = {"schema": "semantic", "database": "fixture"}

    def __init__(self, history):
        self.facts = {"databaseOid": "42", "history": history}

    def history(self, deadline=None):
        return self.facts


class ReturnResumeTest(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(store, "sync_dir"))
        self.enterContext(patch.object(store, "trusted", side_effect=lambda path, **_: Path(path)))
        self.source = {"migrations": [item(n) for n in (1, 2, 3)]}
        self.target = {"migrations": [item(n) for n in (1, 2, 3, 4, 5)]}
        self.pair = {"source": self.source, "target": self.target}
        self.model = {"imageChange": self.pair, "roles": {"forward": "forward-A", "return": "return-A"}}
        self.cfg = {"semantic": {"imageChange": self.pair}}
        self.marker = []
        self.history = sql_rows(self.target)
        self.db = FakeDatabase(self.history)
        self.enterContext(patch.object(database, "Database", lambda cfg: self.db))
        self.enterContext(patch.object(database, "reviewed",
                                       lambda old, migrations: (sql_rows(self.source), None)))
        self.archive_return(self.target)
        self.migrated(self.target, 3, 5)

    def archive_return(self, target):
        """The returned forward A, as close_return archives it."""
        plan = {"rowModel": {"imageChange": dict(self.pair, target=target)},
                "rowDatabase": {"databaseOid": "42", "marker": self.marker,
                                "rows": sql_rows(self.source), "applied": 3}}
        keep(self.root / "100" / "plan", plan, replace=True)
        archive = {"pointers": {"forward": {"run": "100", "plan": mandate.digest(plan)}}, "result": "0"*64}
        keep(self.root / "101" / "closed-transaction", archive, replace=True)
        keep(self.root / "last-closed", {"run": "101", "archive": mandate.digest(archive)}, replace=True)
        return plan

    def migrated(self, target, start, end, *, receipts=True):
        """Claims and receipts that the returned forward left for each SQL row."""
        frozen = {"databaseOid": "42", "marker": self.marker}
        directory = database.journal_path(self.root, self.db, frozen)
        rows = sql_rows(target)
        for index in range(start, end):
            _, effect = database.sql_effect(frozen, rows, index, target["migrations"][index]["sha256"])
            stamp = mandate.digest(effect)
            keep(directory / ("sql-" + stamp + ".claim"), effect, replace=True)
            if receipts:
                keep(directory / ("sql-" + stamp + ".receipt"),
                           {"planSha256": stamp, "result": rows[index]}, replace=True)

    def cutover(self, **fields):
        return SimpleNamespace(root=self.root, cfg=self.cfg, forward=True, req={"queue": "empty"}, **fields)

    def test_strict_history_is_unchanged(self):
        self.db.facts["history"] = sql_rows(self.source)
        shutil.rmtree(database.journal_path(self.root, self.db, {"databaseOid": "42"}))
        state = pipeline.source_database(self.cutover(), self.model, {}, [])
        self.assertEqual(state, {"databaseOid": "42", "marker": [], "rows": sql_rows(self.source), "applied": 3})

    def test_returned_tail_is_accepted_row_by_row(self):
        state = pipeline.source_database(self.cutover(), self.model, {}, [])
        self.assertEqual(state, {"databaseOid": "42", "marker": [], "rows": self.history, "applied": 5})
        plan = {"rowModel": self.model, "rowDatabase": state}
        self.assertEqual(pipeline.advanced_database(plan), state)
        self.assertEqual(pipeline.row_review(plan, "forward")["sqlQueue"], {"applied": 2, "total": 2})
        # The proposal of the new image sees no pending SQL.
        pipeline.verify_change_proposal(plan, dict(state))

    def test_a_partial_returned_tail_keeps_the_queue(self):
        self.db.facts["history"] = self.history[:4]
        shutil.rmtree(database.journal_path(self.root, self.db, {"databaseOid": "42"}))
        self.migrated(self.target, 3, 4)
        state = pipeline.source_database(self.cutover(), self.model, {}, [])
        self.assertEqual((state["applied"], state["rows"]), (4, self.history[:4]))
        plan = {"rowModel": self.model, "rowDatabase": state}
        self.assertEqual(pipeline.row_review(plan, "forward")["sqlQueue"], {"applied": 1, "total": 2})

    def test_any_other_history_stays_refused(self):
        renamed = dict(self.target["migrations"][3], name="V4__other.sql")
        cases = {
            "no closed return": lambda: (self.root / "last-closed").unlink(),
            "checksum": lambda: self.db.facts.update(history=self.history[:3] + [
                dict(self.history[3], checksum=1)] + self.history[4:]),
            "foreign row": lambda: self.db.facts.update(history=self.history + [
                dict(self.history[4], version="6", script="V6__x.sql")]),
            "archived name": lambda: self.archive_return(dict(self.target, migrations=self.target["migrations"][:3]
                                                              + [renamed] + self.target["migrations"][4:])),
            "archived sha256": lambda: self.archive_return(dict(self.target, migrations=self.target["migrations"][:4]
                                                                + [item(5, "changed")])),
            "archive drift": lambda: keep(self.root / "last-closed", {"run": "101", "archive": "9"*64},
                                                replace=True),
            "plan drift": lambda: keep(self.root / "100" / "plan", {"rowModel": self.model}, replace=True),
            "new image sha256": lambda: self.cfg["semantic"].update(imageChange=dict(self.pair, target=dict(
                self.target, migrations=self.target["migrations"][:4] + [item(5, "changed")]))),
        }
        for case, mutate in cases.items():
            with self.subTest(case=case):
                self.setUp()
                mutate()
                model = {"imageChange": self.cfg["semantic"]["imageChange"]}
                with self.assertRaises(mandate.Held):
                    pipeline.source_database(self.cutover(), model, {}, [])

    def test_each_returned_row_needs_its_claim(self):
        directory = database.journal_path(self.root, self.db, {"databaseOid": "42"})
        for claim in sorted(directory.glob("sql-*.claim")):
            claim.with_suffix(".receipt").unlink()
            claim.unlink()
            with self.assertRaisesRegex(mandate.Held, "UNCLAIMED_MIGRATION"):
                pipeline.source_database(self.cutover(), self.model, {}, [])
            break

    def test_resume_and_next_return_keep_the_returned_baseline(self):
        state = pipeline.source_database(self.cutover(), self.model, {}, [])
        original = {"rowModel": self.model, "rowDatabase": state, "head": 47}
        c = self.cutover(pointer=lambda key: {"run": "200", "plan": mandate.digest(original)})
        self.assertEqual(pipeline.recovered_database(c, original), state)
        self.assertEqual(pipeline.return_database(c, original, 47), state)
        for wrong in (dict(state, rows=self.history[:2] + self.history[3:], applied=4),
                      dict(state, applied=4)):
            with self.subTest(wrong=wrong["applied"]), self.assertRaises(mandate.Held):
                bad = dict(original, rowDatabase=wrong)
                c.pointer = lambda key: {"run": "200", "plan": mandate.digest(bad)}
                pipeline.recovered_database(c, bad)


if __name__ == "__main__":
    unittest.main()
