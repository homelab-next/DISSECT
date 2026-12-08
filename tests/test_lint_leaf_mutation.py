"""Every leaf of every record of the clean folder, changed one at a time (a new value, a wrong type, the key or the entry
deleted), must be refused, noted, change a derived result (a state or a gap), or sit on the short allow-list below with its
reason. Nothing is resealed here: a changed hashed field must be caught by its hash at the very least."""
import copy
import json
import os
import unittest

from dissectlib import lint
from . import lintdata as L


def leaves(value, path=()):
    """Every path to a leaf: a scalar, an empty container, or any entry (a key or a list item) that can be deleted."""
    if isinstance(value, dict) and value:
        for k in sorted(value):
            yield from leaves(value[k], path + (k,))
    elif isinstance(value, list) and value:
        for i in range(len(value)):
            yield from leaves(value[i], path + (i,))
    else:
        yield path


def get(rec, path):
    for p in path:
        rec = rec[p]
    return rec


def new_value(old):
    if isinstance(old, bool):
        return not old
    if isinstance(old, int):
        return old + 1
    if isinstance(old, str):
        return old + "~"
    if old is None:
        return "x"
    return ["x"] if isinstance(old, dict) else {"x": 1}


def wrong_type(old):
    if isinstance(old, str):
        return 7
    if isinstance(old, bool):
        return "true"
    if isinstance(old, int):
        return "1"
    if old is None:
        return 5
    return "x"


def apply(rec, path, how):
    parent = get(rec, path[:-1])
    last = path[-1]
    if how == "delete":
        del parent[last]
        return
    old = parent[last]
    parent[last] = new_value(old) if how == "change" else wrong_type(old)


def allowed(sub, path, how, rec):
    """The short allow-list: what the checker cannot know, and why."""
    pat = ".".join("*" if isinstance(p, int) else p for p in path)
    if sub == "decisions" and pat in ("by", "reason") and how == "change":
        return "a person's name or free reason: no other record says what it was (a decision has no content hash)"
    if sub == "decisions" and pat == "reason" and how == "delete" and rec["decision"] == "approve":
        return "a missing optional key reads as its default with no note (family ruling 5): approve has a null reason"
    return None


def outcome(folder):
    problems, notes = lint.check_folder(folder)
    return problems, notes, lint.derive_gaps(folder), lint.derive_states(folder)


class LeafMutation(unittest.TestCase):
    def test_every_leaf_is_covered_or_allow_listed(self):
        folder = L.temp_folder(self)
        recs = L.records()
        L.write(folder, recs)
        base = outcome(folder)
        missed, tried, used, how_caught = [], 0, {}, {}
        for sub, items in recs.items():
            for stem, rec in items.items():
                target = os.path.join(folder, sub, stem + ".json")
                for path in leaves(rec):
                    for how in ("change", "type", "delete"):
                        mutant = copy.deepcopy(rec)
                        try:
                            apply(mutant, path, how)
                        except (KeyError, IndexError, TypeError):
                            continue
                        with open(target, "w", encoding="utf-8") as fh:
                            json.dump(mutant, fh, sort_keys=True)
                        got = outcome(folder)
                        tried += 1
                        if got == base:
                            why = allowed(sub, path, how, rec)
                            if why:
                                used[why] = used.get(why, 0) + 1
                            else:
                                missed.append((sub, stem, ".".join(map(str, path)), how))
                        else:
                            kind = ("problem" if got[0] != base[0] else "note" if got[1] != base[1]
                                    else "gap" if got[2] != base[2] else "state")
                            how_caught[kind] = how_caught.get(kind, 0) + 1
                with open(target, "w", encoding="utf-8") as fh:
                    json.dump(rec, fh, sort_keys=True)
        self.assertGreater(tried, 1500)
        self.assertEqual(missed, [])
        self.assertLessEqual(len(used), 5, "the allow-list is short")
        self.assertTrue(used, "the allow-list holds nothing the checker cannot know")
        self.assertGreater(how_caught.get("problem", 0), 1000)

    def test_a_changed_derived_result_is_what_catches_a_gap_leaf(self):
        # a leaf that only a gap or a state shows (no problem, no note) exists and is caught by the derived result
        folder = L.temp_folder(self)
        recs = L.records()
        L.write(folder, recs)
        base = outcome(folder)
        rec = copy.deepcopy(recs["decisions"]["DEC-0010"])
        rec["decision"] = "approve~"
        with open(os.path.join(folder, "decisions", "DEC-0010.json"), "w") as fh:
            json.dump(rec, fh)
        got = outcome(folder)
        self.assertEqual(got[0], base[0])
        self.assertNotEqual(got[3], base[3])

    def test_the_allow_listed_leaves_really_are_unseen(self):
        folder = L.temp_folder(self)
        recs = L.records()
        L.write(folder, recs)
        base = outcome(folder)
        for field in ("by", "reason"):
            rec = dict(recs["decisions"]["DEC-0002"])
            rec[field] = rec[field] + "~"
            with open(os.path.join(folder, "decisions", "DEC-0002.json"), "w") as fh:
                json.dump(rec, fh)
            self.assertEqual(outcome(folder), base, field)


if __name__ == "__main__":
    unittest.main()
