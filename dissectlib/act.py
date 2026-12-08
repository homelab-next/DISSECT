"""`dissect accept` and `dissect reject` (design, "Decisions"): a person's STATED decision on ONE plan version, label version or
analysis record, bound to its hash and written as its own `dissect-decision/1` record. A typed name proves nothing: the state is
`accepted-stated` or `rejected-stated`, and every answer says in words that it is a claim written in a file."""

from . import canon, contract, state, store as stores, text, write
from .library import Refusal
from .model import DECISION, NOTES


def run_decide(library, data, word, ident, by, date, reason):
    """(the answer, the exit code). Without `data` nothing is written: it says what it would do."""
    from .serve import find
    if not text.is_date(date):
        raise Refusal("bad-input", "date must be a real calendar date written YYYY-MM-DD")
    who = text.one_line(by, 1000)[0] if isinstance(by, str) else ""
    if not who:
        raise Refusal("bad-input", "by must name who decides, as a text")
    why = text.one_line(reason, 1000)[0] if isinstance(reason, str) else ""
    if word == "reject" and not why:
        raise Refusal("bad-input", "a reject needs a reason")
    entry = find(library, ident)
    if entry.kind == "decision":
        raise Refusal("unknown-id", f"{entry.id} is a decision: a decision is not decided")
    if entry.private:
        raise Refusal("rejected", f"{entry.key} comes from the private folder: it is always a draft and has no decision")
    derived = library.derived
    if derived.superseded(entry.key):
        raise Refusal("rejected", f"{entry.key} is superseded by {', '.join(derived.replaced_by[entry.key])}: decide that one")
    notes = [NOTES["stated"]]
    winner = derived.winner.get(entry.key)
    if winner and library.store.entries["decision"][winner].fields["decision"] == word:
        notes.append(f"{entry.key} already has a stated {word} ({winner}): nothing was written")
        data_out = {"id": winner, "target": entry.key, "decision": word, "state": derived.state[entry.key], "written": False,
                    "more": 0, "text": f"{entry.key} is already {derived.state[entry.key]}"}
        return contract.answer(word, data_out, notes=notes, private=True), 0
    number = library.store.highest("DEC") + 1
    from .defang import prose
    fields = {"schema": DECISION, "id": f"DEC-{number:04d}", "target": entry.key, "target_sha256": entry.bind,
              "decision": word, "by": prose(who), "date": date, "reason": prose(why) if word == "reject" else None}
    staged = stores.Entry("decision", fields["id"], None, fields, write.rel("decision", fields))
    staged.text = canon.dumps(fields)
    work = stores.Store()
    for kind in library.store.entries:
        work.entries[kind] = dict(library.store.entries[kind])
    work.entries["decision"][staged.key] = staged
    after = state.derive(work, library.as_of, library.overlay.accept_by)
    result = after.state[entry.key]
    if after.standing[staged.id] != "counts":
        notes.append(f"{staged.id} is {after.standing[staged.id]}: it is written and counts for nothing (a decision with a later "
                     f"date wins, or the private folder lists who may accept)")
    written = False
    if data is not None:
        problem = write.guard(library.store, [staged])
        if problem:
            return contract.failure(word, "rejected", "the independent checker refuses the write: nothing was written",
                                    problems=problem, private=True), 1
        write.write_all(data, [staged])
        written = True
    else:
        notes.append("dry run: nothing was written (no --data)")
    data_out = {"id": staged.id, "target": entry.key, "decision": word, "state": result, "standing": after.standing[staged.id],
                "written": written, "more": 0,
                "text": f"{staged.id}: {word} of {entry.key} by a stated claim; {entry.key} is now {result}"}
    return contract.answer(word, data_out, notes=notes, private=True), 0
