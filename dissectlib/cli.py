"""The dissect command: describe the library, list what it holds, get one record or one part of it, list the gaps, write the
catalogue, print a template, print the findings for a neighbour (export), store records (add) and write a person's stated
decision on one (accept, reject).

With --json a command prints one library-answer/1 (or the catalogue or describe document) and nothing else; a command line that
cannot be read is then answered with the error unknown-argument. Without --json it prints a text form. Only add, accept and reject
write, and only their own records under --data; nothing is run, opened, unpacked or fetched, and no command takes a path to a sample:
the only files a command names are record files (add) and catalogue snapshots. Without --data a writing command is a dry run
over the shipped invented examples. Every output passes the defanging rule once more before it is printed.

Exit 0 done; 3 served with something left out or odd; 1 refused or a failed check; 2 input it does not know or cannot read.
"""

import argparse
import os
import sys
import traceback

from . import act, catalogue, checkcmd, context, contract, defang, describe, intake, safefile, serve, snapshot, store, template
from .canon import dumps
from .model import EXPORT_FOR, TOKEN

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "examples")
COMMANDS = ("describe", "catalogue", "get", "list", "gaps", "template", "export", "check", "add", "accept", "reject")
WRITES = ("add", "accept", "reject")


class Unreadable(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def __init__(self, **kw):
        super().__init__(allow_abbrev=False, **kw)

    def error(self, message):
        raise Unreadable(message)


def parser():
    top = Parser(prog=TOKEN, description="File-analysis plans, a taxonomy and records of an analysis a person did elsewhere: records "
                                         "only; nothing here runs, opens or stores a sample.")
    common = Parser(add_help=False)
    common.add_argument("--json", action="store_true", help="print the library-answer/1 document")
    common.add_argument("--data", help="a data folder of stored records; without it the invented examples are read")
    common.add_argument("--context", help="the private folder; only its dissect/ folder is read (else FAMILY_PRIVATE_DIR)")
    snaps = Parser(add_help=False)
    snaps.add_argument("--catalogue", action="append", default=[], metavar="FILE",
                       help="one library's catalogue --json output (library-catalogue/1); repeatable")
    asof = Parser(add_help=False)
    asof.add_argument("--as-of", help="YYYY-MM-DD: a record past its review date is flagged")
    sub = top.add_subparsers(dest="command", parser_class=Parser, required=True)
    sub.add_parser("describe", parents=[common], help="what the library emits")
    sub.add_parser("catalogue", parents=[common], help="the records as a library-catalogue/1 document")
    one = sub.add_parser("get", parents=[common, snaps, asof], help="one plan, label, record or decision, or one section of it")
    one.add_argument("id")
    one.add_argument("--section")
    many = sub.add_parser("list", parents=[common, snaps, asof], help="plans, labels, records and decisions")
    many.add_argument("--kind")
    many.add_argument("--state", help="a state (draft, accepted-stated, ...) or a trust word")
    many.add_argument("--query")
    many.add_argument("--limit")
    gap = sub.add_parser("gaps", parents=[common, snaps, asof], help="what is missing, defaulted or not stored")
    gap.add_argument("--limit")
    sub.add_parser("template", parents=[common], help="a TOML template for plan, label or record").add_argument("kind")
    exp = sub.add_parser("export", parents=[common, snaps, asof], help="dissect-findings/1 for a neighbour library (printed only)")
    exp.add_argument("--for", dest="audience", required=True, help="one of: " + ", ".join(EXPORT_FOR))
    sub.add_parser("check", parents=[common, snaps, asof], help="the data folder held to the independent checker: every hard problem, "
                   "every note")
    add = sub.add_parser("add", parents=[common, snaps], help="store plans, labels and records from TOML or JSON files (needs --data)")
    add.add_argument("files", nargs="*", metavar="FILE")
    add.add_argument("--date", required=True, help="YYYY-MM-DD: nothing here reads a clock")
    for word in ("accept", "reject"):
        dec = sub.add_parser(word, parents=[common], help=f"write a stated {word} on a plan version, label version or record (needs --data)")
        dec.add_argument("id")
        dec.add_argument("--by", required=True, help="who decides: a typed name proves nothing, so it is only stated")
        dec.add_argument("--date", required=True, help="YYYY-MM-DD: nothing here reads a clock")
        dec.add_argument("--reason", required=word == "reject", help="why")
    return top


def _limit(value):
    if value is None:
        return None
    return int(value) if value.isascii() and value.isdigit() else value


def text_of(document):
    """An answer as the text form: the status line first, then the notes, then what it says."""
    data = document["data"]
    head = document["trust"]["line"] if document.get("trust") else "status: none"
    out = [head] + [f"note: {note}" for note in document["notes"]]
    command = document["command"]
    if command == "export":
        out.append(f"records: {len(data['records'])}  indicators: {len(data['indicators'])}  techniques: {len(data['techniques'])}"
                   f"  labels: {len(data['labels'])}  ({data['use']})")
        out += [f"{r['id']}  {r['state']}  {r['label']}" for r in data["records"]]
        out += [f"indicator {n}: {i['type']} {i['value']} | found in: {i['found_in']} | confidence: {i['confidence']} | "
                f"{i['record_id']} {i['label']}" for n, i in enumerate(data["indicators"], 1)]
    elif "text" in data:
        out.append(data["text"])
    elif "items" in data and command == "gaps":
        out += [f"{row['id']}  {row['state']}  {row['title']}" for row in data["items"]]
        out += [f"  {g}" for row in data["items"] for g in row["gaps"]]
        out.append(f"total: {data['total']}" + (f", {data['more']} more not shown" if data["more"] else ""))
    elif "items" in data:
        out += [f"{row['id']}  {row['kind']}  {row['state'] or row.get('standing')}  {row['status']}  {row['title']}"
                for row in data["items"]]
        out.append(f"total: {data['total']}" + (f", {data['more']} more not shown" if data["more"] else ""))
    return "\n".join(out) + "\n"


def _emit(out):
    sys.stdout.flush()
    sys.stdout.buffer.write(out.encode("utf-8"))
    sys.stdout.buffer.flush()


def _fail(command, code, message, as_json, private=False, nearest=()):
    document = contract.final(contract.failure(command, code, message, nearest=nearest, private=private))
    if as_json:
        _emit(dumps(document))
    else:
        print(f"{TOKEN}: {document['error']['message']}", file=sys.stderr)
    return contract.exit_of(document)


def _print(document, as_json):
    document = contract.final(document)
    if as_json:
        _emit(dumps(document))
    elif document.get("ok") is False:
        for said in [document["error"]["message"], *document["error"].get("problems", [])]:
            print(f"{TOKEN}: {said}", file=sys.stderr)
    else:
        _emit(defang.guard_text(text_of(document)))   # a text form is free text: the `@` of an ID is written [@] there too


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in argv
    try:
        args = parser().parse_args(argv)
    except Unreadable:
        # the message repeats no value the caller typed
        made_out = next((word for word in argv if word in COMMANDS), "unknown")
        return _fail(made_out, "unknown-argument", f"the command line cannot be read: see {TOKEN} --help", as_json)
    except SystemExit as stop:      # --help
        return stop.code or 0
    command, as_json = args.command, args.json
    try:
        if command == "describe":
            document = contract.final(describe.build())
            _emit(dumps(document) if as_json else _describe_text(document))
            return 0
        if command == "template":
            body = template.build(args.kind)
            if body is None:
                return _fail(command, "unknown-id", f"unknown kind {serve.text.safe_id(args.kind)}; the kinds are: "
                             + ", ".join(template.KINDS), as_json, nearest=list(template.KINDS))
            if as_json:
                _emit(dumps(contract.final(contract.answer("template", {"kind": args.kind, "text": body, "more": 0}))))
            else:
                _emit(defang.guard_text(body))
            return 0
        overlay = context.load(context.resolve(args.context, os.environ))
        private = args.data is not None or overlay.used
        as_of = getattr(args, "as_of", None)
        try:
            serve.check_date(as_of)
        except serve.Refusal as refusal:
            return _fail(command, refusal.code, str(refusal), as_json, private)
        try:
            library = serve.Library(args.data if args.data is not None else DATA, private, as_of, overlay)
        except store.DataFolderError as error:
            return _fail(command, "bad-input", str(error), as_json, private)
        extra = list(overlay.notes)
        if command == "catalogue":
            document, incomplete = catalogue.build(library)
            document = contract.final(document)
            _emit(dumps(document) if as_json else defang.guard_text(
                "".join(f"{row['id']}  {row['kind']}  {row['status']}  {row['title']}\n" for row in document["items"])))
            for note in library.folder_notes() + extra:
                print(f"{TOKEN}: note: {defang.guard_text(note)}", file=sys.stderr)
            return 3 if incomplete or overlay.problem else 0
        if command == "check":
            document, code = checkcmd.run(args.data if args.data is not None else DATA, list(args.catalogue), as_of)
            _print(document, as_json)
            return code
        snaps = snapshot.load(getattr(args, "catalogue", []) or [])
        overlay.add_snapshots(snaps)
        if command in WRITES:
            try:
                if command == "add":
                    document, code = intake.run_add(library, args.data, args.files, args.date, snaps)
                else:
                    document, code = act.run_decide(library, args.data, command, args.id, args.by, args.date,
                                                    getattr(args, "reason", None))
            except serve.Refusal as refusal:
                return _fail(command, refusal.code, str(refusal), as_json, private, refusal.nearest)
            except FileExistsError:
                return _fail(command, "rejected", "a file of that name was made in the meantime: nothing more was written", as_json,
                             private)
            if document["ok"]:
                contract.add_notes(document, extra + snaps.notes)
                code = 3 if code == 0 and (overlay.problem or snaps.problem) else code
            _print(document, as_json)
            return code
        arguments = {"id": getattr(args, "id", None), "section": getattr(args, "section", None),
                     "kind": getattr(args, "kind", None), "state": getattr(args, "state", None),
                     "query": getattr(args, "query", None), "limit": _limit(getattr(args, "limit", None)),
                     "target": getattr(args, "audience", None)}
        document, code = serve.run(library, command, snaps=snaps, **arguments)
        if document.get("ok", True) and document.get("schema") == contract.ANSWER:
            contract.add_notes(document, extra)
            code = 3 if code == 0 and overlay.problem else code
        _print(document, as_json)
        return code
    except BrokenPipeError:
        return 0
    except Exception:
        # whatever it is, no traceback reaches standard output: the detail is on standard error only
        traceback.print_exc(file=sys.stderr)
        return _fail(command, "internal", "an internal fault; the detail is on standard error", as_json)


def _describe_text(found):
    lines = [f"{found['library']} {found['version']}: {found['title']}", "commands:"]
    lines += [f"  {' '.join(command['example'])}" for command in found["commands"]]
    return "\n".join(lines) + "\n"
