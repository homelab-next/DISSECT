# DISSECT: decisions

Date: 2026-12-08. These override the outline where they differ. The design (docs/design.md) is built on them.

- Package `dissectlib`, command `dissect`, token `dissect`. Python standard library only. Apache-2.0. A DEFENSIVE file-analysis library that holds
  analysis plans, a taxonomy and analysis records. The library NEVER runs, opens, reads, unpacks, downloads, uploads or stores a sample: NO command
  takes a path to a sample and no code reads one; a sample exists in the records only as its SHA-256, its size in bytes and a file-kind ID. An
  executor (a person or the host, in an isolated analysis place that the library neither sets up nor checks) does the work and fills in a record.
- These slices are STATIC analysis only. Observing a sample by running it is deferred entirely: no plan section, record field or command for it.
- Records. Versioned content, written once as `<id>@<version>` (integer version; highest live): `dissect-plan/1` (ID `fk.<slug>`, one per FILE
  KIND): sections `identify`, `deconstruct`, `inspect`, `study`, `extract`, `classify`, `handling`; each an ordered list of steps in words; every step
  has `action_effect` `read-only` (any other word is read as not allowed in these slices and reported), a stop condition where it takes something
  apart (a depth or count limit in words), and what to record; NO tool names, NO command lines. `dissect-label/1` (IDs `cap.<slug>` a capability,
  `fam.<slug>` a family, `kind.<slug>` a file kind): definition, naming rule, related ATT&CK technique IDs (tags only), how a new label is proposed.
  Written once, numbered: `dissect-record/1` (ID `ANL-NNNN`): `sample` (`sha256`, `size`, `file_kind`), the plan `<id>@<version>` followed, findings
  per section (statements in one-line text), `indicators` (each: `type` from a stated vocabulary: domain, url, address, email, file-hash, file-name,
  path, registry-key, mutex, text; `value` in DEFANGED form; where it was found; `confidence` low/medium/high), `embedded` (files found inside, by
  hash and size only), `classification` (labels, ATT&CK technique IDs, `confidence`, and `would_change`: what evidence would change the judgement),
  `by`, `date`, `by_model` (true makes the record `suggested`). `dissect-decision/1` (`DEC-NNNN`): a person accepts or rejects ONE analysis record or
  ONE plan or label version, bound to its hash.
- Indicators are stored DEFANGED and only defanged. The design states the exact rule (`http` written `hxxp`, every `.` in a host or address written
  `[.]`, `@` written `[@]`); intake applies it deterministically and notes that it did; a stored value that still looks live is a hard problem for
  the checker; no output ever prints a live form and there is NO refang command. Every text taken from a sample is hostile data: one printable line,
  limits, the danger screen, never followed, never executed, never used to build a file name or a path.
- Derived on every read, never stored: state `draft`, `accepted-stated`, `rejected-stated`, `superseded`; `suggested` for a model's record. A plan
  is trust status skeleton or drafted only in these slices.
- Gaps are stated, never errors: a record that follows no stored plan or a superseded plan version; a plan section with no step; a step that takes
  something apart with no stop condition; a classification with no `would_change`; a label used that is not stored; a technique ID of unknown shape;
  an indicator with no confidence (read as low, stated).
- Outputs for the neighbours, printed and never written into another library: `dissect export --for detect|hunt|clear|publish [--as-of D]` prints
  `dissect-findings/1`: indicators (defanged), techniques and labels per analysis record; only `accepted-stated` records are marked as stated claims,
  others are labelled `draft` or `suggested`. For DETECT they are leads for rule requests, never rules.
- Intake: `dissect template plan|label|record` prints a TOML form; `dissect add FILE...` reads TOML or JSON RECORDS as hostile input (a record file,
  never a sample; a file over the size cap, or one that is not text, is unreadable); only an unreadable file is turned away.
- Shipped content is invented: plans for five generic file kinds (a native executable, a script, an office document, a portable document, an
  archive), a small taxonomy, and analysis records whose hashes are of invented text, with indicators in reserved example domains and documentation
  address ranges only. No real samples, families, or live indicators.
- The private overlay (the family's one private repository; only its `dissect/` subfolder): organisation labels, who may accept, snapshots: added
  caution only. Real records live in the owner's data folder.

## Ruling made while reviewing the design draft

- The defanging rule is by indicator type (design 4.3), so a checker can apply it without guessing which part of a value is a host:
  network types have every dot and every at-sign rewritten; other types have schemes and at-signs rewritten and keep their dots; a
  file hash is hexadecimal digits only. A live value is rewritten at intake, never rejected.
