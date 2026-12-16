# Strict configuration reader

`tokenscope_adapter::parse_strict_config` reads one `GenericBatchSpec` JSON
document and returns the typed value or a list of diagnostics.
`read_strict_config` does the same from a reader and stops after the document
budget. Planning revision: `TS-R2-7CB93BB6-P01`.

The legacy reader, `serde_json` over `GenericBatchSpec`, is unchanged. The strict
reader is opt-in. It accepts a subset of what the legacy reader accepts and
returns an equal value for every accepted document.

## What is rejected

| Code | Rejected input |
|---|---|
| `too_large` | A document over 32 MiB, or with more than 262144 JSON values |
| `syntax` | Anything other than one JSON value: comments, a byte-order mark, trailing data, invalid UTF-8, nesting past the `serde_json` limit |
| `duplicate_key` | An object that repeats a key, at any depth |
| `schema` | A missing field, a wrong type, or a struct written as an array |
| `unknown_field` | A field the schema does not define, at any depth, including inside tagged seeds and actions |
| `unsupported_value` | A value the runtime cannot use or would silently replace (below) |
| `ambiguous` | A repeated or colliding label, a repeated check id, a check with one side of a comparison, a scenario target that differs from `config.target_id` |

Known fields come from the schema types themselves. A field added to them is
accepted without changing the reader, provided it does not accept a fractional
number or arbitrary JSON.

Value rules:

- `accounts[].kind`: `system`, `program_owned`, `pda` or `token`.
- `u64_fields[].kind`: `liability`, `reserve`, `shares` or `state`.
- Check quantity `kind`: `balance`, `fee`, `liability`, `reserve`, `shares`,
  `supply` or `withheld`; `measure`: `delta`, `before` or `after`.
- Check `op`: `eq`, `le` or `ge`; `severity`: `error`, `warning` or `note`.
- Public keys are Base58; hex fields have an even number of hex digits.
- `transfer_fee_bp` is at most 10000. An embedded `scenario` passes
  `Scenario::validate`.
- `target_id`, program paths, labels and check ids are not blank.

These value lists restate what the runtime matches on. A new runtime value needs
a matching change in `strict_config.rs`. `role` and `caller_role` stay free text.

## Diagnostics

`ConfigError.diagnostics` holds up to 32 entries; `truncated` says more were
dropped. Each has a stable `kind.code()`, a JSON Pointer `path`, and a message.
`syntax`, `duplicate_key` and `schema` errors from parsing carry `line` and
`column`. Stages run in the table's order and a failing stage ends the read, so
fixing one set of errors can reveal another. Messages and paths can quote the
document; treat them as being as sensitive as the document.

## Not checked

Success means the document is well formed, not that it will deploy. The reader
opens no referenced file, resolves no path and runs nothing. It does not check
that a program exists or that mint, owner, program, seed and call-account labels
resolve; deployment reports those. The runtime's count and account-data limits
also stay with deployment.

## Consumer handoff

For Master (`tokenscope`, TUI12). This change updates no consumer pin and no
consumer code.

1. Move the Framework pin to a `main` commit that contains this reader.
2. Read the chosen file with `read_strict_config`. Show each diagnostic's code,
   path, position and message. Keep the legacy reader for saved documents and
   existing commands.
3. When an explicitly approved operation loads programs, call
   `ProgramByteBudget::admit` for the primary and each extra program before
   holding its bytes: at most 16 MiB each and 64 MiB in total. Bound the file
   read itself; a size taken from metadata can change before the read.
4. Treat validation as separate from approval to execute.

The strict reader requires a non-empty `elf_path`. The product's HTTP path, which
replaces `elf_path` with an empty string, should stay on the legacy reader.

`GenericSbfSession::deploy` does not apply the program budgets. They bound file
loading only. They are not compute, memory or time limits on execution, and
nothing here isolates a program.

## Parsing resource limits

Two independent limits apply. `MAX_CONFIG_DOCUMENT_BYTES` stays at 32 MiB.
`MAX_CONFIG_VALUES` allows 262144 JSON values: every object, array and scalar,
not counting keys. It is checked during the first scan, before the typed value
is built. Memory follows the number of values more than the number of bytes,
while large strings such as `data_hex` cost about their own size.

The value limit is a new rejection: a document under 32 MiB that holds more
values is refused with `too_large`, and the legacy reader still accepts it. The
tracked example and demo specs hold a few hundred values each. A consumer should
show the message as it stands, so the two limits are not confused.

### Measurements

Peak resident memory of one reader call per process, from
`examples/strict_config_memory.rs`, release build, Apple silicon Mac. "Before"
is the reader without the value limit. Peaks include the input document, which
the baseline run (generator only) puts at 34 MiB for most 32 MiB cases and
66 MiB for `string`.

| Case | Input | Before | After |
|---|---|---|---|
| `numbers`: one array of zeros | 32 MiB | 1188 MiB, 1.9 s, accepted | 44 MiB, `too_large` |
| `calls`: empty call objects | 32 MiB | 3039 MiB, 10.2 s, accepted | 44 MiB, `too_large` |
| `accounts`: minimal accounts | 32 MiB | 3554 MiB, 7.9 s, rejected | 124 MiB, `too_large` |
| `unknown`: distinct unknown keys | 32 MiB | 607 MiB, 2.4 s, rejected | 65 MiB, `too_large` |
| `string`: one `data_hex` | 32 MiB | 146 MiB, 0.1 s, accepted | 146 MiB, 0.1 s, accepted |
| `scaled-numbers`: 250000 zeros | 0.5 MB | 20 MiB | 20 MiB |
| `scaled-calls`: 250000 empty calls | 0.75 MB | 234 MiB | 234 MiB |
| `scaled-accounts`: 125000 accounts | 1.6 MB | 423 MiB | 423 MiB |

These are synthetic shapes on one platform, not a proven upper bound. Allow
well over 423 MiB where a document combines many small objects with large
strings. The limit bounds this reader only; it is not a process memory limit.
