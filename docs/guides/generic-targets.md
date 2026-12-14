# Run a generic SBF target locally

The [share-ledger spec](../../examples/generic-sbf/share-ledger-corrected.json)
uses the corrected test fixture and two synthetic counters. Run these commands
from the Framework root. Set `TOKENSCOPE_CLI` to the absolute path of the
installed [TokenScope CLI](https://github.com/Zerovant-Labs/tokenscope). Build the fixture with the
[pinned SBF build script](../toolchain.md). Relative `elf_path` values resolve
from the working directory. If the fixture was built outside the default
`target/sbf-programs` directory, set an absolute `elf_path` in the copied spec.

## Declare and run a batch

The spec declares a target ID, ELF, program-owned accounts, byte fields to watch,
and ordered calls. `SHARE-REPORT-001` applies to `record_adjusted`. It requires
the call to succeed and compares the observed `reported_shares` and
`issued_shares` deltas for equality. Each counter increases by 7 in both calls.

```sh
cli=${TOKENSCOPE_CLI:?set TOKENSCOPE_CLI to the installed tokenscope binary}
work=$(mktemp -d)
spec="$work/share-ledger.json"
cp examples/generic-sbf/share-ledger-corrected.json "$spec"
"$cli" sbf-run --spec "$spec" --sarif "$work/batch.sarif" > "$work/batch.json"
```

The JSON contains two `ok` steps with the share flows and an empty findings
array. The SARIF records the batch's findings. Use `sbf-run` to evaluate the
declarative `checks` array.

## Run a campaign and read its report

The embedded scenario uses the same target ID and refers to calls by slot.
The seed and count below produce the baseline and one shorter prefix.

```sh
python3 -c 'import json, sys; print(json.dumps(json.load(open(sys.argv[1]))["scenario"]))' \
  "$spec" > "$work/scenario.json"
"$cli" run --target share-ledger-corrected --spec "$spec" --strategy guided \
  --seed 29 --count 1 --corpus "$work/corpus" --out "$work/runs"
campaign_file=$(printf '%s\n' "$work"/runs/cp_*/campaign.json)
campaign_id=$(basename "$(dirname "$campaign_file")")
"$cli" report "$campaign_id" --format json --out "$work/runs"
```

Campaigns evaluate invariants registered in `Engine`. The CLI uses the built-in
catalog. For this spec the two runs execute successfully and report
`has_applicable_verdicts: false`. The [synthetic fixture acceptance tests](https://github.com/Zerovant-Labs/tokenscope/blob/main/crates/tokenscope-cli/src/commands/share_ledger_acceptance.rs)
register the share-accounting invariant in their test engine. The schema v1
campaign retains the traces and the report summarizes the outcomes and ELF
provenance. [Format reference](https://github.com/Zerovant-Labs/tokenscope/blob/main/FORMAT.md)

## Replay after relocating a spec

Save a corpus case with its observed outcome, then move the spec. Supply its new
path and keep the matching ELF and runtime available. `replay --against`
compares provenance, outcome and invariant IDs. Corpus replay selects an
explicit spec for a matching target ID ahead of the stored path.

```sh
"$cli" corpus add "$work/scenario.json" --description 'synthetic share-ledger control' \
  --corpus "$work/corpus" --spec "$spec"
mkdir "$work/relocated"
mv "$spec" "$work/relocated/share-ledger.json"
"$cli" replay "$work/scenario.json" --against "$campaign_file" \
  --spec "$work/relocated/share-ledger.json"
"$cli" corpus replay --all --corpus "$work/corpus" --spec "$work/relocated/share-ledger.json"
```

Expect `replay evidence matches` and `1 case(s), 0 mismatch(es)`. The corpus
case retains its original ID and stored spec path.
