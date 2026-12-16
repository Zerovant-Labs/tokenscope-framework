# Q22 · Redacted campaign report v1

Use the opt-in `tokenscope_report::render_redacted_json` or `write_redacted_report` with a private schema-v1 `Campaign`. The rendered JSON has `kind: "redacted_campaign_report"` and `schema_version: 1`. The writer creates one new file. The format is read by `RedactedReport::from_json` and carries no executable scenario or reproduction command.

## Retained evidence

The report keeps campaign totals, source run order, original run and finding classifications, advisory finding severity, the source observation model and step success status. The optional `has_applicable_verdicts` flag keeps the source's true, false or null state. Campaign, scenario and finding IDs are carried when they match the corresponding content-derived ID. Other identifier strings are withheld as null. Array positions still locate the corresponding entries in the source, including repeated scenario or finding IDs.

Q04 required-property records refer to the campaign registry and a versioned declaration. The redacted report keeps the recorded status and locates each record by its original zero-based property and step positions. A matching source observation digest is required to retain those positions. An out-of-range step is missing. Profile and property identifiers, definition versions, predicates and applicability reasons remain private. The recorded statuses alone establish neither requirement completeness nor satisfaction because readers need that private declaration and the reasons behind exclusions. A ledger's declaration digest and identity binding are never exported, and a ledger that is not bound exports no positions. [Declaration identity](declaration-identity.md)

## Withheld data

The export constructs a new report from an allowlist. Customer-provided names and labels, target metadata, seeds, scenarios, addresses, quantities, account data, raw observations, provenance, paths, runtime errors, logs, finding prose, reproduction and minimized scenarios stay in the source. Log presence can be reported without disclosing log count or content.

| Availability | Meaning |
| --- | --- |
| `observed` | Recorded evidence is included. The retained classification and status fields are observed metadata. |
| `absent` | The source establishes that the detail is absent, such as an empty log list, a successful step's error or a setup-error run's missing trace. |
| `redacted` | Recorded detail was deliberately withheld. |
| `unavailable` | The source supplies insufficient evidence, such as unrecorded required-property history, stale observation binding or a missing or unsupported trace on an executed run. |

## Source integrity and compatibility

`source_campaign_sha256` is the lowercase SHA-256 of the UTF-8 bytes returned by `Campaign::to_json()`, excluding any trailing newline. It identifies the canonical typed source, including the details withheld from the export. It is distinct from a checksum of the original file's formatting. `RedactedReport::matches_source` checks the entire projection and its source binding against a trusted campaign. The standalone export does not authenticate the source. Stable IDs, the source digest, classifications, ordering, counts and presence markers remain visible and can correlate exports.

The existing schema-v1 campaign and report APIs remain the full-detail path. Consumers can retain the original bytes and continue using their existing readers. Q22 supplies a campaign-derived report only. Saved report and batch inputs, display units and quantity projections, and portable archive checksums belong to their downstream interfaces.
