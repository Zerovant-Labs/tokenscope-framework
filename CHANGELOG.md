# Changes

Notes for consumers of the Framework crates. Earlier changes are in the Git history.

## Unreleased

- Add the EXEC-1 and PROGRESS-1 contracts: `tokenscope_model::r3`, their JSON Schemas in
  `contracts/r3` and fixtures in `fixtures/r3`. The v1 formats, runtime keys and APIs are unchanged.
  [Guide](docs/r3/f01.md)
- Add `tokenscope_executor::r3::mollusk`: an EXEC-1 backend on Mollusk 0.16.2 with checked fixtures,
  snapshots and an enforced compute limit. [Guide](docs/r3/f02.md)
- Add assessment v2 (`tokenscope_report::r3::assessment_v2`) and a PROGRESS-1 emitter
  (`tokenscope_executor::r3::progress`). v1 reports are unchanged. [Guide](docs/r3/f03.md)
- Add the PROPERTY-1 contract and `tokenscope_adapter::r3::properties`. v1 checks and formats are
  unchanged. [Guide](docs/r3/f08.md)
