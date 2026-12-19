# Versioned runtime identity and runtime-specific expected outcomes

`tokenscope_model::runtime_identity` adds a `RuntimeIdentity` (name, immutable version, sorted features, optional
dependency-lock SHA-256, `schema_version` 1) and `RuntimeExpectations`: outcomes recorded for one runtime and one case.
It builds from the existing `RuntimeEnvironment` and changes no saved format.

## Rules

* An outcome is recorded for a runtime and applies to that runtime only. A lookup answers `Recorded`,
  `NotRecordedForRuntime` (with the fields that differ from each recorded runtime) or `NotRecordedForCase`. A different
  runtime never inherits another's record, and `NotRecorded` is never read as agreement.
* A record with a lock digest applies to that lock only. A record with no lock digest was made explicitly without lock
  scope and applies to any lock of exactly the same name, version and features.
* An unrecorded lock cannot establish equality with a record that names one.
* `check` returns `Agrees`, `Disagrees { expected }` or `NotRecorded`.

## Recorded outcomes

`fixtures/runtime-expectations/pinned.json` records the two owned corpus controls on the pinned runtime graph (Mollusk
0.16.2, program runtime 4.3.2, feature set 4.3.2, SBPF 0.23.0): `corrected` passes and `vulnerable` is an invariant
violation, as in the [E12 matrix](../toolchain.md#e12-runtime-control-matrix). `e11_controls_serialize_repeatably` checks
that the observed outcome agrees with the record for the current runtime. No other runtime has a record, and none is
predicted.
