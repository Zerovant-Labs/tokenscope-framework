# Capability surfaces: versioned JSON and text views

`tokenscope_model::surface` gives consumers one call per view, so they do not re-implement the semantics.

| Capability | JSON | Text | Schema, version |
|---|---|---|---|
| [Invocation graph](invocation-graph.md) | `invocation_graph_json(&InvocationGraph)` | `render_invocation_graph(&InvocationGraph)` | `tokenscope.invocation-graph`, 1 |
| [Economic checks](../invariants.md#s03-economic-assurance-on-synthetic-models) | `EconomicReport::to_json()` | `EconomicReport::render()` | `tokenscope.economic-checks`, 1 |
| [Runtime comparison](runtime-comparison.md) | `RuntimeComparisonReport::to_json()` | `RuntimeComparisonReport::render()` | `tokenscope.runtime-comparison`, 1 |

## Contract

* Each JSON document is one object with `schema` and `schema_version`. Check both before reading.
* Fields may be added within a version. Removing or changing a field raises the version.
* Text is for people and is not a stable format. Control characters in labels and details are escaped.
* `economic-checks.overall` is `violated` if any check is, otherwise `unavailable` if a check is unavailable, none ran or
  assurance is blocked, otherwise `held`.
* `runtime-comparison` keeps both recorded outcomes. When `comparison.result` is `incomparable` there is no
  `outcomes_equal`, and a consumer must not derive one.

The economic checks are run by the caller with its own observations. No campaign runs them.
