# Observed invocation graph

Derived from the observed invocations of one step (`StepObservation.invocations`, parsed from the runtime's
`invoke [depth]` and outcome log lines). `tokenscope_model::invocation_graph::InvocationGraph` presents them as nodes,
caller-to-callee edges and per-program dependencies. It is additive: no existing field, saved format or output changes.
Build one with `StepObservation::invocation_graph(top_level)`, where `top_level` comes from
`SbfCallSpec::declared_privileges()` for each top-level instruction.

## What it says

* **Nodes** in observed log order, each with program ID, label, depth and outcome (`succeeded` or `not_succeeded`).
  `not_succeeded` means no success line was observed. The log does not say whether the call failed or its terminal line
  was lost, so the graph does not say either.
* **Edges** only where the stack shows a callee at depth *d + 1* directly under a caller at depth *d*.
* **Dependencies**: for each program label, the sorted labels it was observed invoking directly in this step.
* **Depth**: the deepest observed depth among kept nodes.

## What it does not say, and how it says so

| Gap | Representation |
|---|---|
| A call whose caller is not established (depth 3 directly after depth 1, or depth 2 with no caller) | `unresolved` entry with `no_caller` and the reported depth. It is never attached to a guess |
| Depth 0 or above 64 | `unresolved` entry with `depth_out_of_range` |
| More than 1,024 invocations | The first 1,024 are kept and `dropped` counts the rest. `is_fully_resolved()` is then false |
| CPI signer and writable privilege | `unobserved`: the runtime log does not record a CPI's account metas. It is never inferred and never read as clean |
| Top-level privilege | `observed` from the metas the step declared for that instruction, in order. A top-level call with no declared metas is `unobserved` |

`privilege_fully_observed()` is false for any graph that contains a CPI.

## Determinism and bounds

Nodes are in log order. Edges, dependencies and privilege lists are sorted. `to_json()` gives equal bytes for equal
input, and the structure round-trips. Memory is bounded by the node cap and a depth cap.

## Not claimed

This is the call tree one execution showed. It is not whole-program analysis, says nothing about calls that did not
happen, and does not know the possible targets of a CPI. Tests: `crates/tokenscope-model/src/invocation_graph.rs` and
`invocation_graph_shows_the_observed_cpi_tree_and_what_it_cannot_know` (real forwarder CPI into Token-2022).
