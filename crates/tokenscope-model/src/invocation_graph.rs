//! The invocation graph a trace shows: which program invoked which, at what depth, and what the
//! trace does not establish.
//!
//! **Scope.** This is built only from the observed invocation list of one step (the runtime log's
//! `invoke [depth]` and outcome lines). It describes the calls that happened in that execution. It
//! is not an analysis of any program, says nothing about calls that did not happen, and does not
//! claim to know every possible CPI target. Where the trace cannot say something, the graph says
//! so explicitly instead of leaving it out:
//!
//! * a call whose parent cannot be established is an [`UnresolvedEdge`];
//! * a call with no terminal log line has outcome [`InvocationOutcome::Unfinished`];
//! * signer and writable privilege is observed for the top-level instruction only (from the
//!   declared account metas). A CPI's account metas are not in the runtime log, so a CPI's
//!   privilege is [`PrivilegeEvidence::Unobserved`], never inferred and never assumed clean;
//! * a graph that hit its bound is `truncated` and names how many invocations were dropped.
//!
//! The graph is deterministic: nodes are in log order, edges and dependencies are sorted, and
//! serialization uses ordered maps.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::trace::ObservedProgramInvocation;

/// Version of the serialized graph.
pub const INVOCATION_GRAPH_VERSION: u32 = 1;
/// Largest number of invocations kept in one graph. More are counted and dropped, not hidden.
pub const MAX_GRAPH_NODES: usize = 1_024;
/// Largest call depth kept. The runtime caps CPI depth far below this, so a deeper record means
/// the log is not trustworthy and is reported as unresolved.
pub const MAX_GRAPH_DEPTH: u32 = 64;

/// How an invocation ended, as far as the log shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvocationOutcome {
    /// A success line was observed for it.
    Succeeded,
    /// No success line was observed and the log ended or moved on. The log does not say whether
    /// it failed or its terminal line was lost.
    NotSucceeded,
}

/// Whether an invocation's signer and writable account privileges were observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PrivilegeEvidence {
    /// Taken from the account metas the step declared for the top-level instruction.
    Observed {
        /// Signer account labels, sorted.
        signers: Vec<String>,
        /// Writable account labels, sorted.
        writable: Vec<String>,
    },
    /// The trace does not record this invocation's account metas.
    Unobserved {
        /// Why.
        reason: String,
    },
}

/// One observed invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationNode {
    /// Position in the observed log order, starting at 0.
    pub index: usize,
    /// Base58 program ID.
    pub program_id: String,
    /// Resolved label.
    pub program_label: String,
    /// Observed call depth (1 is top level).
    pub depth: u32,
    /// How it ended.
    pub outcome: InvocationOutcome,
    /// Signer and writable evidence.
    pub privilege: PrivilegeEvidence,
}

/// A caller-to-callee relationship the log establishes: the callee directly follows its caller on
/// the call stack.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InvocationEdge {
    /// Index of the calling node.
    pub parent: usize,
    /// Index of the called node.
    pub child: usize,
}

/// Why an invocation has no established caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnresolvedReason {
    /// A depth above 1 with no enclosing invocation at the depth above it.
    NoCaller {
        /// The depth the log reported.
        depth: u32,
    },
    /// Depth zero or above [`MAX_GRAPH_DEPTH`].
    DepthOutOfRange {
        /// The depth the log reported.
        depth: u32,
    },
}

/// An invocation whose place in the call tree the trace does not establish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedEdge {
    /// Index of the node.
    pub child: usize,
    /// Why no caller is established.
    pub reason: UnresolvedReason,
}

/// The graph for one step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvocationGraph {
    /// Version of this structure.
    pub schema_version: u32,
    /// Invocations in observed order.
    pub nodes: Vec<InvocationNode>,
    /// Established caller-to-callee edges, sorted.
    pub edges: Vec<InvocationEdge>,
    /// Invocations with no established caller.
    pub unresolved: Vec<UnresolvedEdge>,
    /// Deepest observed depth among kept nodes.
    pub max_depth: u32,
    /// Number of invocations dropped by [`MAX_GRAPH_NODES`]. Zero means none.
    pub dropped: usize,
    /// For each program label, the sorted labels it was observed invoking directly.
    pub dependencies: BTreeMap<String, Vec<String>>,
}

impl InvocationGraph {
    /// Build the graph from the observed invocations of one step.
    ///
    /// `top_level` holds the signer and writable account labels of each top-level instruction, in
    /// order, as the step declared them. The n-th depth-1 invocation takes the n-th entry. A
    /// top-level invocation with no entry has unobserved privilege.
    pub fn from_invocations(
        invocations: &[ObservedProgramInvocation],
        top_level: &[(Vec<String>, Vec<String>)],
    ) -> Self {
        let mut top_seen = 0usize;
        let kept = invocations.len().min(MAX_GRAPH_NODES);
        let mut nodes = Vec::with_capacity(kept);
        let mut edges = BTreeSet::new();
        let mut unresolved = Vec::new();
        // The open call stack: (node index, depth).
        let mut stack: Vec<(usize, u32)> = Vec::new();
        for (index, call) in invocations.iter().take(kept).enumerate() {
            let privilege = if call.depth == 1 {
                top_seen += 1;
                match top_level.get(top_seen - 1) {
                    Some((signers, writable)) => PrivilegeEvidence::Observed {
                        signers: sorted(signers),
                        writable: sorted(writable),
                    },
                    None => PrivilegeEvidence::Unobserved {
                        reason: "the step declared no account metas for this top-level instruction"
                            .into(),
                    },
                }
            } else {
                PrivilegeEvidence::Unobserved {
                    reason: "runtime logs do not record the account metas of a CPI".into(),
                }
            };
            nodes.push(InvocationNode {
                index,
                program_id: call.program_id.clone(),
                program_label: call.program_label.clone(),
                depth: call.depth,
                outcome: if call.succeeded {
                    InvocationOutcome::Succeeded
                } else {
                    InvocationOutcome::NotSucceeded
                },
                privilege,
            });
            if call.depth == 0 || call.depth > MAX_GRAPH_DEPTH {
                unresolved.push(UnresolvedEdge {
                    child: index,
                    reason: UnresolvedReason::DepthOutOfRange { depth: call.depth },
                });
                continue;
            }
            while stack.last().is_some_and(|&(_, depth)| depth >= call.depth) {
                stack.pop();
            }
            if call.depth > 1 {
                match stack.last() {
                    Some(&(parent, depth)) if depth + 1 == call.depth => {
                        edges.insert(InvocationEdge {
                            parent,
                            child: index,
                        });
                    }
                    _ => unresolved.push(UnresolvedEdge {
                        child: index,
                        reason: UnresolvedReason::NoCaller { depth: call.depth },
                    }),
                }
            }
            stack.push((index, call.depth));
        }
        let mut dependencies: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for edge in &edges {
            dependencies
                .entry(nodes[edge.parent].program_label.clone())
                .or_default()
                .insert(nodes[edge.child].program_label.clone());
        }
        Self {
            schema_version: INVOCATION_GRAPH_VERSION,
            max_depth: nodes.iter().map(|node| node.depth).max().unwrap_or(0),
            nodes,
            edges: edges.into_iter().collect(),
            unresolved,
            dropped: invocations.len() - kept,
            dependencies: dependencies
                .into_iter()
                .map(|(program, callees)| (program, callees.into_iter().collect()))
                .collect(),
        }
    }

    /// Whether the trace establishes the whole call tree: nothing dropped and no unresolved caller.
    pub fn is_fully_resolved(&self) -> bool {
        self.dropped == 0 && self.unresolved.is_empty()
    }

    /// Whether every invocation's signer and writable privilege was observed. A graph with any CPI
    /// is never complete in this sense, because CPI metas are not logged.
    pub fn privilege_fully_observed(&self) -> bool {
        self.nodes
            .iter()
            .all(|node| matches!(node.privilege, PrivilegeEvidence::Observed { .. }))
    }

    /// Canonical JSON. Equal graphs give equal bytes.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("an invocation graph serializes")
    }
}

fn sorted(labels: &[String]) -> Vec<String> {
    let mut out = labels.to_vec();
    out.sort();
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(label: &str, depth: u32, succeeded: bool) -> ObservedProgramInvocation {
        ObservedProgramInvocation {
            program_id: format!("id-{label}"),
            program_label: label.into(),
            depth,
            succeeded,
        }
    }

    fn metas() -> Vec<(Vec<String>, Vec<String>)> {
        vec![(
            vec!["payer".into()],
            vec!["vault".into(), "payer".into(), "vault".into()],
        )]
    }

    #[test]
    fn nested_calls_produce_edges_depth_and_dependencies() {
        let graph = InvocationGraph::from_invocations(
            &[
                call("target", 1, true),
                call("token2022", 2, true),
                call("hook", 3, true),
                call("memo", 2, true),
            ],
            &metas(),
        );
        assert_eq!(
            graph.edges,
            vec![
                InvocationEdge {
                    parent: 0,
                    child: 1
                },
                InvocationEdge {
                    parent: 0,
                    child: 3
                },
                InvocationEdge {
                    parent: 1,
                    child: 2
                },
            ]
        );
        assert_eq!(graph.max_depth, 3);
        assert!(graph.is_fully_resolved());
        assert_eq!(graph.dependencies["target"], vec!["memo", "token2022"]);
        assert_eq!(graph.dependencies["token2022"], vec!["hook"]);
        assert!(!graph.dependencies.contains_key("hook"));
    }

    #[test]
    fn privilege_is_observed_at_the_top_and_unobserved_in_every_cpi() {
        let graph = InvocationGraph::from_invocations(
            &[call("target", 1, true), call("token2022", 2, true)],
            &metas(),
        );
        assert_eq!(
            graph.nodes[0].privilege,
            PrivilegeEvidence::Observed {
                signers: vec!["payer".into()],
                writable: vec!["payer".into(), "vault".into()],
            }
        );
        assert!(matches!(
            graph.nodes[1].privilege,
            PrivilegeEvidence::Unobserved { .. }
        ));
        assert!(!graph.privilege_fully_observed());
        let top_only = InvocationGraph::from_invocations(&[call("target", 1, true)], &metas());
        assert!(top_only.privilege_fully_observed());
        let no_metas = InvocationGraph::from_invocations(&[call("target", 1, true)], &[]);
        assert!(matches!(
            no_metas.nodes[0].privilege,
            PrivilegeEvidence::Unobserved { .. }
        ));
    }

    #[test]
    fn a_call_without_an_established_caller_is_reported_not_attached() {
        // Depth 3 right after depth 1: the depth-2 caller is missing from the log.
        let graph =
            InvocationGraph::from_invocations(&[call("a", 1, true), call("c", 3, true)], &[]);
        assert!(graph.edges.is_empty());
        assert_eq!(
            graph.unresolved,
            vec![UnresolvedEdge {
                child: 1,
                reason: UnresolvedReason::NoCaller { depth: 3 }
            }]
        );
        assert!(!graph.is_fully_resolved());
        // A depth-2 call with nothing before it.
        let orphan = InvocationGraph::from_invocations(&[call("b", 2, true)], &[]);
        assert_eq!(orphan.unresolved.len(), 1);
        // A depth of zero is not a call depth.
        let zero = InvocationGraph::from_invocations(&[call("z", 0, true)], &[]);
        assert_eq!(
            zero.unresolved[0].reason,
            UnresolvedReason::DepthOutOfRange { depth: 0 }
        );
    }

    #[test]
    fn a_call_that_did_not_succeed_is_kept_and_labeled_without_guessing_why() {
        let graph =
            InvocationGraph::from_invocations(&[call("a", 1, false), call("b", 2, false)], &[]);
        assert!(
            graph
                .nodes
                .iter()
                .all(|n| n.outcome == InvocationOutcome::NotSucceeded)
        );
        assert_eq!(graph.edges.len(), 1);
    }

    #[test]
    fn the_graph_is_bounded_and_says_how_much_it_dropped() {
        let many: Vec<_> = (0..MAX_GRAPH_NODES + 5)
            .map(|_| call("a", 1, true))
            .collect();
        let graph = InvocationGraph::from_invocations(&many, &[]);
        assert_eq!(graph.nodes.len(), MAX_GRAPH_NODES);
        assert_eq!(graph.dropped, 5);
        assert!(!graph.is_fully_resolved());
        let deep = InvocationGraph::from_invocations(&[call("a", MAX_GRAPH_DEPTH + 1, true)], &[]);
        assert_eq!(deep.unresolved.len(), 1);
    }

    #[test]
    fn serialization_is_deterministic_and_round_trips() {
        let calls = [call("t", 1, true), call("x", 2, true), call("t", 2, true)];
        let first = InvocationGraph::from_invocations(&calls, &metas());
        let second = InvocationGraph::from_invocations(&calls, &metas());
        assert_eq!(first.to_json(), second.to_json());
        let parsed: InvocationGraph = serde_json::from_str(&first.to_json()).unwrap();
        assert_eq!(parsed, first);
        assert_eq!(InvocationGraph::from_invocations(&[], &[]).max_depth, 0);
    }
}
