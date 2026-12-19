//! SM-F05: isolated local worker processes against a fault schedule fixed in advance, on the
//! owned vulnerable escrow. Needs the built SBF fixtures (`scripts/build-programs.sh`) and a Unix
//! shell for the fault-injecting wrapper.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokenscope_core::Engine;
use tokenscope_core::isolated::{
    ProcessRunner, ProcessSlot, WorkerFailure, WorkerLimits, run_isolated_processes,
};
use tokenscope_model::Scenario;
use tokenscope_scenarios::builtin_suite;

const TARGET: &str = "demo-escrow-vulnerable";
const WORKER: &str = env!("CARGO_BIN_EXE_tokenscope-worker");

fn programs() -> PathBuf {
    std::env::var_os("TOKENSCOPE_PROGRAM_DIR")
        .map(Into::into)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/sbf-programs"))
}

fn real() -> ProcessRunner {
    let mut runner = ProcessRunner::new(WORKER);
    runner.program_dir = Some(programs());
    runner
}

/// A wrapper that fails the scheduled scenarios by name and otherwise runs the real worker.
fn faulty(dir: &Path) -> ProcessRunner {
    let script = dir.join("wrapper.sh");
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/sh
in=$(cat)
case "$in" in
  *'"name":"fee-2pct-deposit"'*) kill -ABRT $$ ;;
  *'"name":"fee-capped-by-maximum"'*) sleep 30 ;;
  *'"name":"zero-amount-deposit"'*) echo broken >&2; exit 7 ;;
  *'"name":"two-deposits-accumulate"'*) head -c 3000000 /dev/zero | tr '\0' x; exit 0 ;;
esac
printf '%s' "$in" | exec "{WORKER}"
"#
        ),
    )
    .unwrap();
    let mut runner = real();
    runner.program = "sh".into();
    runner.args = vec![script.to_string_lossy().into_owned()];
    runner
}

fn scenarios() -> Vec<Scenario> {
    builtin_suite(TARGET).into_iter().take(8).collect()
}

fn limits(workers: usize) -> WorkerLimits {
    WorkerLimits {
        max_workers: workers,
        scenario_timeout: Duration::from_secs(2),
        max_result_bytes: 1024 * 1024,
        max_attempts: 2,
    }
}

fn name_of(scenarios: &[Scenario], id: &str) -> String {
    scenarios
        .iter()
        .find(|s| s.id() == id)
        .unwrap()
        .name
        .clone()
}

fn interrupted(
    run: &tokenscope_core::isolated::IsolatedRun,
    s: &[Scenario],
) -> Vec<(String, WorkerFailure)> {
    let mut out: Vec<_> = run
        .slots
        .iter()
        .filter_map(|slot| match slot {
            ProcessSlot::Interrupted {
                scenario_id,
                failure,
                ..
            } => Some((name_of(s, scenario_id), failure.clone())),
            _ => None,
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[test]
fn scheduled_faults_are_exactly_the_interrupted_set_and_everything_else_is_undisturbed() {
    let dir = tempfile::tempdir().unwrap();
    let s = scenarios();
    let never = AtomicBool::new(false);
    let reference = Engine::with_program_dir(programs());
    let mut seen: Option<Vec<(String, WorkerFailure)>> = None;
    for workers in [1, 2, 4] {
        let run = run_isolated_processes(&faulty(dir.path()), &s, limits(workers), &never, None);
        let got = interrupted(&run, &s);
        assert_eq!(
            got.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            [
                "fee-2pct-deposit",
                "fee-capped-by-maximum",
                "two-deposits-accumulate",
                "zero-amount-deposit"
            ]
        );
        let failure = |name: &str| got.iter().find(|(n, _)| n == name).unwrap().1.clone();
        assert_eq!(
            failure("fee-2pct-deposit"),
            WorkerFailure::Signaled { signal: 6 }
        );
        assert_eq!(failure("fee-capped-by-maximum"), WorkerFailure::TimedOut);
        assert_eq!(
            failure("two-deposits-accumulate"),
            WorkerFailure::ResultTooLarge
        );
        assert!(matches!(
            failure("zero-amount-deposit"),
            WorkerFailure::Exited { code: 7, .. }
        ));
        // Completed runs equal the undisturbed in-process run, byte for byte.
        for (scenario, slot) in s.iter().zip(&run.slots) {
            if let ProcessSlot::Completed { run, .. } = slot {
                let expected = reference.run_scenario(scenario);
                assert_eq!(
                    serde_json::to_string(run.as_ref()).unwrap(),
                    serde_json::to_string(&expected).unwrap()
                );
            }
        }
        // The same for every worker count.
        match &seen {
            None => seen = Some(got),
            Some(first) => assert_eq!(first, &got, "{workers} workers"),
        }
        println!("{}", run.render());
    }
}

#[test]
fn cancellation_kills_the_run_in_flight_and_leaves_the_rest_not_started() {
    let dir = tempfile::tempdir().unwrap();
    let s = scenarios();
    let cancel = AtomicBool::new(false);
    let started = Instant::now();
    let run = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(1500));
            cancel.store(true, Ordering::Relaxed);
        });
        let mut slow = limits(1);
        slow.scenario_timeout = Duration::from_secs(60);
        run_isolated_processes(&faulty(dir.path()), &s, slow, &cancel, None)
    });
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "cancellation was not prompt"
    );
    assert!(run.cancelled);
    assert!(run.slots.iter().any(|slot| matches!(
        slot,
        ProcessSlot::Interrupted {
            failure: WorkerFailure::Cancelled,
            ..
        }
    )));
    assert!(
        run.slots
            .iter()
            .any(|slot| matches!(slot, ProcessSlot::NotStarted { .. }))
    );
    // What finished before the cancel is kept.
    assert!(run.completed().count() >= 1);
}

#[test]
fn a_journal_keeps_completed_evidence_and_a_later_run_resumes_from_it() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("journal");
    let s = scenarios();
    let never = AtomicBool::new(false);
    let first = run_isolated_processes(&faulty(dir.path()), &s, limits(2), &never, Some(&journal));
    let kept = first.completed().count();
    assert_eq!(kept, 4);
    // The faults are gone (a healthy worker): only the four interrupted scenarios execute.
    let second = run_isolated_processes(&real(), &s, limits(2), &never, Some(&journal));
    assert!(second.incomplete().is_empty());
    let resumed = second
        .slots
        .iter()
        .filter(|slot| matches!(slot, ProcessSlot::Completed { resumed: true, .. }))
        .count();
    assert_eq!(resumed, kept);
    let reference = Engine::with_program_dir(programs());
    for (scenario, slot) in s.iter().zip(&second.slots) {
        let ProcessSlot::Completed { run, .. } = slot else {
            panic!("{slot:?}")
        };
        assert_eq!(
            serde_json::to_string(run.as_ref()).unwrap(),
            serde_json::to_string(&reference.run_scenario(scenario)).unwrap()
        );
    }
}

#[test]
fn an_unstartable_worker_is_reported_never_a_pass() {
    let s = scenarios();
    let runner = ProcessRunner::new("/nonexistent/tokenscope-worker");
    let run = run_isolated_processes(&runner, &s[..2], limits(1), &AtomicBool::new(false), None);
    assert_eq!(run.completed().count(), 0);
    assert!(matches!(
        run.slots[0],
        ProcessSlot::Interrupted {
            attempts: 2,
            failure: WorkerFailure::StartFailed { .. },
            ..
        }
    ));
    let json: serde_json::Value = serde_json::from_str(&run.to_json()).unwrap();
    assert_eq!(json["schema"], "tokenscope.worker-run");
    assert_eq!(json["limits"]["memory_limit"], "not enforced");
    assert!(json["limits"].get("enforcement").is_none());
}

#[test]
fn a_saved_worker_run_reads_back_and_renders() {
    use tokenscope_core::isolated::WorkerRun;
    let dir = tempfile::tempdir().unwrap();
    let s = scenarios();
    let run = run_isolated_processes(
        &faulty(dir.path()),
        &s,
        limits(2),
        &AtomicBool::new(false),
        None,
    );
    let document = run.to_json();
    let read = WorkerRun::parse(&document).unwrap();
    assert_eq!(read, run.to_document());
    assert_eq!((read.scenarios, read.completed, read.incomplete), (8, 4, 4));
    assert_eq!(read.to_json(), document);
    assert_eq!(read.render(), run.render());
    assert!(read.render().contains("interrupted: signaled"));
    // Rejections carry a reason.
    assert!(WorkerRun::parse("{}").is_err());
    assert!(
        WorkerRun::parse(&document.replace("tokenscope.worker-run", "other"))
            .unwrap_err()
            .contains("schema")
    );
    assert!(
        WorkerRun::parse(&document.replace("\"completed\":4", "\"completed\":5"))
            .unwrap_err()
            .contains("counts")
    );
    // A document written before the limit fields existed still reads.
    let mut old: serde_json::Value = serde_json::from_str(&document).unwrap();
    old["limits"].as_object_mut().unwrap().remove("enforcement");
    assert!(WorkerRun::parse(&old.to_string()).is_ok());
}

#[test]
fn scheduled_faults_are_checked_against_the_undisturbed_run_for_every_worker_count() {
    use tokenscope_core::isolated::{
        FaultSchedule, ScheduledFaults, check_schedule, run_isolated_with,
    };
    let s = scenarios();
    let schedule = FaultSchedule::new()
        .fail(&s[1], WorkerFailure::Signaled { signal: 11 })
        .fail(&s[4], WorkerFailure::TimedOut)
        .fail(&s[6], WorkerFailure::ResultTooLarge);
    let reference = Engine::with_program_dir(programs());
    let real = real();
    let worker = ScheduledFaults {
        inner: &real,
        schedule: schedule.clone(),
    };
    for workers in [1, 2, 4] {
        let run = run_isolated_with(&worker, &s, limits(workers), &AtomicBool::new(false), None);
        let check = check_schedule(&run, &s, &schedule, |sc| reference.run_scenario(sc));
        assert!(check.holds(), "{workers} workers: {check:?}");
        assert_eq!(run.incomplete().len(), 3);
    }
    // A check that does not hold says why: nothing scheduled, one scenario fails anyway.
    let run = run_isolated_with(&worker, &s, limits(1), &AtomicBool::new(false), None);
    let wrong = check_schedule(
        &run,
        &s,
        &FaultSchedule::new().fail(&s[1], WorkerFailure::TimedOut),
        |sc| reference.run_scenario(sc),
    );
    assert!(!wrong.holds());
    assert_eq!(wrong.wrong_failure.len(), 1);
    assert_eq!(wrong.unexpected_incomplete.len(), 2);
}

#[test]
fn a_cpu_limit_ends_a_busy_worker_and_the_run_reports_it_was_enforced() {
    let s = scenarios();
    let mut runner = ProcessRunner::new("sh");
    runner.args = vec!["-c".into(), "while :; do :; done".into()];
    runner.resources.cpu_seconds = Some(1);
    let mut l = limits(1);
    l.scenario_timeout = Duration::from_secs(30);
    l.max_attempts = 1;
    let run = run_isolated_processes(&runner, &s[..1], l, &AtomicBool::new(false), None);
    assert!(
        matches!(
            run.slots[0],
            ProcessSlot::Interrupted {
                failure: WorkerFailure::Signaled { .. },
                ..
            }
        ),
        "{:?}",
        run.slots[0]
    );
    let doc = run.to_document();
    assert_eq!(doc.limits.cpu_limit_seconds, Some(1));
    assert_eq!(
        doc.limits.enforcement.get("cpu").map(String::as_str),
        Some("enforced")
    );
    assert_eq!(doc.limits.memory_limit, "not enforced");
}

#[test]
fn every_requested_limit_is_reported_as_enforced_unsupported_or_failed() {
    let s = scenarios();
    let mut runner = real();
    runner.resources.memory_bytes = Some(16 * 1024 * 1024 * 1024);
    runner.resources.cpu_seconds = Some(600);
    let run = run_isolated_processes(&runner, &s[..1], limits(1), &AtomicBool::new(false), None);
    let doc = run.to_document();
    for name in ["memory", "cpu"] {
        let status = doc.limits.enforcement.get(name).unwrap();
        assert!(
            ["enforced", "enforced_by_watchdog", "unsupported", "failed"]
                .contains(&status.as_str()),
            "{name}: {status}"
        );
    }
    println!("{}", run.render());
    // A generous limit does not stop a healthy worker.
    assert_eq!(run.completed().count(), 1);
}

/// Wall time of the same 24 real scenarios on 1, 2 and 4 worker processes.
/// `cargo test -p tokenscope-core --test isolated scaling -- --ignored --nocapture`
#[test]
#[ignore = "measurement"]
fn scaling() {
    let mut s = builtin_suite(TARGET);
    s.extend(tokenscope_scenarios::generate(
        7,
        24 - s.len().min(24),
        TARGET,
    ));
    let never = AtomicBool::new(false);
    let mut results = Vec::new();
    for workers in [1usize, 2, 4] {
        let mut best = Duration::MAX;
        for _ in 0..3 {
            let start = Instant::now();
            let run = run_isolated_processes(&real(), &s, limits(workers), &never, None);
            assert!(run.incomplete().is_empty());
            best = best.min(start.elapsed());
        }
        println!(
            "workers={workers} scenarios={} best_of_3_wall_ms={}",
            s.len(),
            best.as_millis()
        );
        results.push(best);
    }
    println!(
        "speedup 2 workers: {:.2}x, 4 workers: {:.2}x",
        results[0].as_secs_f64() / results[1].as_secs_f64(),
        results[0].as_secs_f64() / results[2].as_secs_f64()
    );
}

fn requirements() -> tokenscope_invariants::PropertyRequirements {
    use tokenscope_invariants::{ACCT_001, PropertyRequirements, RequiredProperty};
    use tokenscope_model::ObservationModel;
    PropertyRequirements::new(
        "worker-evidence",
        "1",
        TARGET,
        ObservationModel::Escrow,
        vec![RequiredProperty {
            property_id: ACCT_001.id.into(),
            definition_version: "tokenscope-framework/escrow/v1".into(),
            // Position 7 does not exist in the short scenarios: the record must say so.
            step_positions: vec![0, 7],
            allow_inapplicable: true,
        }],
    )
    .unwrap()
}

#[test]
fn a_worker_run_carries_property_evidence_for_every_state() {
    use tokenscope_core::isolated::{WorkerRun, WorkerRunSlot};
    let dir = tempfile::tempdir().unwrap();
    let s = scenarios();
    let mut runner = faulty(dir.path());
    runner.property_requirements = Some(requirements());
    let run = run_isolated_processes(&runner, &s, limits(2), &AtomicBool::new(false), None);
    let doc = run.to_document();
    let declared = doc
        .property_requirements
        .as_ref()
        .expect("declaration recorded");
    assert_eq!(
        (declared.profile_id.as_str(), declared.target.as_str()),
        ("worker-evidence", TARGET)
    );
    let mut evaluated = 0;
    let mut incomplete_positions = 0;
    for slot in &doc.slots {
        match slot {
            WorkerRunSlot::Completed {
                required_property_evidence,
                property_evidence,
                ..
            } => {
                assert_eq!(property_evidence.as_deref(), Some("evaluated"));
                let evidence = required_property_evidence.as_ref().expect("evidence");
                assert_eq!(evidence.profile_id, "worker-evidence");
                assert_eq!(evidence.properties.len(), 1);
                // Each required position has an explicit outcome, never silence.
                assert_eq!(evidence.properties[0].positions.len(), 2);
                if !evidence.properties[0].is_complete() {
                    incomplete_positions += 1;
                }
                evaluated += 1;
            }
            WorkerRunSlot::Interrupted {
                property_evidence, ..
            } => {
                assert_eq!(
                    property_evidence.as_deref(),
                    Some("not_evaluated_interrupted")
                );
            }
            WorkerRunSlot::NotStarted { .. } => unreachable!("not cancelled"),
        }
    }
    assert_eq!(evaluated, 4);
    assert!(
        incomplete_positions > 0,
        "the missing position is reported as incomplete"
    );
    // Round trip, and the evidence is the same one an in-process engine produces.
    let read = WorkerRun::parse(&doc.to_json()).unwrap();
    assert_eq!(read, doc);
    let reference = Engine::with_program_dir(programs()).with_property_requirements(requirements());
    for (scenario, slot) in s.iter().zip(&run.slots) {
        if let ProcessSlot::Completed { run, .. } = slot {
            assert_eq!(
                serde_json::to_string(run.as_ref()).unwrap(),
                serde_json::to_string(&reference.run_scenario(scenario)).unwrap()
            );
        }
    }
    // Cancelled before start: every slot says its properties were not evaluated.
    let cancelled = run_isolated_processes(&runner, &s, limits(1), &AtomicBool::new(true), None);
    for slot in &cancelled.to_document().slots {
        assert!(
            matches!(slot, WorkerRunSlot::NotStarted { property_evidence, .. }
            if property_evidence.as_deref() == Some("not_evaluated_not_started"))
        );
    }
    if let Some(dir) = std::env::var_os("TOKENSCOPE_WRITE_EXAMPLES") {
        let dir = PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("worker-run.json"), format!("{}\n", doc.to_json())).unwrap();
    }
    println!("{}", read.render());
}

#[test]
fn a_mandatory_limit_that_cannot_be_established_refuses_before_any_worker_starts() {
    use tokenscope_core::isolated::{RequiredLimits, ResourceLimits};
    let s = scenarios();
    // A worker that would leave evidence if it ever started.
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("started");
    let script = dir.path().join("w.sh");
    std::fs::write(
        &script,
        format!("#!/bin/sh\ntouch {}\ncat >/dev/null\n", marker.display()),
    )
    .unwrap();
    let mut runner = ProcessRunner::new("sh");
    runner.args = vec![script.to_string_lossy().into_owned()];
    // Required but never given a value: cannot be established on any platform.
    runner.resources = ResourceLimits {
        required: RequiredLimits {
            cpu: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let run = run_isolated_processes(&runner, &s, limits(2), &AtomicBool::new(false), None);
    assert!(
        run.refused.as_deref().unwrap().contains("cpu"),
        "{:?}",
        run.refused
    );
    assert!(
        run.slots
            .iter()
            .all(|x| matches!(x, ProcessSlot::NotStarted { .. }))
    );
    assert!(!marker.exists(), "no worker may start");
    let doc = run.to_document();
    assert!(doc.refused.is_some() && doc.render().contains("REFUSED"));
    assert_eq!(
        tokenscope_core::isolated::WorkerRun::parse(&doc.to_json()).unwrap(),
        doc
    );
    // An optional limit with the same problem does not refuse.
    runner.resources.required = RequiredLimits::default();
    assert!(
        run_isolated_processes(&runner, &s, limits(1), &AtomicBool::new(true), None)
            .refused
            .is_none()
    );
}

#[test]
fn a_mandatory_cpu_limit_that_the_platform_enforces_is_accepted() {
    use tokenscope_core::isolated::{RequiredLimits, ResourceLimits};
    let mut runner = real();
    runner.resources = ResourceLimits {
        cpu_seconds: Some(60),
        required: RequiredLimits {
            cpu: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let s = scenarios();
    let run = run_isolated_processes(&runner, &s[..1], limits(1), &AtomicBool::new(false), None);
    assert!(run.refused.is_none(), "{:?}", run.refused);
    assert_eq!(run.to_document().limits.enforcement["cpu"], "enforced");
    assert_eq!(run.to_document().limits.required, vec!["cpu".to_string()]);
}

#[test]
fn a_worker_over_the_memory_limit_is_ended_and_the_limit_is_reported_as_enforced() {
    use tokenscope_core::isolated::{RequiredLimits, ResourceLimits};
    if std::process::Command::new("python3")
        .arg("-c")
        .arg("pass")
        .status()
        .is_err()
    {
        return;
    }
    let s = scenarios();
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("hog.sh");
    std::fs::write(
        &script,
        "#!/bin/sh\nexec python3 -c \"b = b'x' * (400 << 20); import time; time.sleep(20)\"\n",
    )
    .unwrap();
    let mut runner = ProcessRunner::new("sh");
    runner.args = vec![script.to_string_lossy().into_owned()];
    runner.resources = ResourceLimits {
        memory_bytes: Some(150 << 20),
        required: RequiredLimits {
            memory: true,
            // macOS can only watch memory, so a mandatory limit must say that is acceptable.
            allow_approximate: tokenscope_core::isolated::ApproximateLimits {
                memory: true,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let mut l = limits(1);
    l.scenario_timeout = Duration::from_secs(15);
    l.max_attempts = 1;
    let started = Instant::now();
    let run = run_isolated_processes(&runner, &s[..1], l, &AtomicBool::new(false), None);
    assert!(run.refused.is_none(), "{:?}", run.refused);
    let status = run.to_document().limits.enforcement["memory"].clone();
    assert!(
        status == "enforced" || status == "enforced_by_watchdog",
        "{status}"
    );
    match &run.slots[0] {
        ProcessSlot::Interrupted { failure, .. } => {
            if status == "enforced_by_watchdog" {
                assert!(
                    matches!(failure, WorkerFailure::MemoryExceeded { .. }),
                    "{failure:?}"
                );
            }
        }
        other => panic!("the hog must not complete: {other:?}"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(14),
        "it was killed, not waited out"
    );
    println!("memory limit: {status}");
}

#[test]
fn a_platform_without_a_limit_is_reported_unsupported_not_assumed() {
    // The document type states every possible status; an unrequested limit is never claimed.
    let run = run_isolated_processes(
        &real(),
        &scenarios()[..1],
        limits(1),
        &AtomicBool::new(false),
        None,
    );
    let doc = run.to_document();
    assert!(doc.limits.enforcement.is_empty());
    assert_eq!(doc.limits.memory_limit, "not enforced");
    assert!(doc.refused.is_none() && doc.limits.required.is_empty());
}

/// A directory of plain files standing in for a delegated cgroup v2 parent. **Real cgroup
/// enforcement is not exercised here**: only the file protocol is.
fn fake_cgroup(dir: &Path, controllers: &str) -> PathBuf {
    let parent = dir.join("delegated");
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::write(parent.join("cgroup.controllers"), controllers).unwrap();
    std::fs::write(parent.join("cgroup.subtree_control"), controllers).unwrap();
    parent
}

fn worker_dirs(parent: &Path) -> Vec<String> {
    std::fs::read_dir(parent)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("tokenscope-worker-"))
        .collect()
}

#[test]
fn a_delegated_cgroup_carries_memory_and_processes_and_is_removed_afterwards() {
    use tokenscope_core::isolated::{RequiredLimits, ResourceLimits};
    let dir = tempfile::tempdir().unwrap();
    let parent = fake_cgroup(dir.path(), "memory pids");
    let seen = dir.path().join("seen");
    let script = dir.path().join("w.sh");
    // The worker copies what its cgroup was set to, then ends without a result.
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\ncat $TS_CGROUP/memory.max $TS_CGROUP/pids.max > {}\ncat >/dev/null\n",
            seen.display()
        ),
    )
    .unwrap();
    let mut runner = ProcessRunner::new("sh");
    runner.args = vec![script.to_string_lossy().into_owned()];
    runner.cgroup_parent = Some(parent.clone());
    runner.resources = ResourceLimits {
        memory_bytes: Some(256 << 20),
        max_processes: Some(64),
        required: RequiredLimits {
            memory: true,
            processes: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut l = limits(1);
    l.max_attempts = 1;
    let run = run_isolated_processes(&runner, &scenarios()[..1], l, &AtomicBool::new(false), None);
    assert!(run.refused.is_none(), "{:?}", run.refused);
    let doc = run.to_document();
    assert_eq!(doc.limits.enforcement["memory"], "enforced_by_cgroup");
    assert_eq!(doc.limits.enforcement["processes"], "enforced_by_cgroup");
    assert_eq!(doc.limits.satisfied_by["memory"], "enforced_by_cgroup");
    assert_eq!(
        std::fs::read_to_string(&seen).unwrap(),
        format!("{}64", 256u64 << 20)
    );
    assert!(
        worker_dirs(&parent).is_empty(),
        "the per-worker cgroup is removed"
    );
    assert!(doc.limits.cgroup_note.is_none());
}

#[test]
fn without_the_controller_the_cgroup_is_not_used_and_the_note_says_why() {
    use tokenscope_core::isolated::ResourceLimits;
    let dir = tempfile::tempdir().unwrap();
    let parent = fake_cgroup(dir.path(), "pids");
    let mut runner = real();
    runner.cgroup_parent = Some(parent.clone());
    runner.resources = ResourceLimits {
        memory_bytes: Some(16 << 30),
        ..Default::default()
    };
    let run = run_isolated_processes(
        &runner,
        &scenarios()[..1],
        limits(1),
        &AtomicBool::new(false),
        None,
    );
    let doc = run.to_document();
    assert!(
        doc.limits
            .cgroup_note
            .as_deref()
            .unwrap()
            .contains("memory"),
        "{:?}",
        doc.limits.cgroup_note
    );
    assert_ne!(doc.limits.enforcement["memory"], "enforced_by_cgroup");
    assert!(worker_dirs(&parent).is_empty());
    // A parent that is not a cgroup at all.
    runner = real();
    runner.cgroup_parent = Some(dir.path().join("missing"));
    runner.resources = ResourceLimits {
        memory_bytes: Some(16 << 30),
        ..Default::default()
    };
    let run = run_isolated_processes(
        &runner,
        &scenarios()[..1],
        limits(1),
        &AtomicBool::new(false),
        None,
    );
    assert!(
        run.to_document()
            .limits
            .cgroup_note
            .unwrap()
            .contains("cgroup.controllers")
    );
}

#[test]
fn a_mandatory_limit_met_only_by_the_watchdog_is_refused_unless_approximate_is_allowed() {
    use tokenscope_core::isolated::{ApproximateLimits, RequiredLimits, ResourceLimits};
    let dir = tempfile::tempdir().unwrap();
    let parent = fake_cgroup(dir.path(), "pids"); // no memory controller
    let make = |allow: bool| {
        let mut runner = real();
        runner.cgroup_parent = Some(parent.clone());
        runner.resources = ResourceLimits {
            memory_bytes: Some(16 << 30),
            required: RequiredLimits {
                memory: true,
                allow_approximate: ApproximateLimits {
                    memory: allow,
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        runner
    };
    let strict = run_isolated_processes(
        &make(false),
        &scenarios()[..1],
        limits(1),
        &AtomicBool::new(false),
        None,
    );
    let doc = strict.to_document();
    match strict.refused.as_deref() {
        // macOS: memory can only be watched, so the strict requirement is refused, no worker runs.
        Some(reason) => {
            assert!(reason.contains("approximate"), "{reason}");
            assert_eq!(doc.limits.enforcement["memory"], "enforced_by_watchdog");
            assert!(
                strict
                    .slots
                    .iter()
                    .all(|x| matches!(x, ProcessSlot::NotStarted { .. }))
            );
        }
        // Where ulimit -v works the limit is exact and nothing is downgraded.
        None => assert_eq!(doc.limits.satisfied_by["memory"], "enforced"),
    }
    let relaxed = run_isolated_processes(
        &make(true),
        &scenarios()[..1],
        limits(1),
        &AtomicBool::new(false),
        None,
    );
    assert!(relaxed.refused.is_none(), "{:?}", relaxed.refused);
    let doc = relaxed.to_document();
    assert_eq!(doc.limits.allow_approximate, vec!["memory".to_string()]);
    if let Some(out) = std::env::var_os("TOKENSCOPE_WRITE_EXAMPLES") {
        let out = PathBuf::from(out);
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            out.join("worker-run-limits.json"),
            format!("{}\n", doc.to_json()),
        )
        .unwrap();
    }
    let satisfied = &doc.limits.satisfied_by["memory"];
    assert!(
        satisfied == "enforced" || satisfied == "enforced_by_watchdog",
        "{satisfied}"
    );
}
