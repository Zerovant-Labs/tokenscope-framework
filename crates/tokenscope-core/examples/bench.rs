//! Dependency-free benchmarks of the real pipeline.
//!
//! Run (the full benchmark needs `scripts/build-programs.sh` first):
//!
//! ```text
//! cargo run --release -p tokenscope-core --example bench            # optimized
//! cargo run           -p tokenscope-core --example bench            # unoptimized dev profile
//! cargo run --release -p tokenscope-core --example bench -- --regression
//! ```
//!
//! `--regression` runs only fixture-free workloads: deterministic Token-2022 compute units
//! and repeated-round timings with a noise estimate. It prints baseline lines when asked and
//! compares with a baseline when `TOKENSCOPE_BENCH_BASELINE` names one. See the E20 policy in
//! `docs/benchmarks.md`.
//!
//! Every benchmark does one untimed warm-up call, then `n` timed iterations, and prints
//! min / median / mean / p95 / max in milliseconds or microseconds. Compilation time is *not*
//! included; SVM startup is measured separately from steady-state execution. See
//! `docs/benchmarks.md` for how to read the output.

use std::{hint::black_box, process::Command, time::Instant};

use tokenscope_core::Engine;
use tokenscope_executor::{Harness, derive_address};
use tokenscope_invariants::{evaluate, findings};
use tokenscope_model::{Action, MintSpec, SCHEMA_VERSION, Scenario, TransferFeeParams};
use tokenscope_scenarios::{
    builtin_suite, extension_suite, generate, generate_extended, generate_guided,
};
use tokenscope_shrinker::ShrinkConfig;

const VULN: &str = "demo-escrow-vulnerable";

fn sh(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".into())
}

fn cpuinfo(key: &str) -> String {
    if cfg!(target_os = "macos") {
        let sysctl_key = if key == "model name" {
            "machdep.cpu.brand_string"
        } else {
            return "unknown".into();
        };
        return sh("sysctl", &["-n", sysctl_key]);
    }
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with(key))
                .map(|l| l.split(':').nth(1).unwrap_or("").trim().to_string())
        })
        .unwrap_or_else(|| "unknown".into())
}

fn logical_cpus() -> String {
    if cfg!(target_os = "macos") {
        sh("sysctl", &["-n", "hw.logicalcpu"])
    } else {
        sh("nproc", &[])
    }
}

fn mem_total_mb() -> String {
    if cfg!(target_os = "macos") {
        return sh("sysctl", &["-n", "hw.memsize"])
            .parse::<u64>()
            .map_or("unknown".into(), |b| format!("{} MB", b / (1024 * 1024)));
    }
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|t| {
            t.lines().find(|l| l.starts_with("MemTotal")).and_then(|l| {
                l.split_whitespace()
                    .nth(1)
                    .and_then(|k| k.parse::<u64>().ok())
            })
        })
        .map_or("unknown".into(), |kb| format!("{} MB", kb / 1024))
}

struct Row {
    name: String,
    unit: &'static str,
    items: usize,
    samples: Vec<f64>,
}

impl Row {
    fn print(&mut self) {
        self.samples
            .sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
        let n = self.samples.len();
        let at = |q: f64| self.samples[(((n - 1) as f64) * q).round() as usize];
        let mean = self.samples.iter().sum::<f64>() / n as f64;
        let per_sec = self.items as f64 / (at(0.5) / if self.unit == "ms" { 1e3 } else { 1e6 });
        println!(
            "| {:<46} | {:>4} | {:>10.3} | {:>10.3} | {:>10.3} | {:>10.3} | {:>10.3} | {:>12.1} |",
            self.name,
            n,
            at(0.0),
            at(0.5),
            mean,
            at(0.95),
            at(1.0),
            per_sec
        );
    }
}

/// Time `f` `iters` times (after one warm-up) and report in `unit`.
fn bench<T>(
    name: &str,
    unit: &'static str,
    items: usize,
    iters: usize,
    mut f: impl FnMut() -> T,
) -> Row {
    black_box(f());
    let scale = if unit == "ms" { 1e3 } else { 1e6 };
    let samples = (0..iters)
        .map(|_| {
            let t = Instant::now();
            black_box(f());
            t.elapsed().as_secs_f64() * scale
        })
        .collect();
    Row {
        name: name.into(),
        unit,
        items,
        samples,
    }
}

fn noisy() -> Scenario {
    Scenario {
        schema_version: SCHEMA_VERSION,
        name: "noisy".into(),
        seed: 12,
        target: VULN.into(),
        mint: MintSpec {
            decimals: 6,
            transfer_fee: Some(TransferFeeParams {
                basis_points: 777,
                maximum_fee: 123_456,
            }),
        },
        initial_balance: 9_999_999,
        extensions: vec![],
        actions: vec![
            Action::Withdraw,
            Action::Deposit { amount: 50_000 },
            Action::Deposit { amount: 3 },
            Action::Withdraw,
            Action::Deposit { amount: 4_000 },
        ],
    }
}

fn section(title: &str, unit: &str) {
    println!("\n### {title}\n");
    println!(
        "| {:<46} | {:>4} | {:>10} | {:>10} | {:>10} | {:>10} | {:>10} | {:>12} |",
        "benchmark",
        "n",
        format!("min {unit}"),
        format!("median {unit}"),
        format!("mean {unit}"),
        format!("p95 {unit}"),
        format!("max {unit}"),
        "items/s @med"
    );
    println!(
        "|{:-<48}|{:-<6}|{:-<12}|{:-<12}|{:-<12}|{:-<12}|{:-<12}|{:-<14}|",
        "", "", "", "", "", "", "", ""
    );
}

// ---- E20 regression policy -------------------------------------------------------------
//
// Compute units are deterministic for a pinned runtime, so any change fails. Wall time varies,
// so each workload runs several rounds. The central value is the median of the round medians
// and the noise is the spread of those medians. A timing regression needs the central value to
// exceed the baseline by more than the larger of `MIN_TIME_TOLERANCE` and three times the
// larger recorded noise. A baseline from another runner is incomparable.

const MIN_TIME_TOLERANCE: f64 = 0.25;
const NOISE_MULTIPLE: f64 = 3.0;
const MAX_ACCEPTED_NOISE: f64 = 0.50;

struct Measured {
    name: &'static str,
    central_us: f64,
    noise: f64,
    rounds: usize,
    per_round: usize,
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    values[values.len() / 2]
}

fn rounds_from_env() -> usize {
    std::env::var("TOKENSCOPE_BENCH_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|n| (3..=50).contains(n))
        .unwrap_or(5)
}

fn measure<T>(
    name: &'static str,
    rounds: usize,
    per_round: usize,
    mut f: impl FnMut() -> T,
) -> Measured {
    black_box(f());
    let mut medians: Vec<f64> = (0..rounds)
        .map(|_| {
            let mut samples: Vec<f64> = (0..per_round)
                .map(|_| {
                    let t = Instant::now();
                    black_box(f());
                    t.elapsed().as_secs_f64() * 1e6
                })
                .collect();
            median(&mut samples)
        })
        .collect();
    medians.sort_by(|a, b| a.partial_cmp(b).expect("no NaN"));
    let central = medians[medians.len() / 2];
    let noise = (medians[medians.len() - 1] - medians[0]) / central;
    Measured {
        name,
        central_us: central,
        noise,
        rounds,
        per_round,
    }
}

struct Baseline {
    runner: String,
    cu: Vec<(String, u64)>,
    time: Vec<(String, f64, f64)>,
}

fn runner_identity() -> String {
    format!(
        "os={};arch={};cpu={};cpus={};rustc={};profile={}",
        sh("uname", &["-s"]),
        sh("uname", &["-m"]),
        cpuinfo("model name"),
        logical_cpus(),
        sh("rustc", &["--version"]),
        if cfg!(debug_assertions) {
            "dev"
        } else {
            "release"
        }
    )
}

fn read_baseline(path: &str) -> Baseline {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let mut b = Baseline {
        runner: String::new(),
        cu: vec![],
        time: vec![],
    };
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["runner", r] => b.runner = (*r).into(),
            ["cu", n, v] => b.cu.push(((*n).into(), v.parse().expect("cu"))),
            ["time_us", n, c, z] => b.time.push((
                (*n).into(),
                c.parse().expect("time"),
                z.parse().expect("noise"),
            )),
            _ => {}
        }
    }
    b
}

fn regression() -> i32 {
    println!("## E20 regression workloads (fixture-free)\n");
    println!("- runner: {}", runner_identity());
    let rounds = rounds_from_env();
    println!(
        "- method: {rounds} rounds per timing workload, median of round medians, noise = spread of round medians / central"
    );
    println!(
        "- policy: CU must equal baseline; time regresses only above max({:.0}%, {NOISE_MULTIPLE}x recorded noise); noise above {:.0}% is inconclusive\n",
        MIN_TIME_TOLERANCE * 100.0,
        MAX_ACCEPTED_NOISE * 100.0
    );

    // Deterministic compute units with correctness checks.
    let fee = MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points: 200,
            maximum_fee: u64::MAX,
        }),
    };
    let plain = MintSpec {
        decimals: 6,
        transfer_fee: None,
    };
    let (alice, bob) = (derive_address("alice"), derive_address("bob"));
    let mut cus: Vec<(&'static str, u64)> = vec![];
    let mut timed_fee = None;
    for (name, spec, expect_dest) in [
        ("transfer_checked_with_fee_1000", &fee, 980u64),
        ("transfer_checked_no_fee_1000", &plain, 1_000),
    ] {
        let h = Harness::new();
        let m = h.create_mint("m", spec).unwrap();
        let a = h.create_token_account("a", &m, &alice).unwrap();
        let b = h.create_token_account("b", &m, &bob).unwrap();
        h.mint_to(&m, &a, u64::MAX / 2).unwrap();
        let ix = h.transfer_checked_ix(&a, &m, &b, &alice, 1_000, 6).unwrap();
        let rep = h.execute_logged(&ix);
        assert!(rep.error.is_none(), "{name}: {:?}", rep.error);
        assert_eq!(h.token_account(&b).unwrap().amount, expect_dest, "{name}");
        assert!(rep.compute_units > 0, "{name}");
        cus.push((name, rep.compute_units));
        if name.contains("with_fee") {
            timed_fee = Some((h, ix));
        }
    }
    println!("### Compute units (exact)\n\n| workload | compute units |\n|---|---:|");
    for (name, cu) in &cus {
        println!("| {name} | {cu} |");
    }

    // Timings, each guarded by a correctness check performed before the first round.
    let mut times = vec![];
    let first = generate(1, 1000, VULN);
    assert_eq!(first.len(), 1000);
    assert_eq!(
        format!("{first:?}"),
        format!("{:?}", generate(1, 1000, VULN)),
        "generation must be deterministic"
    );
    times.push(measure("harness_new", rounds, 30, Harness::new));
    let (h, ix) = timed_fee.expect("fee workload");
    times.push(measure(
        "transfer_checked_with_fee_steady_state",
        rounds,
        2_000,
        || {
            let rep = h.execute_logged(&ix);
            debug_assert!(rep.error.is_none());
            rep
        },
    ));
    times.push(measure("generate_1000_fee_scenarios", rounds, 50, || {
        generate(1, 1000, VULN)
    }));
    times.push(measure(
        "generate_extended_1000_scenarios",
        rounds,
        50,
        || generate_extended(1, 1000, VULN),
    ));
    println!("\n### Timing (median of round medians)\n");
    println!(
        "| workload | rounds x samples | central us | noise | noise state |\n|---|---|---:|---:|---|"
    );
    for m in &times {
        println!(
            "| {} | {} x {} | {:.3} | {:.1}% | {} |",
            m.name,
            m.rounds,
            m.per_round,
            m.central_us,
            m.noise * 100.0,
            if m.noise > MAX_ACCEPTED_NOISE {
                "too noisy"
            } else {
                "accepted"
            }
        );
    }

    println!("\n### Baseline lines\n\n```text");
    println!("runner\t{}", runner_identity());
    for (n, cu) in &cus {
        println!("cu\t{n}\t{cu}");
    }
    for m in &times {
        println!("time_us\t{}\t{:.3}\t{:.4}", m.name, m.central_us, m.noise);
    }
    println!("```");

    let Ok(path) = std::env::var("TOKENSCOPE_BENCH_BASELINE") else {
        println!("\nNo baseline supplied: no regression verdict.");
        return 0;
    };
    let base = read_baseline(&path);
    println!("\n### Verdict against {path}\n");
    if base.runner != runner_identity() {
        println!(
            "incomparable: baseline runner differs\n  baseline: {}\n  current:  {}",
            base.runner,
            runner_identity()
        );
        return 2;
    }
    let mut status = 0;
    for (n, cu) in &cus {
        match base.cu.iter().find(|(bn, _)| bn == n) {
            Some((_, b)) if b == cu => println!("cu {n}: unchanged ({cu})"),
            Some((_, b)) => {
                println!("cu {n}: CHANGED {b} -> {cu}");
                status = 1;
            }
            None => println!("cu {n}: no baseline"),
        }
    }
    for m in &times {
        match base.time.iter().find(|(bn, ..)| bn == m.name) {
            Some((_, bc, bz)) => {
                let tolerance = MIN_TIME_TOLERANCE.max(NOISE_MULTIPLE * m.noise.max(*bz));
                let change = m.central_us / bc - 1.0;
                let word = if m.noise > MAX_ACCEPTED_NOISE || *bz > MAX_ACCEPTED_NOISE {
                    "inconclusive (noise)"
                } else if change > tolerance {
                    status = status.max(1);
                    "REGRESSED"
                } else {
                    "within tolerance"
                };
                println!(
                    "time {}: {:+.1}% vs tolerance {:.0}%: {word}",
                    m.name,
                    change * 100.0,
                    tolerance * 100.0
                );
            }
            None => println!("time {}: no baseline", m.name),
        }
    }
    status
}

fn main() {
    if std::env::args().any(|a| a == "--regression") {
        std::process::exit(regression());
    }
    println!("## Environment\n");
    println!(
        "- date (UTC): {}",
        sh("date", &["-u", "+%Y-%m-%dT%H:%M:%SZ"])
    );
    println!(
        "- cpu: {} x {} logical cpu(s), {} (as reported by the host)",
        cpuinfo("model name"),
        logical_cpus(),
        if cpuinfo("flags").contains("avx2") {
            "avx2"
        } else {
            "no avx2 flag reported"
        }
    );
    println!("- arch: {}", sh("uname", &["-m"]));
    println!("- memory: {}", mem_total_mb());
    println!("- os: {}", sh("uname", &["-sr"]));
    println!("- rustc: {}", sh("rustc", &["--version"]));
    println!(
        "- profile: {}",
        if cfg!(debug_assertions) {
            "dev (unoptimized, debug assertions on)"
        } else {
            "release (optimized, debug assertions off)"
        }
    );
    println!(
        "- method: 1 untimed warm-up call, then n timed iterations; single thread; wall-clock"
    );

    let engine = Engine::new();
    let elf =
        std::fs::read(tokenscope_adapter::default_program_dir().join("demo_escrow_vulnerable.so"))
            .ok();
    if elf.is_none() {
        println!(
            "\nFixtures unavailable (run scripts/build-programs.sh): load_program and every real-SVM escrow section are omitted."
        );
    }

    // --- startup vs steady state, SVM level -------------------------------------------------
    section(
        "SVM startup and steady-state execution (executor level)",
        "us",
    );
    bench(
        "Harness::new() (Mollusk + system + Token-2022)",
        "us",
        1,
        30,
        Harness::new,
    )
    .print();
    if let Some(elf) = &elf {
        let mut h = Harness::new();
        bench("load_program (escrow ELF, ~14 KB)", "us", 1, 30, || {
            h.load_program(&derive_address("p"), elf)
        })
        .print();
    }
    let spec = MintSpec {
        decimals: 6,
        transfer_fee: Some(TransferFeeParams {
            basis_points: 200,
            maximum_fee: u64::MAX,
        }),
    };
    bench(
        "fresh harness + fee mint + 2 token accounts + mint_to",
        "us",
        1,
        30,
        || {
            let h = Harness::new();
            let m = h.create_mint("m", &spec).unwrap();
            let a = h
                .create_token_account("a", &m, &derive_address("alice"))
                .unwrap();
            let _b = h
                .create_token_account("b", &m, &derive_address("bob"))
                .unwrap();
            h.mint_to(&m, &a, 1_000_000).unwrap();
        },
    )
    .print();
    let h = Harness::new();
    let (alice, bob) = (derive_address("alice"), derive_address("bob"));
    let m = h.create_mint("m", &spec).unwrap();
    let a = h.create_token_account("a", &m, &alice).unwrap();
    let b = h.create_token_account("b", &m, &bob).unwrap();
    h.mint_to(&m, &a, u64::MAX / 2).unwrap();
    let ix = h.transfer_checked_ix(&a, &m, &b, &alice, 1_000, 6).unwrap();
    bench(
        "TransferChecked with fee (steady state, 1 ix)",
        "us",
        1,
        2_000,
        || h.execute_logged(&ix),
    )
    .print();

    // --- generation --------------------------------------------------------------------------
    section("Scenario generation (pure CPU, no SVM)", "us");
    bench(
        "generate(1000 random fee scenarios)",
        "us",
        1000,
        50,
        || generate(1, 1000, VULN),
    )
    .print();
    bench(
        "generate_extended(1000 extension scenarios)",
        "us",
        1000,
        50,
        || generate_extended(1, 1000, VULN),
    )
    .print();
    let seeds: Vec<_> = builtin_suite(VULN)
        .into_iter()
        .chain(extension_suite(VULN))
        .collect();
    bench(
        "generate_guided(50 of ~300 candidates)",
        "us",
        50,
        20,
        || generate_guided(1, 50, VULN, &seeds),
    )
    .print();

    if elf.is_none() {
        return;
    }
    // --- invariants --------------------------------------------------------------------------
    let run = engine.run_scenario(&noisy());
    let trace = run.trace.clone().unwrap();
    section("Invariant evaluation (pure CPU)", "us");
    bench(
        "evaluate(trace of 5 steps) x 6 invariants",
        "us",
        1,
        5_000,
        || evaluate(&trace),
    )
    .print();
    let evals = evaluate(&trace);
    bench(
        "findings(scenario, trace, evaluations)",
        "us",
        1,
        5_000,
        || findings(&run.scenario, &trace, &evals),
    )
    .print();

    // --- end to end --------------------------------------------------------------------------
    section(
        "Scenario execution, replay, shrinking and campaigns (real SVM)",
        "ms",
    );
    let suite = builtin_suite(VULN);
    for name in [
        "control-no-fee",
        "fee-2pct-deposit",
        "fee-2pct-deposit-withdraw",
    ] {
        let s = suite.iter().find(|s| s.name == name).unwrap().clone();
        bench(&format!("run_scenario {name}"), "ms", 1, 30, || {
            engine.run_scenario(&s)
        })
        .print();
    }
    bench("run_scenario noisy (5 actions, fee)", "ms", 1, 30, || {
        engine.run_scenario(&noisy())
    })
    .print();
    let finding = run
        .findings
        .iter()
        .find(|f| f.invariant_id == "INV-ACCT-001")
        .unwrap()
        .clone();
    bench("replay_finding (re-execute + compare)", "ms", 1, 30, || {
        engine.replay_finding(&finding)
    })
    .print();
    let mut executions = 0;
    let mut row = bench("minimize noisy finding", "ms", 1, 5, || {
        let (_, r) = engine.minimize(&finding, ShrinkConfig::default()).unwrap();
        executions = r.attempts;
        r
    });
    row.name = format!("minimize noisy finding ({executions} executions)");
    row.items = executions;
    row.print();
    bench(
        &format!("run_campaign core suite ({} scenarios)", suite.len()),
        "ms",
        suite.len(),
        5,
        || engine.run_campaign(VULN, 0, &suite),
    )
    .print();
    let ext = extension_suite(VULN);
    bench(
        &format!("run_campaign extension suite ({} scenarios)", ext.len()),
        "ms",
        ext.len(),
        5,
        || engine.run_campaign(VULN, 0, &ext),
    )
    .print();
    let fifty = generate(1, 50, VULN);
    bench(
        "run_campaign 50 generated scenarios",
        "ms",
        fifty.len(),
        3,
        || engine.run_campaign(VULN, 1, &fifty),
    )
    .print();
    let campaign = engine.run_campaign(VULN, 0, &suite);
    bench("render_json(campaign report)", "ms", 1, 200, || {
        tokenscope_report::render_json(&campaign)
    })
    .print();
    bench(
        "end to end: generate 20 + run + render JSON",
        "ms",
        20,
        3,
        || {
            let sc = generate(2, 20, VULN);
            let c = engine.run_campaign(VULN, 2, &sc);
            tokenscope_report::render_json(&c)
        },
    )
    .print();
}
