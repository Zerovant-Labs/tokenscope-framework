//! Memory and time of the strict configuration reader over synthetic documents.
//!
//! Run one case per process so the peak belongs to that case:
//! `cargo build --release -p tokenscope-adapter --example strict_config_memory`, then
//! `/usr/bin/time -l target/release/examples/strict_config_memory <case>` (`-v` on Linux).
//! `generate-<case>` builds the document and exits, which gives the baseline to subtract.

use std::time::Instant;

use tokenscope_adapter::parse_strict_config;

const LIMIT: usize = 32 * 1024 * 1024;
const CASES: &str = "numbers, calls, accounts, string, unknown, scaled-numbers, scaled-calls, \
                     scaled-accounts";

/// `head`, then `item` repeated with commas, then `tail`.
fn repeat(head: &str, item: &str, count: usize, tail: &str) -> String {
    let mut document = String::with_capacity(head.len() + (item.len() + 1) * count + tail.len());
    document.push_str(head);
    for i in 0..count {
        if i > 0 {
            document.push(',');
        }
        document.push_str(item);
    }
    document.push_str(tail);
    document
}

fn document(case: &str) -> Option<String> {
    const CONFIG: &str = r#"{"config":{"target_id":"t","elf_path":"x""#;
    let numbers = format!(r#"{CONFIG},"accounts":[{{"label":"a","authority_offsets":["#);
    let calls = format!(r#"{CONFIG}}},"calls":["#);
    let accounts = format!(r#"{CONFIG},"accounts":["#);
    let fill = |item: &str, head: &str| (LIMIT - head.len() - 8) / (item.len() + 1);
    // `scaled-*` stays under the value limit, so it shows the cost of an accepted document.
    let scaled = 250_000;
    Some(match case {
        "numbers" => repeat(&numbers, "0", fill("0", &numbers), "]}]}}"),
        "calls" => repeat(&calls, "{}", fill("{}", &calls), "]}"),
        "accounts" => {
            let item = r#"{"label":""}"#;
            repeat(&accounts, item, fill(item, &accounts), "]}}")
        }
        "string" => {
            let head = format!(r#"{CONFIG}}},"calls":[{{"data_hex":""#);
            format!("{head}{}\"}}]}}", "0".repeat((LIMIT - head.len() - 8) & !1))
        }
        "unknown" => {
            let mut document = String::from(CONFIG);
            let mut i = 0usize;
            while document.len() < LIMIT - 32 {
                document.push_str(&format!(r#","k{i}":0"#));
                i += 1;
            }
            document.push_str("}}");
            document
        }
        "scaled-numbers" => repeat(&numbers, "0", scaled, "]}]}}"),
        "scaled-calls" => repeat(&calls, "{}", scaled, "]}"),
        "scaled-accounts" => repeat(&accounts, r#"{"label":""}"#, scaled / 2, "]}}"),
        _ => return None,
    })
}

fn main() {
    let argument = std::env::args().nth(1).unwrap_or_default();
    let case = argument.strip_prefix("generate-");
    let Some(text) = document(case.unwrap_or(&argument)) else {
        eprintln!("expected one of: {CASES} (or generate-<case>)");
        std::process::exit(2);
    };
    if case.is_some() {
        println!("{argument}: {} bytes", text.len());
        return;
    }
    let start = Instant::now();
    let result = parse_strict_config(text.as_bytes());
    let outcome = match &result {
        Ok(_) => "accepted".to_string(),
        Err(error) => format!("rejected ({})", error.diagnostics[0].kind.code()),
    };
    println!(
        "{argument}: {} bytes, {outcome}, {:.2} s",
        text.len(),
        start.elapsed().as_secs_f64()
    );
}
