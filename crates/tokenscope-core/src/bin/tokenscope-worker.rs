//! Worker process: reads one JSON request on stdin, runs the scenario, writes the `RunRecord` JSON
//! on stdout and exits 0. Anything else (a setup problem in the request itself) exits 2 with a
//! message on stderr. The worker keeps no state between runs and is started once per scenario.

use std::io::{Read, Write};
use std::process::ExitCode;

use tokenscope_core::isolated::WorkerRequest;

fn main() -> ExitCode {
    let mut input = String::new();
    if let Err(error) = std::io::stdin()
        .take(tokenscope_core::MAX_DOCUMENT_BYTES)
        .read_to_string(&mut input)
    {
        eprintln!("cannot read the request: {error}");
        return ExitCode::from(2);
    }
    let request: WorkerRequest = match serde_json::from_str(&input) {
        Ok(request) => request,
        Err(error) => {
            eprintln!("malformed request: {error}");
            return ExitCode::from(2);
        }
    };
    let run = request.engine().run_scenario(&request.scenario);
    let mut stdout = std::io::stdout().lock();
    let written = serde_json::to_writer(&mut stdout, &run)
        .map_err(|error| error.to_string())
        .and_then(|()| stdout.flush().map_err(|error| error.to_string()));
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cannot write the run: {error}");
            ExitCode::from(2)
        }
    }
}
