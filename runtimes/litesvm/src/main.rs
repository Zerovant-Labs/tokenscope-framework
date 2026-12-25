//! The full-transaction worker: one LiteSVM session in one process.
//!
//! Every frame is a big-endian `u32` byte length and one EXEC-1 envelope. The worker first sends its
//! handshake. It then answers the parent's records in order:
//!
//! | Parent sends | Worker answers |
//! | --- | --- |
//! | `limits`, then `fixture` | `snapshot` of the starting state |
//! | `request` | `observation`, then `snapshot` of the state after it |
//! | `snapshot` of the current state | the same `snapshot`. The state is now kept |
//! | `snapshot` of a kept state | the same `snapshot`, after returning to that state |
//!
//! A `failure` replaces any answer and changes no state. The worker exits when its input closes,
//! also during a case, so it does not outlive its parent.

mod runtime;
mod session;

#[path = "../../../crates/tokenscope-executor/src/r3/invocations.rs"]
mod invocations;

use std::{
    io::{ErrorKind, Read, Write},
    path::PathBuf,
    process::exit,
    sync::mpsc,
};

use runtime::{Profile, Runtime};
use session::{Session, signing_key};
use solana_signer::Signer;
use tokenscope_model::{
    evidence_view::Evidence,
    r3::{
        ContractError, Id, SafeText,
        execution_v2::{
            BackendError, ExecutionEnvelope, ExecutionRecord, ExecutionStage, MAX_ENVELOPE_BYTES,
            OutcomeKind, Producer,
        },
    },
};

pub(crate) fn failure(outcome: OutcomeKind, code: &str, reason: &str) -> BackendError {
    BackendError {
        outcome,
        stage: ExecutionStage::Setup,
        code: Id::try_from(code).expect("codes are visible ASCII"),
        reason: SafeText::sanitize(reason),
    }
}

pub(crate) fn setup(code: &str, reason: &str) -> BackendError {
    failure(OutcomeKind::SetupError, code, reason)
}

pub(crate) fn refused(e: ContractError) -> BackendError {
    let outcome = match e {
        ContractError::Unsupported { .. } => OutcomeKind::Unsupported,
        _ => OutcomeKind::SetupError,
    };
    failure(outcome, e.code(), &e.to_string())
}

/// Read one frame. `None` means that the input ended between frames.
fn read_frame(input: &mut impl Read) -> std::io::Result<Option<String>> {
    let mut length = [0u8; 4];
    if let Err(e) = input.read_exact(&mut length) {
        return match e.kind() {
            ErrorKind::UnexpectedEof => Ok(None),
            _ => Err(e),
        };
    }
    let length = u32::from_be_bytes(length) as usize;
    if length > MAX_ENVELOPE_BYTES {
        return Err(ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body)?;
    String::from_utf8(body)
        .map(Some)
        .map_err(|_| ErrorKind::InvalidData.into())
}

fn write_frame(output: &mut impl Write, body: &str) -> std::io::Result<()> {
    let length = u32::try_from(body.len()).map_err(|_| ErrorKind::InvalidData)?;
    output.write_all(&length.to_be_bytes())?;
    output.write_all(body.as_bytes())?;
    output.flush()
}

fn send(record: ExecutionRecord) {
    let producer = Producer {
        name: Id::try_from("tokenscope-litesvm-worker").expect("valid"),
        version: Id::try_from(env!("CARGO_PKG_VERSION")).expect("valid"),
        revision: Evidence::Unknown,
    };
    let body = ExecutionEnvelope::new(producer, record).to_json();
    if write_frame(&mut std::io::stdout().lock(), &body).is_err() {
        exit(0); // The parent is gone.
    }
}

fn usage() -> ! {
    eprintln!("usage: serve INPUT_DIR [--activate ID | --deactivate ID]... | address KEY_REF");
    exit(2)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["address", key_ref] => {
            let Ok(key_ref) = Id::try_from(key_ref) else {
                usage()
            };
            let address = signing_key(&key_ref).pubkey().to_string();
            let _ = write_frame(&mut std::io::stdout().lock(), &address);
        }
        ["serve", inputs, ref changes @ ..] => {
            let mut profile = Profile::default();
            for change in changes.chunks(2) {
                match change {
                    ["--activate", id] => profile.activate.push(id.to_string()),
                    ["--deactivate", id] => profile.deactivate.push(id.to_string()),
                    _ => usage(),
                }
            }
            serve(inputs.into(), &profile);
        }
        _ => usage(),
    }
}

fn serve(inputs: PathBuf, profile: &Profile) {
    // A separate thread sees the input close while a case runs.
    let (sender, frames) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        loop {
            match read_frame(&mut input) {
                Ok(Some(frame)) => {
                    if sender.send(frame).is_err() {
                        exit(0);
                    }
                }
                Ok(None) => exit(0),
                _ => exit(3),
            }
        }
    });

    let runtime = match Runtime::measure(profile) {
        Ok(runtime) => runtime,
        Err(e) => return send(ExecutionRecord::Failure(e)),
    };
    send(ExecutionRecord::Handshake {
        identity: Box::new(runtime.identity.clone()),
        capabilities: runtime.capabilities.clone(),
    });

    let (mut limits, mut session) = (None, None::<Session>);
    for frame in frames {
        let record = match ExecutionEnvelope::from_json(&frame) {
            Ok(envelope) => envelope.body,
            Err(e) => {
                send(ExecutionRecord::Failure(refused(e)));
                continue;
            }
        };
        let answer = match (record, &mut session) {
            (ExecutionRecord::Limits(sent), None) => {
                limits = Some(sent);
                continue;
            }
            (ExecutionRecord::Fixture(fixture), None) => match limits.take() {
                Some(limits) => Session::open(&runtime, &fixture, limits, &inputs).map(|opened| {
                    let start = opened.current(&runtime);
                    session = Some(opened);
                    start
                }),
                None => Err(setup("unexpected_record", "the session has no limits")),
            },
            (ExecutionRecord::Request(request), Some(session)) => {
                session.execute(&runtime, &request).map(|observation| {
                    send(ExecutionRecord::Observation(Box::new(observation)));
                    session.current(&runtime)
                })
            }
            (ExecutionRecord::Snapshot(snapshot), Some(session)) => {
                session.keep_or_restore(&runtime, &snapshot)
            }
            _ => Err(setup(
                "unexpected_record",
                "the record does not fit the state of the session",
            )),
        };
        send(match answer {
            Ok(snapshot) => ExecutionRecord::Snapshot(snapshot),
            Err(e) => ExecutionRecord::Failure(e),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_bounded_before_they_are_read() {
        let mut sent = Vec::new();
        write_frame(&mut sent, "{}").unwrap();
        assert_eq!(sent, [0, 0, 0, 2, b'{', b'}']);
        assert_eq!(read_frame(&mut &sent[..]).unwrap().as_deref(), Some("{}"));
        assert!(read_frame(&mut &[][..]).unwrap().is_none());
        // Only the length is present, so the refusal comes from the bound and not from the body.
        let long = (MAX_ENVELOPE_BYTES as u32 + 1).to_be_bytes();
        let error = read_frame(&mut &long[..]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
        assert!(read_frame(&mut &sent[..5]).is_err());
    }
}
