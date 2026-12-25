//! Parser of runtime logs. The isolated LiteSVM worker compiles this file too, so it uses only the
//! model crate.

use tokenscope_model::ObservedProgramInvocation;

/// Program invocations in Agave runtime log lines, in order. `label` names a program address.
pub fn program_invocations(
    logs: &[String],
    label: impl Fn(&str) -> String,
) -> Vec<ObservedProgramInvocation> {
    let mut invocations: Vec<ObservedProgramInvocation> = Vec::new();
    let mut stack: Vec<(String, usize)> = Vec::new();
    for line in logs {
        let Some(rest) = line.strip_prefix("Program ") else {
            continue;
        };
        if let Some((pid, tail)) = rest.split_once(" invoke [")
            && !pid.contains(' ')
            && let Some(depth_str) = tail.strip_suffix(']')
            && let Ok(depth) = depth_str.parse::<u32>()
        {
            let idx = invocations.len();
            invocations.push(ObservedProgramInvocation {
                program_id: pid.to_string(),
                program_label: label(pid),
                depth,
                succeeded: false,
            });
            stack.push((pid.to_string(), idx));
            continue;
        }
        if let Some(pid) = rest.strip_suffix(" success")
            && !pid.contains(' ')
        {
            if let Some(pos) = stack.iter().rposition(|(p, _)| p == pid) {
                let (_, idx) = stack.remove(pos);
                invocations[idx].succeeded = true;
            }
            continue;
        }
        if let Some((pid, _)) = rest
            .split_once(" failed:")
            .or_else(|| rest.split_once(" failed "))
            && !pid.contains(' ')
            && let Some(pos) = stack.iter().rposition(|(p, _)| p == pid)
        {
            let (_, idx) = stack.remove(pos);
            invocations[idx].succeeded = false;
        }
    }
    invocations
}
