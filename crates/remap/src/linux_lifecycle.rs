// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Read, Write};
use std::process::{Command as ProcessCommand, Stdio};

use serde_json::{Map, Value};

use crate::cli::SystemLifecycleCommand;
use crate::diagnostic::Diagnostic;
use crate::output::terminal_text;

const STATUS_HEADING: &str = "Remap status";
const SUDO: &str = "/usr/bin/sudo";
const NATIVE_HELPER: &str = "/usr/libexec/remap/current/remap-linux-system";
const MAXIMUM_RESPONSE_BYTES: usize = 64 * 1024;
const MAXIMUM_APPROVAL_BYTES: u64 = 97;
const APPROVAL_PREFIX_BYTES: usize = 12;

pub(crate) fn run(command: SystemLifecycleCommand, json: bool) -> Result<u8, Diagnostic> {
    match command {
        SystemLifecycleCommand::Status => status(json),
        SystemLifecycleCommand::Recover => mutate(command, json, true),
        SystemLifecycleCommand::Uninstall => mutate(command, json, false),
    }
}

fn status(json: bool) -> Result<u8, Diagnostic> {
    let response = invoke(&["status", "--json"])?;
    let document = response.document("status")?;
    if !response.success {
        return emit_failure(&document, json, response.code);
    }
    emit_success(&document, STATUS_HEADING, json)?;
    Ok(0)
}

fn mutate(command: SystemLifecycleCommand, json: bool, recovery: bool) -> Result<u8, Diagnostic> {
    let operation = command.as_str();
    let preview_arguments: &[&str] = if recovery {
        &["preview", "recover", "--all", "--json"]
    } else {
        &["preview", "uninstall", "--json"]
    };
    let expected_preview = if recovery {
        "preview-recovery"
    } else {
        "preview"
    };
    let preview = invoke(preview_arguments)?;
    let document = preview.document(expected_preview)?;
    if !preview.success {
        return emit_failure(&document, json, preview.code);
    }
    let approval = validated_preview(&document, expected_preview)?;
    emit_success(
        &document,
        &format!("To {operation} Remap, this will:"),
        json,
    )?;
    if !approval.has_effects {
        return Ok(0);
    }
    confirm_approval(&approval.token, operation)?;
    let commit_arguments = if recovery {
        vec![
            "recover",
            "--all",
            "--approval-token",
            approval.token.as_str(),
            "--json",
        ]
    } else {
        vec![
            "uninstall",
            "--approval-token",
            approval.token.as_str(),
            "--json",
        ]
    };
    let committed = invoke(&commit_arguments)?;
    let committed_document = committed.document(operation)?;
    if !committed.success {
        return emit_failure(&committed_document, json, committed.code);
    }
    emit_success(
        &committed_document,
        &format!("Remap {operation} finished."),
        json,
    )?;
    Ok(0)
}

struct HelperResponse {
    code: u8,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    success: bool,
}

impl HelperResponse {
    /// The helper answers on standard output and reports a failure on
    /// standard error, where sudo reports its own.
    fn document(&self, expected_command: &str) -> Result<Value, Diagnostic> {
        if self.success {
            return decode_envelope(&self.stdout, expected_command);
        }
        // The envelope is one line, and sudo may have warned before it.
        let said = String::from_utf8_lossy(&self.stderr);
        let line = said
            .lines()
            .rfind(|line| !line.trim().is_empty())
            .ok_or_else(|| {
                Diagnostic::native_lifecycle(
                    "the installed Linux helper stopped without saying why",
                )
            })?;
        decode_envelope(line.as_bytes(), expected_command).map_err(|_not_the_helper| {
            Diagnostic::native_lifecycle(format!(
                "the installed Linux helper did not run: {}",
                terminal_text(line)
            ))
        })
    }
}

fn invoke(arguments: &[&str]) -> Result<HelperResponse, Diagnostic> {
    let mut child = ProcessCommand::new(SUDO)
        .arg("--")
        .arg(NATIVE_HELPER)
        .args(arguments)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| lifecycle_error("start the installed Linux helper", &error))?;
    let mut stdout = child.stdout.take().ok_or_else(|| {
        Diagnostic::native_lifecycle("the installed Linux helper has no response channel")
    })?;
    let errors = child.stderr.take().map(|stream| {
        std::thread::spawn(move || {
            let mut said = Vec::new();
            let _read = stream
                .take(MAXIMUM_RESPONSE_BYTES as u64)
                .read_to_end(&mut said);
            said
        })
    });
    let mut response = Vec::new();
    stdout
        .by_ref()
        .take((MAXIMUM_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut response)
        .map_err(|error| lifecycle_error("read the installed Linux helper", &error))?;
    if response.len() > MAXIMUM_RESPONSE_BYTES {
        let _killed = child.kill();
        let _status = child.wait();
        return Err(Diagnostic::native_lifecycle(
            "the installed Linux helper exceeded its 64 KiB response bound",
        ));
    }
    let status = child
        .wait()
        .map_err(|error| lifecycle_error("wait for the installed Linux helper", &error))?;
    let code = status
        .code()
        .and_then(|value| u8::try_from(value).ok())
        .unwrap_or(70);
    let stderr = errors
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    Ok(HelperResponse {
        code,
        stdout: response,
        stderr,
        success: status.success(),
    })
}

fn decode_envelope(bytes: &[u8], expected_command: &str) -> Result<Value, Diagnostic> {
    let document: Value = serde_json::from_slice(bytes).map_err(|_error| {
        Diagnostic::native_lifecycle("the installed Linux helper returned malformed JSON")
    })?;
    let values = document.as_object().ok_or_else(invalid_response)?;
    require_keys(
        values,
        &["schemaVersion", "ok", "command", envelope_payload(values)],
    )?;
    if values.get("schemaVersion") != Some(&Value::from(1))
        || values.get("command").and_then(Value::as_str) != Some(expected_command)
        || values.get("ok").and_then(Value::as_bool).is_none()
    {
        return Err(invalid_response());
    }
    Ok(document)
}

fn envelope_payload(values: &Map<String, Value>) -> &'static str {
    if values.get("ok").and_then(Value::as_bool) == Some(true) {
        "data"
    } else {
        "error"
    }
}

fn require_keys(values: &Map<String, Value>, expected: &[&str]) -> Result<(), Diagnostic> {
    let observed = values.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = expected.iter().copied().collect::<BTreeSet<_>>();
    if observed == expected {
        Ok(())
    } else {
        Err(invalid_response())
    }
}

struct Approval {
    token: String,
    has_effects: bool,
}

fn validated_preview(document: &Value, command: &str) -> Result<Approval, Diagnostic> {
    let data = document
        .get("data")
        .and_then(Value::as_object)
        .ok_or_else(invalid_response)?;
    let token = data
        .get("approvalToken")
        .and_then(Value::as_str)
        .filter(|value| valid_token(value))
        .ok_or_else(invalid_response)?;
    let has_effects = data
        .get("hasEffects")
        .and_then(Value::as_bool)
        .ok_or_else(invalid_response)?;
    let effects = data
        .get("effects")
        .and_then(Value::as_array)
        .ok_or_else(invalid_response)?;
    if effects.len() > 128
        || effects
            .iter()
            .any(|effect| effect.as_str().is_none_or(|value| !safe_text(value, 512)))
        || command == "preview-recovery" && has_effects == effects.is_empty()
    {
        return Err(invalid_response());
    }
    Ok(Approval {
        token: token.to_owned(),
        has_effects,
    })
}

fn confirm_approval(token: &str, operation: &str) -> Result<(), Diagnostic> {
    let interactive = io::stdin().is_terminal();
    let expected = if interactive {
        format!("approve {}", &token[..APPROVAL_PREFIX_BYTES])
    } else {
        token.to_owned()
    };
    let prompt = if interactive {
        format!("Type '{expected}' to approve this {operation}: ")
    } else {
        format!(
            "Approval token: {token}\nNon-interactive approval requires the full 64-character token on standard input: "
        )
    };
    let mut stderr = io::stderr().lock();
    stderr
        .write_all(prompt.as_bytes())
        .and_then(|()| stderr.flush())
        .map_err(|error| lifecycle_error("write the lifecycle approval prompt", &error))?;
    let mut response = String::new();
    io::stdin()
        .lock()
        .take(MAXIMUM_APPROVAL_BYTES)
        .read_to_string(&mut response)
        .map_err(|error| lifecycle_error("read lifecycle approval", &error))?;
    if response.trim_end_matches(['\r', '\n']) != expected {
        return Err(Diagnostic::native_lifecycle(format!(
            "approval was not confirmed; rerun 'remap system {operation}' for a fresh preview"
        )));
    }
    writeln!(stderr, "Approved. Applying the changes shown above.")
        .map_err(|error| lifecycle_error("write the lifecycle approval result", &error))?;
    Ok(())
}

fn emit_success(document: &Value, heading: &str, json: bool) -> Result<(), Diagnostic> {
    if json {
        return write_json(io::stdout().lock(), document);
    }
    let data = document.get("data").ok_or_else(invalid_response)?;
    io::stdout()
        .lock()
        .write_all(render(heading, data)?.as_bytes())
        .map_err(|error| lifecycle_error("write the Linux lifecycle response", &error))
}

/// A status, or the effects of a preview or a finished change, as a person
/// reads them. `--json` carries every field.
fn render(heading: &str, data: &Value) -> Result<String, Diagnostic> {
    if let Some(state) = text(data, "installationState") {
        let status = render_status(state, data);
        return Ok(if heading == STATUS_HEADING {
            status
        } else {
            format!("{heading}\n{status}")
        });
    }
    let mut lines = vec![heading.to_owned()];
    if let Some(generation) = text(data, "generationID") {
        lines.push(format!("  Generation: {}", terminal_text(generation)));
    }
    let effects = data
        .get("effects")
        .and_then(Value::as_array)
        .ok_or_else(invalid_response)?;
    if effects.is_empty() {
        lines.push("  Nothing to change.".to_owned());
    }
    for effect in effects.iter().filter_map(Value::as_str) {
        lines.push(format!("  - {}", terminal_text(effect)));
    }
    let publications = data.get("publications").and_then(Value::as_array);
    for change in publications.into_iter().flatten() {
        if let (Some(action), Some(path)) = (text(change, "action"), text(change, "path")) {
            lines.push(format!(
                "  - {} {}",
                terminal_text(action),
                terminal_text(path)
            ));
        }
    }
    lines.push(String::new());
    Ok(lines.join("\n"))
}

fn render_status(state: &str, data: &Value) -> String {
    let installed = text(data, "activeGenerationID").map_or_else(
        || {
            if state == "absent" {
                "not installed".to_owned()
            } else {
                "partly changed: an install, update or removal did not finish".to_owned()
            }
        },
        |generation| format!("installed ({})", terminal_text(generation)),
    );
    let services = data.get("services").and_then(Value::as_array);
    let running = services
        .into_iter()
        .flatten()
        .filter(|service| text(service, "state") == Some("active"));
    let hint = text(data, "hint");
    let recovery = data.get("recoveryRequired").and_then(Value::as_bool) != Some(false);
    // On an active installation the helper has something to say only while
    // Remap DNS has stepped aside, so that is never a plain "active".
    let dns = match (state, hint) {
        ("active", None) => "active",
        ("active", Some(_)) => "on, but this computer is using ordinary DNS",
        ("absent", _) => "not active",
        _ => "not confirmed until recovery is done",
    };
    let mut lines = vec![
        format!("Remap is {installed}."),
        format!(
            "Services: {} of {} running",
            running.count(),
            services.map_or(0, Vec::len)
        ),
        format!("DNS: {dns}"),
    ];
    if let (Some(name), Some(manager)) = (text(data, "interfaceName"), text(data, "backend")) {
        lines.push(format!(
            "Network: {} ({})",
            terminal_text(name),
            match manager {
                "systemd_networkd" => "systemd-networkd",
                "network_manager" => "NetworkManager",
                _ => "systemd-resolved",
            }
        ));
    }
    lines.push(format!(
        "Recovery needed: {}",
        if recovery { "yes" } else { "no" }
    ));
    if let Some(hint) = hint {
        lines.push(format!("Note: {}", terminal_text(hint)));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn text<'value>(data: &'value Value, key: &str) -> Option<&'value str> {
    data.get(key).and_then(Value::as_str)
}

fn emit_failure(document: &Value, json: bool, code: u8) -> Result<u8, Diagnostic> {
    if json {
        write_json(io::stdout().lock(), document)?;
    } else {
        let error = document.get("error").ok_or_else(invalid_response)?;
        let message = text(error, "message").ok_or_else(invalid_response)?;
        let next = text(error, "hint").map_or_else(String::new, |hint| {
            format!("\nNext: {}", terminal_text(hint))
        });
        writeln!(
            io::stderr().lock(),
            "Remap could not finish: {}{next}",
            terminal_text(message)
        )
        .map_err(|write_error| {
            lifecycle_error("write the Linux lifecycle failure", &write_error)
        })?;
    }
    Ok(code)
}

fn write_json(mut output: impl Write, document: &Value) -> Result<(), Diagnostic> {
    serde_json::to_writer(&mut output, document).map_err(|_error| invalid_response())?;
    writeln!(output).map_err(|error| lifecycle_error("write the Linux lifecycle JSON", &error))
}

fn valid_token(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn safe_text(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value.chars().all(|character| !character.is_control())
}

fn invalid_response() -> Diagnostic {
    Diagnostic::native_lifecycle(
        "the installed Linux helper returned an invalid lifecycle envelope",
    )
}

fn lifecycle_error(operation: &str, error: &io::Error) -> Diagnostic {
    Diagnostic::native_lifecycle(format!("could not {operation}: {error}"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        HelperResponse, STATUS_HEADING, decode_envelope, render, valid_token, validated_preview,
    };

    #[test]
    fn a_status_reads_as_plain_lines() {
        let mut data = json!({
            "activeGenerationID": "bc0fea38-728a-8f70-b798-6f8e323fc34c",
            "backend": "network_manager",
            "hint": null,
            "installationState": "active",
            "interfaceName": "enp2s0",
            "recoveryRequired": false,
            "services": [
                {"state": "active", "unit": "remapd.service"},
                {"state": "inactive", "unit": "remapd-http.socket"},
            ],
        });
        assert_eq!(
            render("Remap status", &data).ok().as_deref(),
            Some(concat!(
                "Remap is installed (bc0fea38-728a-8f70-b798-6f8e323fc34c).\n",
                "Services: 1 of 2 running\n",
                "DNS: active\n",
                "Network: enp2s0 (NetworkManager)\n",
                "Recovery needed: no\n",
            ))
        );
        data["hint"] = json!("ordinary DNS is in effect\u{1b}[2J");
        let held = render("Remap status", &data).unwrap_or_default();
        assert!(held.contains("DNS: on, but this computer is using ordinary DNS\n"));
        assert!(held.contains("\nNote: ordinary DNS is in effect"));
        assert!(!held.contains('\u{1b}'));

        let absent = json!({
            "activeGenerationID": null, "installationState": "absent",
            "recoveryRequired": false, "services": [], "hint": null,
        });
        let absent = render("Remap status", &absent).unwrap_or_default();
        assert!(absent.starts_with("Remap is not installed.\n"));
        assert!(absent.contains("DNS: not active\n"));
    }

    #[test]
    fn an_unfinished_change_and_a_finished_one_say_so() {
        let mut data = json!({
            "activeGenerationID": null, "installationState": "recovery_required",
            "recoveryRequired": true, "services": [], "hint": null,
        });
        let unfinished = render(STATUS_HEADING, &data).unwrap_or_default();
        assert!(unfinished.starts_with("Remap is partly changed:"));
        data["installationState"] = json!("absent");
        let finished = render("Remap uninstall finished.", &data).unwrap_or_default();
        assert!(finished.starts_with("Remap uninstall finished.\nRemap is not installed.\n"));
    }

    #[test]
    fn a_failure_is_read_from_where_the_helper_reports_it() {
        let failed = |stderr: &str| HelperResponse {
            code: 1,
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
            success: false,
        };
        let envelope = r#"{"schemaVersion":1,"ok":false,"command":"status","error":{"code":"x","message":"m","hint":"h"}}"#;
        for warning in ["", "sudo: unable to resolve host lab\n"] {
            let document = failed(&format!("{warning}{envelope}\n")).document("status");
            assert_eq!(document.unwrap_or_default()["error"]["message"], "m");
        }
        let refused = failed("\nsudo: a password is required\u{1b}[2J\n").document("status");
        let message = refused
            .err()
            .map(|error| format!("{error:?}"))
            .unwrap_or_default();
        assert!(
            message.contains("sudo: a password is required"),
            "{message}"
        );
        // The escape character is spelled out, never passed to the terminal.
        assert!(message.contains(r"required\\u{001B}[2J"), "{message}");
    }

    #[test]
    fn a_preview_lists_every_effect_and_path() {
        let data = json!({
            "effects": ["restore exact resolver state"],
            "publications": [{"action": "remove", "path": "/usr/bin/remap"}],
        });
        assert_eq!(
            render("To uninstall Remap, this will:", &data)
                .ok()
                .as_deref(),
            Some(concat!(
                "To uninstall Remap, this will:\n",
                "  - restore exact resolver state\n",
                "  - remove /usr/bin/remap\n",
            ))
        );
        assert!(render("x", &json!({})).is_err());
    }

    #[test]
    fn preview_requires_a_bounded_state_bound_token_and_safe_effects() {
        let token = "a".repeat(64);
        let document = json!({
            "schemaVersion": 1,
            "ok": true,
            "command": "preview-recovery",
            "data": {
                "approvalToken": token,
                "hasEffects": true,
                "effects": ["restore exact resolver state"]
            }
        });
        let encoded = serde_json::to_vec(&document).unwrap_or_default();
        let decoded = decode_envelope(&encoded, "preview-recovery");
        assert!(decoded.is_ok());
        assert!(validated_preview(&document, "preview-recovery").is_ok());
        assert!(valid_token(&"f".repeat(64)));
        assert!(!valid_token(&"F".repeat(64)));
    }

    #[test]
    fn lifecycle_envelope_rejects_extra_or_mismatched_fields() {
        let extra = br#"{"schemaVersion":1,"ok":true,"command":"status","data":{},"extra":true}"#;
        assert!(decode_envelope(extra, "status").is_err());
        let mismatch = br#"{"schemaVersion":1,"ok":true,"command":"recover","data":{}}"#;
        assert!(decode_envelope(mismatch, "status").is_err());
    }
}
