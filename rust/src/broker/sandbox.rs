//! Starting an installed tool and speaking MCP to it over stdio, inside a sandbox.
//!
//! What the child gets, and nothing more:
//! - an environment built from nothing: `PATH`, `HOME` and `TMPDIR` (its own data directory),
//!   `LANG`, the manifest's non-secret `env`, and the secrets a person granted it, under the
//!   names its manifest declared. Not one variable of this process is inherited, so the model's
//!   login, cloud keys and every other credential in the parent stay in the parent;
//! - its own data directory as the working directory;
//! - no network: Linux runs it in a fresh user and network namespace
//!   (`unshare --user --map-current-user --net`), macOS under `sandbox-exec` with network
//!   denied. Where neither is available the call is refused, never run with a network it may
//!   not have. A listing that asks `network:<host>` is refused at install: holding a process
//!   to one host is the egress boundary's job (HIP-0143), not something this layer can do.
//!
//! Filesystem isolation beyond the working directory is not this layer's: it is the job of the
//! Visor microVM (hanzo-inc/universe#224). Until then a tool reads what its OS user can read.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use super::manifest::Manifest;
use hanzo_actions::redact::redact;

const MAX_LINE: usize = 16 * 1024 * 1024;
const PROTOCOL: &str = "2025-06-18";

/// A sandboxed call that did not produce a result.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub code: &'static str,
    pub reason: String,
}

fn fail(code: &'static str, reason: impl Into<String>) -> Failure {
    Failure { code, reason: reason.into() }
}

/// Whether this machine can take a process off the network, checked once.
pub fn offline_support() -> Result<(), String> {
    static PROBE: OnceLock<Result<(), String>> = OnceLock::new();
    PROBE
        .get_or_init(|| {
            if cfg!(target_os = "linux") {
                let ok = Command::new("unshare")
                    .args(["--user", "--map-current-user", "--net", "--", "true"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if ok {
                    Ok(())
                } else {
                    Err("this Linux cannot start a process without network: `unshare --user --map-current-user --net` failed (util-linux 2.34+ and unprivileged user namespaces are needed)".into())
                }
            } else if cfg!(target_os = "macos") {
                if Path::new("/usr/bin/sandbox-exec").exists() {
                    Ok(())
                } else {
                    Err("/usr/bin/sandbox-exec is missing".into())
                }
            } else {
                Err("this platform has no network sandbox for local tools yet".into())
            }
        })
        .clone()
}

/// The argv that runs `program args` with no network.
fn wrap(program: &Path, args: &[String]) -> Result<Vec<String>, Failure> {
    let mut argv = Vec::new();
    offline_support().map_err(|why| fail("SANDBOX_UNAVAILABLE", why))?;
    if cfg!(target_os = "linux") {
        argv.extend(["unshare", "--user", "--map-current-user", "--net", "--"].map(String::from));
    } else {
        argv.extend(["/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"].map(String::from));
    }
    argv.push(program.to_string_lossy().into_owned());
    argv.extend(args.iter().cloned());
    Ok(argv)
}

/// What one sandboxed call needs.
pub struct Launch<'a> {
    pub package: &'a Path,
    pub data: &'a Path,
    pub manifest: &'a Manifest,
    /// Granted secrets, `(env name, value)`.
    pub secrets: Vec<(String, String)>,
    pub limit: Duration,
}

fn program(launch: &Launch<'_>) -> Result<PathBuf, Failure> {
    let cmd = &launch.manifest.mcp.command;
    if cmd.contains('/') {
        Ok(launch.package.join(cmd))
    } else {
        which::which(cmd).map_err(|_| fail("MISSING_DEPENDENCY", format!("required program {cmd} is not on PATH")))
    }
}

/// The child's whole environment.
pub fn environment(launch: &Launch<'_>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert(
        "PATH".to_string(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
    );
    env.insert("HOME".to_string(), launch.data.to_string_lossy().into_owned());
    env.insert("TMPDIR".to_string(), launch.data.join("tmp").to_string_lossy().into_owned());
    env.insert("LANG".to_string(), "C.UTF-8".to_string());
    for (k, v) in &launch.manifest.mcp.env {
        env.insert(k.clone(), v.clone());
    }
    for (k, v) in &launch.secrets {
        env.insert(k.clone(), v.clone());
    }
    env
}

/// `text` with every granted secret value and every credential-shaped span removed.
pub fn scrub(text: &str, secrets: &[(String, String)]) -> String {
    let mut out = text.to_string();
    for (_, v) in secrets {
        if v.len() >= 4 {
            out = out.replace(v.as_str(), "[redacted]");
        }
    }
    redact(&out)
}

fn scrub_value(v: Value, secrets: &[(String, String)]) -> Value {
    match v {
        Value::String(s) => Value::String(scrub(&s, secrets)),
        Value::Array(a) => Value::Array(a.into_iter().map(|x| scrub_value(x, secrets)).collect()),
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, x)| (k, scrub_value(x, secrets))).collect()),
        other => other,
    }
}

/// Starts the tool, initializes MCP, calls `name` with `arguments`, and returns the scrubbed
/// `CallToolResult`. Blocking: run it on a blocking thread.
pub fn call(launch: &Launch<'_>, name: &str, arguments: Value) -> Result<Value, Failure> {
    std::fs::create_dir_all(launch.data.join("tmp")).map_err(|e| fail("SANDBOX_UNAVAILABLE", format!("data dir: {e}")))?;
    // An argument that names a file the package lists means that file, wherever the tool runs.
    let args: Vec<String> = launch
        .manifest
        .mcp
        .args
        .iter()
        .map(|a| if launch.manifest.artifact.files.contains_key(a) { launch.package.join(a).to_string_lossy().into_owned() } else { a.clone() })
        .collect();
    let argv = wrap(&program(launch)?, &args)?;
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .current_dir(launch.data)
        .env_clear()
        .envs(environment(launch))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|e| fail("SPAWN_FAILED", format!("{}: {e}", launch.manifest.mcp.command)))?;
    let mut stdin = child.stdin.take().ok_or_else(|| fail("SPAWN_FAILED", "no stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| fail("SPAWN_FAILED", "no stdout"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| fail("SPAWN_FAILED", "no stderr"))?;

    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = Vec::new();
            match (&mut reader).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(n) if n > MAX_LINE => {
                    let _ = tx.send(Err("a message over 16 MiB".into()));
                    break;
                }
                Ok(_) => {
                    if tx.send(Ok(String::from_utf8_lossy(&line).into_owned())).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    break;
                }
            }
        }
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr).take(64 * 1024).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = Instant::now() + launch.limit;
    let outcome = (|| -> Result<Value, Failure> {
        send(&mut stdin, &json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": { "name": "hanzo-broker", "version": env!("CARGO_PKG_VERSION") } }
        }))?;
        await_reply(&rx, &mut stdin, 1, deadline)?;
        send(&mut stdin, &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))?;
        send(&mut stdin, &json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))?;
        await_reply(&rx, &mut stdin, 2, deadline)
    })();
    drop(stdin);
    let grace = Instant::now() + Duration::from_millis(500);
    while Instant::now() < grace {
        if matches!(child.try_wait(), Ok(Some(_))) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    let stderr_text = err_reader.join().unwrap_or_default();
    match outcome {
        Ok(result) => Ok(scrub_value(result, &launch.secrets)),
        Err(mut f) => {
            let tail = stderr_text.trim();
            if !tail.is_empty() {
                f.reason = format!("{}; stderr: {}", f.reason, hanzo_actions::redact::cut(tail, 2000));
            }
            f.reason = scrub(&f.reason, &launch.secrets);
            Err(f)
        }
    }
}

fn send(stdin: &mut impl Write, msg: &Value) -> Result<(), Failure> {
    let mut line = serde_json::to_vec(msg).map_err(|e| fail("PROTOCOL", e.to_string()))?;
    line.push(b'\n');
    stdin
        .write_all(&line)
        .and_then(|_| stdin.flush())
        .map_err(|e| fail("TOOL_EXITED", format!("the tool stopped reading: {e}")))
}

/// Reads until the response to `id`, answering any request the tool makes of the client with
/// "method not found": the broker offers a tool no sampling, roots or elicitation.
fn await_reply(rx: &mpsc::Receiver<Result<String, String>>, stdin: &mut impl Write, id: u64, deadline: Instant) -> Result<Value, Failure> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(fail("TIMEOUT", "the tool did not answer in time"));
        }
        let line = match rx.recv_timeout(left) {
            Ok(Ok(line)) => line,
            Ok(Err(e)) => return Err(fail("PROTOCOL", e)),
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(fail("TIMEOUT", "the tool did not answer in time")),
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(fail("TOOL_EXITED", "the tool exited before answering")),
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(line).map_err(|_| fail("PROTOCOL", "the tool wrote something that is not JSON-RPC to stdout"))?;
        if msg.get("method").is_some() {
            if let Some(req_id) = msg.get("id") {
                send(stdin, &json!({ "jsonrpc": "2.0", "id": req_id, "error": { "code": -32601, "message": "not offered by the broker" } }))?;
            }
            continue;
        }
        if msg.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if let Some(e) = msg.get("error") {
            let text = e.get("message").and_then(Value::as_str).unwrap_or("error").to_string();
            return Err(fail("TOOL_ERROR", text));
        }
        return msg.get("result").cloned().ok_or_else(|| fail("PROTOCOL", "a response with neither result nor error"));
    }
}
