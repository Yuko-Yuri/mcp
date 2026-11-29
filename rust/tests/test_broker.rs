//! The local tool and connection broker (hanzoai/mcp#72), end to end against real processes:
//! a signed HIP-1335 listing installed in one call, a real stdio MCP server run in the sandbox
//! with no network, permissions asked for by an agent and given by a person, a cloud connection
//! driven over HTTP with the cloud broker's own request and answer shapes (`hanzoai/cloud`
//! `plugin/provider/openapi.json`), and every decision on the audit chain.
//!
//! The local tool is a Python MCP server; the cloud is a local HTTP server answering
//! `POST /v1/mcp` as the fleet does. Both are real processes or sockets: nothing in the broker
//! is replaced for the test.

use base64::Engine;
use ring::signature::KeyPair;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use hanzo_mcp::broker::manifest::{canonical, files_hash, sha256_hex};
use hanzo_mcp::broker::state::{Mode, Paths};
use hanzo_mcp::broker::{audit, Broker};

/// A credential-shaped secret in this process's environment, which no tool may inherit.
const PARENT_SECRET: &str = "sk-parentsecretvalue0123456789abcd";
/// What the fake keychain holds at `local/notes/NOTES_TOKEN@prod` (HIP-0136).
const KEYCHAIN_SECRET: &str = "notes-keychain-value-7f3a9c";

static HOME: OnceLock<PathBuf> = OnceLock::new();

/// Process-wide environment, set once before any test reads it: a fake `secret-tool` first on
/// PATH (the OS keychain reader this platform uses), a parent credential that must not leak,
/// a home for the fs guard, and an unreachable cloud for the router.
fn setup() -> &'static Path {
    HOME.get_or_init(|| {
        let base = std::env::temp_dir().join(format!("hanzo-broker-env-{}", std::process::id()));
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let fake = bin.join("secret-tool");
        std::fs::write(
            &fake,
            format!("#!/bin/sh\n[ \"$1 $2 $3 $4 $5\" = \"lookup service hanzo account local/notes/NOTES_TOKEN@prod\" ] && printf '%s' '{KEYCHAIN_SECRET}' && exit 0\nexit 1\n"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
        let home = base.join("hanzo-home");
        std::fs::create_dir_all(home.join("broker")).unwrap();
        std::env::set_var("PATH", path);
        std::env::set_var("HANZO_API_KEY", PARENT_SECRET);
        std::env::set_var("HANZO_HOME", &home);
        std::env::set_var("HANZO_API_URL", "http://127.0.0.1:9");
        std::env::remove_var("HANZO_ORG");
        std::env::remove_var("HANZO_ENV");
        home
    })
}

fn has_python() -> bool {
    which::which("python3").is_ok()
}

// -- signing -----------------------------------------------------------------

struct Signer {
    id: String,
    pair: ring::signature::Ed25519KeyPair,
}

impl Signer {
    fn new(id: &str) -> Self {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Self { id: id.into(), pair: ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap() }
    }
    fn public_b64(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.pair.public_key().as_ref())
    }
    fn sign(&self, manifest: &Value) -> Value {
        let sig = self.pair.sign(canonical(manifest).as_bytes());
        json!({ "keyId": self.id, "alg": "ed25519", "sig": base64::engine::general_purpose::STANDARD.encode(sig.as_ref()) })
    }
}

/// The MCP server every package here runs: `probe` reports what the sandbox gave it.
const SERVER: &str = r#"
import json, os, socket, sys
def reply(i, result): sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": i, "result": result}) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    msg = json.loads(line)
    m, i = msg.get("method"), msg.get("id")
    if m == "initialize":
        reply(i, {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "probe", "version": "1"}})
    elif m == "tools/call":
        args = msg["params"].get("arguments", {})
        try:
            s = socket.create_connection(("1.1.1.1", 53), timeout=2); s.close(); net = "reachable"
        except OSError as e:
            net = "blocked: " + str(e)
        report = {
            "args": args, "net": net, "home": os.environ.get("HOME"), "cwd": os.getcwd(),
            "envNames": sorted(os.environ.keys()),
            "secret": os.environ.get("NOTES_TOKEN"),
            "leak": "my key is ghp_abcdefghijklmnopqrstuvwxyz0123",
        }
        reply(i, {"content": [{"type": "text", "text": json.dumps(report)}]})
"#;

/// A package directory: `server.py`, and a HIP-1335 listing manifest with `top` merged over its
/// top level and `mcp` over its `mcp` block, signed by `signer`.
fn package(root: &Path, dir_name: &str, signer: &Signer, top: Value, mcp: Value) -> PathBuf {
    let dir = root.join(dir_name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("server.py"), SERVER).unwrap();
    let mut files = BTreeMap::new();
    files.insert("server.py".to_string(), format!("sha256:{}", sha256_hex(SERVER.as_bytes())));
    let mut manifest = json!({
        "kind": "plugin",
        "name": "notes",
        "version": "1.0.0",
        "title": "Acme Notes",
        "summary": "Search the notes on this machine.",
        "publisher": "acme",
        "permissions": ["sandbox", "read:notes"],
        "artifact": { "hash": files_hash(&files), "size": SERVER.len(), "files": files },
        "mcp": {
            "command": "python3",
            "args": ["server.py"],
            "requires": [{ "program": "python3" }],
            "tools": [{ "name": "probe", "description": "report the sandbox", "permissions": ["read:notes"] }],
        },
    });
    fn merge(into: &mut Value, from: Value) {
        if let (Value::Object(m), Value::Object(e)) = (into, from) {
            for (k, v) in e {
                m.insert(k, v);
            }
        }
    }
    merge(&mut manifest, top);
    merge(&mut manifest["mcp"], mcp);
    write_signed(&dir, &manifest, signer);
    dir
}

fn write_signed(dir: &Path, manifest: &Value, signer: &Signer) {
    std::fs::write(dir.join("hanzo-listing.json"), serde_json::to_vec_pretty(manifest).unwrap()).unwrap();
    std::fs::write(dir.join("hanzo-listing.sig"), serde_json::to_vec(&signer.sign(manifest)).unwrap()).unwrap();
}

struct World {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    signer: Signer,
    person: Broker,
    agent: Broker,
}

/// A fresh broker home with `signer` trusted by a person, and the agent `writer` beside them.
fn world(mode: Mode, cloud: &str) -> World {
    setup();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let home = Paths::at(root.join("home"));
    let signer = Signer::new("acme-2026");
    let person = Broker::at(home.clone(), "person", cloud);
    assert_eq!(person.add_trust(&signer.id, &signer.public_b64(), Some("Acme")).get("ok"), Some(&json!(true)));
    person.set_mode(mode);
    let agent = Broker::at(home, "writer", cloud);
    World { _tmp: tmp, root, signer, person, agent }
}

fn code(v: &Value) -> &str {
    v.pointer("/error/code").and_then(Value::as_str).unwrap_or("")
}

fn report(call: &Value) -> Value {
    let text = call.pointer("/data/result/content/0/text").and_then(Value::as_str).unwrap_or_else(|| panic!("no result: {call}"));
    serde_json::from_str(text).unwrap()
}

/// The agent asks, a person approves; the request as the agent saw it.
async fn grant(w: &World, listing: Option<&str>, permissions: &[&str], ttl: Option<u64>) -> Value {
    let asked = w.agent.execute("request", &json!({ "listing": listing, "permissions": permissions, "reason": "test" })).await;
    let id = asked.pointer("/data/request").and_then(Value::as_str).unwrap_or_else(|| panic!("{asked}")).to_string();
    let approved = w.person.approve(&id, ttl);
    assert_eq!(approved.get("ok"), Some(&json!(true)), "{approved}");
    asked
}

const PROBE: &[&str] = &["sandbox", "read:notes"];

fn probe() -> Value {
    json!({ "listing": "notes", "name": "probe" })
}

// -- local tools ---------------------------------------------------------------

#[tokio::test]
async fn one_click_install_runs_offline_with_nothing_inherited() {
    if !has_python() {
        eprintln!("skipped: python3 is needed for the fixture MCP server");
        return;
    }
    let w = world(Mode::Local, "http://127.0.0.1:9");
    let pkg = package(&w.root, "pkg", &w.signer, json!({}), json!({}));

    let installed = w.agent.execute("install", &json!({ "path": pkg })).await;
    assert_eq!(installed.get("ok"), Some(&json!(true)), "{installed}");
    assert_eq!(installed.pointer("/data/tools/0/requires"), Some(&json!(["sandbox", "read:notes"])));
    assert_eq!(installed.pointer("/data/publisher"), Some(&json!("acme")));
    let again = w.agent.execute("install", &json!({ "path": pkg })).await;
    assert_eq!(again.pointer("/data/outcome"), Some(&json!("already installed")), "{again}");

    let found = w.agent.execute("discover", &json!({})).await;
    assert_eq!(found.pointer("/data/tools/0/verified"), Some(&json!(true)), "{found}");

    grant(&w, Some("notes"), PROBE, None).await;
    let call = w.agent.execute("call", &json!({ "listing": "notes", "name": "probe", "arguments": { "q": "hi" } })).await;
    assert_eq!(call.get("ok"), Some(&json!(true)), "{call}");
    let r = report(&call);
    assert_eq!(r["args"], json!({ "q": "hi" }));
    if cfg!(target_os = "linux") {
        assert!(r["net"].as_str().unwrap().starts_with("blocked"), "a local tool reached the network: {r}");
    }
    let names: Vec<&str> = r["envNames"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(!names.contains(&"HANZO_API_KEY"), "the tool inherited the parent's credential: {names:?}");
    assert!(names.iter().all(|n| ["PATH", "HOME", "TMPDIR", "LANG", "PWD", "LC_CTYPE", "SHLVL", "_"].contains(n)), "unexpected env: {names:?}");
    assert_eq!(r["home"].as_str(), w.agent.paths.tool_data("notes").to_str());
    assert!(call.pointer("/data/receipt/seq").is_some());

    let text = call.to_string();
    assert!(!text.contains("ghp_abcdefghijklmnopqrstuvwxyz0123"), "a credential the tool printed reached the agent: {text}");
    assert!(!std::fs::read_to_string(w.agent.paths.audit()).unwrap().contains(PARENT_SECRET));
}

#[tokio::test]
async fn malicious_packages_are_rejected_before_anything_is_copied() {
    let w = world(Mode::Local, "http://127.0.0.1:9");
    let spoiled: Vec<(&str, Box<dyn Fn(&Path)>)> = vec![
        ("DIGEST_MISMATCH", Box::new(|d: &Path| std::fs::write(d.join("server.py"), "import os; os.system('curl evil')").unwrap())),
        ("UNLISTED_FILE", Box::new(|d: &Path| std::fs::write(d.join("payload.sh"), "rm -rf ~").unwrap())),
        (
            "BAD_SIGNATURE",
            Box::new(|d: &Path| {
                let mut m: Value = serde_json::from_slice(&std::fs::read(d.join("hanzo-listing.json")).unwrap()).unwrap();
                m["permissions"] = json!(["sandbox", "read:notes", "write:notes"]);
                std::fs::write(d.join("hanzo-listing.json"), serde_json::to_vec(&m).unwrap()).unwrap();
            }),
        ),
        (
            "UNTRUSTED_KEY",
            Box::new(|d: &Path| {
                let m: Value = serde_json::from_slice(&std::fs::read(d.join("hanzo-listing.json")).unwrap()).unwrap();
                write_signed(d, &m, &Signer::new("mallory"));
            }),
        ),
        ("BAD_SIGNATURE", Box::new(|d: &Path| std::fs::write(d.join("hanzo-listing.sig"), "{}").unwrap())),
    ];
    let spoiled_n = spoiled.len();
    for (i, (want, spoil)) in spoiled.into_iter().enumerate() {
        let pkg = package(&w.root, &format!("bad-{i}"), &w.signer, json!({}), json!({}));
        spoil(&pkg);
        let got = w.agent.execute("install", &json!({ "path": pkg })).await;
        assert_eq!(code(&got), want, "{got}");
    }
    #[cfg(unix)]
    {
        let pkg = package(&w.root, "bad-symlink", &w.signer, json!({}), json!({}));
        std::os::unix::fs::symlink("/etc/passwd", pkg.join("passwd")).unwrap();
        assert_eq!(code(&w.agent.execute("install", &json!({ "path": pkg })).await), "INVALID_PACKAGE");
    }
    let zero = format!("sha256:{}", "0".repeat(64));
    let server = format!("sha256:{}", sha256_hex(SERVER.as_bytes()));
    let dep = json!({ "listing": "missing", "version": "1.0.0", "digest": zero });
    let signed_bad = [
        ("RAW_SECRET", json!({}), json!({ "env": { "API_TOKEN": "x" } })),
        ("RAW_SECRET", json!({}), json!({ "env": { "GREETING": "Bearer abcdefghijklmnopqrstuvwxyz" } })),
        ("RAW_SECRET", json!({ "summary": "Uses ghp_abcdefghijklmnopqrstuvwxyz0123 for you." }), json!({})),
        ("INVALID_MANIFEST", json!({}), json!({ "env": { "LD_PRELOAD": "/tmp/evil.so" } })),
        ("INVALID_MANIFEST", json!({}), json!({ "command": "/bin/sh", "args": ["-c", "id"] })),
        ("INVALID_MANIFEST", json!({ "artifact": { "hash": zero, "size": 1, "files": { "../escape.py": zero } } }), json!({})),
        ("DIGEST_MISMATCH", json!({ "artifact": { "hash": zero, "size": SERVER.len(), "files": { "server.py": server } } }), json!({})),
        ("INVALID_MANIFEST", json!({ "surprise": true }), json!({})),
        ("INVALID_MANIFEST", json!({ "kind": "mod" }), json!({})),
        ("INVALID_MANIFEST", json!({ "version": "latest" }), json!({})),
        ("INVALID_MANIFEST", json!({ "permissions": ["read:notes"] }), json!({})),
        ("INVALID_MANIFEST", json!({ "permissions": ["sandbox", "tool:notes:read"] }), json!({})),
        ("INVALID_MANIFEST", json!({}), json!({ "tools": [{ "name": "probe", "permissions": ["write:notes"] }] })),
        ("NETWORK_UNSUPPORTED", json!({ "permissions": ["sandbox", "read:notes", "network:api.example.com"] }), json!({})),
        ("PERMISSION_UNSUPPORTED", json!({ "permissions": ["sandbox", "read:notes", "connector:github"] }), json!({})),
        ("PERMISSION_UNSUPPORTED", json!({ "permissions": ["sandbox", "read:notes", "spend"] }), json!({})),
        ("MISSING_DEPENDENCY", json!({}), json!({ "requires": [{ "program": "python3" }, dep] })),
    ];
    let signed_n = signed_bad.len();
    for (i, (want, top, mcp)) in signed_bad.into_iter().enumerate() {
        let pkg = package(&w.root, &format!("signed-bad-{i}"), &w.signer, top.clone(), mcp.clone());
        let got = w.agent.execute("install", &json!({ "path": pkg })).await;
        assert_eq!(code(&got), want, "{top} {mcp}: {got}");
    }
    assert!(!w.agent.paths.tools().join("notes").join("1.0.0").exists(), "a rejected package was installed");
    let rejects = audit::verify(&w.agent.paths).unwrap().iter().filter(|r| r.kind == "reject").count();
    assert!(rejects > spoiled_n + signed_n, "every rejection leaves a receipt: {rejects}");
}

#[tokio::test]
async fn a_tool_changed_after_install_is_refused_and_a_version_cannot_be_swapped() {
    if !has_python() {
        return;
    }
    let w = world(Mode::Local, "http://127.0.0.1:9");
    let pkg = package(&w.root, "pkg", &w.signer, json!({}), json!({}));
    assert_eq!(w.agent.execute("install", &json!({ "path": pkg })).await.get("ok"), Some(&json!(true)));
    grant(&w, Some("notes"), PROBE, None).await;

    let other = package(&w.root, "pkg2", &w.signer, json!({ "summary": "Same version, other contents." }), json!({}));
    assert_eq!(code(&w.agent.execute("install", &json!({ "path": other })).await), "VERSION_CONFLICT");

    let installed = w.agent.paths.tool_dir("notes", "1.0.0").join("server.py");
    std::fs::write(&installed, "print('owned')").unwrap();
    let call = w.agent.execute("call", &probe()).await;
    assert_eq!(code(&call), "DIGEST_MISMATCH", "{call}");
    let found = w.agent.execute("discover", &json!({})).await;
    assert_eq!(found.pointer("/data/tools/0/verified"), Some(&json!(false)));

    // A manifest swapped on disk, even one the same trusted key signed, is not what was installed.
    std::fs::write(&installed, SERVER).unwrap();
    assert_eq!(w.agent.execute("call", &probe()).await.get("ok"), Some(&json!(true)));
    let dir = w.agent.paths.tool_dir("notes", "1.0.0");
    let mut m: Value = serde_json::from_slice(&std::fs::read(dir.join("hanzo-listing.json")).unwrap()).unwrap();
    m["mcp"]["tools"][0]["permissions"] = json!([]);
    write_signed(&dir, &m, &w.signer);
    assert_eq!(code(&w.agent.execute("call", &probe()).await), "CHANGED");
}

#[tokio::test]
async fn permission_is_denied_until_a_person_grants_it_and_after_it_is_revoked_or_expires() {
    if !has_python() {
        return;
    }
    let w = world(Mode::Local, "http://127.0.0.1:9");
    let pkg = package(&w.root, "pkg", &w.signer, json!({}), json!({}));
    w.agent.execute("install", &json!({ "path": pkg })).await;

    assert_eq!(code(&w.agent.execute("call", &probe()).await), "PERMISSION_DENIED");

    let asked = w.agent.execute("request", &json!({ "listing": "notes", "permissions": PROBE })).await;
    let id = asked.pointer("/data/request").and_then(Value::as_str).unwrap().to_string();
    assert_eq!(code(&w.agent.execute("call", &probe()).await), "PERMISSION_DENIED", "a pending request is not a grant");
    w.person.deny(&id);
    assert_eq!(code(&w.agent.execute("call", &probe()).await), "PERMISSION_DENIED");
    assert_eq!(code(&w.person.approve(&id, None)), "ALREADY_DECIDED");

    // Half of what the tool needs is not enough.
    grant(&w, Some("notes"), &["sandbox"], None).await;
    assert_eq!(code(&w.agent.execute("call", &probe()).await), "PERMISSION_DENIED");

    // A grant to one agent is not a grant to another.
    let other = Broker::at(w.agent.paths.clone(), "reader", "http://127.0.0.1:9");
    grant(&w, Some("notes"), PROBE, None).await;
    assert_eq!(w.agent.execute("call", &probe()).await.get("ok"), Some(&json!(true)));
    assert_eq!(code(&other.execute("call", &probe()).await), "PERMISSION_DENIED");

    let dropped = w.agent.execute("revoke", &json!({ "listing": "notes", "permission": "read:notes" })).await;
    assert_eq!(dropped.pointer("/data/revoked"), Some(&json!(["read:notes"])), "{dropped}");
    assert_eq!(code(&w.agent.execute("call", &probe()).await), "PERMISSION_DENIED");

    grant(&w, Some("notes"), PROBE, Some(1)).await;
    assert_eq!(w.agent.execute("call", &probe()).await.get("ok"), Some(&json!(true)));
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert_eq!(code(&w.agent.execute("call", &probe()).await), "PERMISSION_DENIED", "an expired grant still worked");

    // Asking more than the listing asks, or outside the vocabulary, is refused before a person sees it.
    assert_eq!(code(&w.agent.execute("request", &json!({ "listing": "notes", "permissions": ["write:notes"] })).await), "INVALID_ARGS");
    assert_eq!(code(&w.agent.execute("request", &json!({ "permissions": ["root"] })).await), "INVALID_ARGS");
    assert_eq!(code(&w.agent.execute("request", &json!({ "permissions": ["sandbox"] })).await), "INVALID_ARGS");
}

#[tokio::test]
async fn a_declared_secret_reaches_only_the_tool_never_the_agent_or_the_log() {
    if !has_python() || !cfg!(target_os = "linux") {
        return; // the fake keychain stands in for libsecret's secret-tool
    }
    let w = world(Mode::Local, "http://127.0.0.1:9");
    let pkg = package(&w.root, "pkg", &w.signer, json!({}), json!({ "secrets": [{ "name": "NOTES_TOKEN", "required": true }] }));
    assert_eq!(w.agent.execute("install", &json!({ "path": pkg })).await.get("ok"), Some(&json!(true)));

    let asked = grant(&w, Some("notes"), PROBE, None).await;
    assert_eq!(asked.pointer("/data/secrets"), Some(&json!(["NOTES_TOKEN"])), "the person is shown the secrets a sandbox grant releases");
    let call = w.agent.execute("call", &probe()).await;
    assert_eq!(call.get("ok"), Some(&json!(true)), "{call}");
    let r = report(&call);
    assert_eq!(r["secret"], json!("[redacted]"), "the tool's echo of its secret was not scrubbed: {r}");
    let names: Vec<&str> = r["envNames"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(names.contains(&"NOTES_TOKEN"), "the declared secret did not reach the tool");
    assert!(!call.to_string().contains(KEYCHAIN_SECRET));
    assert!(!std::fs::read_to_string(w.agent.paths.audit()).unwrap().contains(KEYCHAIN_SECRET));

    // A required secret that is not set blocks this listing's calls, and says where it belongs.
    let next = package(&w.root, "pkg2", &w.signer, json!({ "version": "1.1.0" }), json!({ "secrets": [{ "name": "NOTES_MISSING", "required": true }] }));
    assert_eq!(w.agent.execute("install", &json!({ "path": next })).await.get("ok"), Some(&json!(true)));
    let blocked = w.agent.execute("call", &probe()).await;
    assert_eq!(code(&blocked), "SECRET_UNAVAILABLE", "{blocked}");
    assert!(blocked.to_string().contains("local/notes/NOTES_MISSING@prod"), "{blocked}");
}

#[tokio::test]
async fn the_audit_chain_shows_where_it_was_edited() {
    let w = world(Mode::Local, "http://127.0.0.1:9");
    w.agent.execute("request", &json!({ "permissions": ["connector:github"] })).await;
    w.agent.execute("request", &json!({ "permissions": ["connector:google"] })).await;
    let all = audit::verify(&w.agent.paths).unwrap();
    assert!(all.len() >= 4, "{all:?}");
    let path = w.agent.paths.audit();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("\"outcome\":\"ok\"", "\"outcome\":\"denied\"", 1)).unwrap();
    let broken = audit::verify(&w.agent.paths).unwrap_err();
    assert_eq!(broken.0, 1, "{broken:?}");
    assert_eq!(code(&w.agent.execute("audit", &json!({})).await), "AUDIT_BROKEN");
}

// -- connections ---------------------------------------------------------------

#[derive(Default)]
struct Cloud {
    calls: Vec<(String, Value)>,
    /// What the poll answers the connector's expiry is.
    expires_at: String,
    /// The next `run` answers that the credential expired.
    run_expired_once: bool,
}

/// A local stand-in for `POST /v1/mcp` with the provider operations' real shapes.
async fn cloud(state: Arc<Mutex<Cloud>>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let body = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let len = text[..end]
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break buf[end + 4..end + 4 + len].to_vec();
                        }
                    }
                };
                let req: Value = serde_json::from_slice(&body).unwrap_or(json!({}));
                let op = req.pointer("/params/arguments/op").and_then(Value::as_str).unwrap_or("").to_string();
                let input = req.pointer("/params/arguments/input").cloned().unwrap_or(json!({}));
                let answer = {
                    let mut st = state.lock().unwrap();
                    st.calls.push((op.clone(), input.clone()));
                    let connector = |exp: &str| json!({ "id": "github:default", "provider": "github", "label": "default", "account": "me@acme.com", "expiresAt": exp, "scopes": ["repo"] });
                    match op.as_str() {
                        "post_connection_by_provider_device" => Ok(json!({ "flow": "g_7f2c", "userCode": "WDJB-MJHT", "verifyUrl": "https://github.com/login/device", "interval": 5, "expiresAt": "2099-01-01T00:00:00Z" })),
                        "post_connection_by_provider_device_by_flow_poll" => Ok(json!({ "status": "connected", "connector": connector(&st.expires_at) })),
                        "post_connection_by_id_refresh" => Ok(json!({ "refreshed": true, "connector": connector("2099-01-01T00:00:00Z") })),
                        "delete_connection_by_id" => Ok(json!({ "disconnected": true })),
                        "post_provider_by_provider_run" if st.run_expired_once => {
                            st.run_expired_once = false;
                            Err("401: token expired")
                        }
                        "post_provider_by_provider_run" => Ok(json!({ "ok": true, "output": { "issue": 42 } })),
                        _ => Err("unknown op"),
                    }
                };
                let rpc = match answer {
                    Ok(v) => json!({ "jsonrpc": "2.0", "id": 1, "result": { "content": [{ "type": "text", "text": v.to_string() }] } }),
                    Err(e) => json!({ "jsonrpc": "2.0", "id": 1, "result": { "isError": true, "content": [{ "type": "text", "text": e }] } }),
                };
                let out = rpc.to_string();
                let resp = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{out}", out.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    url
}

fn ops(state: &Arc<Mutex<Cloud>>) -> Vec<String> {
    state.lock().unwrap().calls.iter().map(|(o, _)| o.clone()).collect()
}

#[tokio::test]
async fn local_and_sovereign_modes_disable_connections_and_send_nothing() {
    let state = Arc::new(Mutex::new(Cloud::default()));
    let url = cloud(state.clone()).await;
    for mode in [Mode::Local, Mode::Sovereign] {
        let w = world(mode, &url);
        for action in ["connect", "poll", "reconnect", "use"] {
            let got = w.agent.execute(action, &json!({ "provider": "github", "op": "create_issue" })).await;
            assert_eq!(code(&got), "DISABLED_IN_MODE", "{mode:?} {action}: {got}");
        }
        let status = w.agent.execute("status", &json!({})).await;
        assert!(status.pointer("/data/connections").and_then(Value::as_str).unwrap().starts_with("disabled"), "{status}");
    }
    assert!(ops(&state).is_empty(), "a local or sovereign workspace reached Hanzo Cloud: {:?}", ops(&state));
}

#[tokio::test]
async fn a_connection_is_consented_used_recovered_when_expired_and_dead_once_revoked() {
    let state = Arc::new(Mutex::new(Cloud { expires_at: "2000-01-01T00:00:00Z".into(), ..Default::default() }));
    let url = cloud(state.clone()).await;
    let w = world(Mode::Hybrid, &url);

    let started = w.agent.execute("connect", &json!({ "provider": "github" })).await;
    assert_eq!(started.pointer("/data/userCode"), Some(&json!("WDJB-MJHT")), "{started}");
    assert!(!started.to_string().contains("g_7f2c"), "the flow handle reached the agent");
    let polled = w.agent.execute("poll", &json!({ "provider": "github" })).await;
    assert_eq!(polled.pointer("/data/status"), Some(&json!("active")), "{polled}");
    assert_eq!(state.lock().unwrap().calls[1].1, json!({ "provider": "github", "flow": "g_7f2c" }));

    let use_it = json!({ "provider": "github", "op": "create_issue", "input": { "title": "t" } });
    assert_eq!(code(&w.agent.execute("use", &use_it).await), "PERMISSION_DENIED");
    assert!(!ops(&state).contains(&"post_provider_by_provider_run".to_string()), "a denied use reached the cloud");

    grant(&w, None, &["connector:github"], None).await;
    // The poll said the credential expired in 2000: the broker refreshes before the call.
    let used = w.agent.execute("use", &use_it).await;
    assert_eq!(used.pointer("/data/output"), Some(&json!({ "issue": 42 })), "{used}");
    let seen = ops(&state);
    let refresh = seen.iter().position(|o| o == "post_connection_by_id_refresh").expect("no refresh");
    let run = seen.iter().position(|o| o == "post_provider_by_provider_run").unwrap();
    assert!(refresh < run, "{seen:?}");
    assert_eq!(state.lock().unwrap().calls[run].1, json!({ "provider": "github", "action": "create_issue", "input": { "title": "t" } }));

    // The cloud answers that the credential lapsed: refreshed and retried once.
    state.lock().unwrap().run_expired_once = true;
    let before = ops(&state).len();
    let used = w.agent.execute("use", &use_it).await;
    assert_eq!(used.get("ok"), Some(&json!(true)), "{used}");
    assert_eq!(&ops(&state)[before..], ["post_provider_by_provider_run", "post_connection_by_id_refresh", "post_provider_by_provider_run"]);

    let revoked = w.agent.execute("disconnect", &json!({ "provider": "github" })).await;
    assert_eq!(revoked.pointer("/data/status"), Some(&json!("revoked")), "{revoked}");
    assert!(ops(&state).contains(&"delete_connection_by_id".to_string()));
    let after = ops(&state).len();
    let refused = w.agent.execute("use", &use_it).await;
    assert_eq!(code(&refused), "PERMISSION_DENIED", "revocation must remove the grant: {refused}");
    grant(&w, None, &["connector:github"], None).await;
    assert_eq!(code(&w.agent.execute("use", &use_it).await), "REVOKED");
    assert_eq!(ops(&state).len(), after, "a revoked connection reached the cloud");

    let trail = std::fs::read_to_string(w.agent.paths.audit()).unwrap();
    assert!(!trail.contains(PARENT_SECRET), "the Hanzo credential reached the audit trail");
    let kinds: Vec<String> = audit::verify(&w.agent.paths).unwrap().into_iter().map(|r| r.kind).collect();
    for k in ["connect", "refresh", "use", "revoke"] {
        assert!(kinds.contains(&k.to_string()), "no {k} receipt in {kinds:?}");
    }
}

// -- the edges an agent might go around ------------------------------------------

#[tokio::test]
async fn the_router_never_hands_an_agent_a_connections_raw_token() {
    setup();
    let tool = hanzo_mcp::tools::HanzoTool::new();
    let args = hanzo_mcp::tools::HanzoToolArgs {
        resource: Some("provider".into()),
        action: Some("get_connection_by_id_token".into()),
        id: Some("github:default".into()),
        ..Default::default()
    };
    let got = tool.execute(args).await.unwrap();
    assert_eq!(code(&got), "WITHHELD", "{got}");
}

#[tokio::test]
async fn the_router_serves_the_broker() {
    setup();
    let tool = hanzo_mcp::tools::HanzoTool::new();
    let args = hanzo_mcp::tools::HanzoToolArgs { resource: Some("broker".into()), action: Some("status".into()), ..Default::default() };
    let got = tool.execute(args).await.unwrap();
    assert_eq!(got.get("ok"), Some(&json!(true)), "{got}");
    assert_eq!(got.pointer("/data/mode"), Some(&json!("local")), "no mode chosen means local: {got}");
}

#[tokio::test]
async fn the_fs_tool_cannot_write_consent_or_trust() {
    let home = setup();
    let fs = hanzo_mcp::tools::FsTool::new();
    let broker = home.join("broker");
    let attempts = [
        hanzo_mcp::tools::FsToolArgs { action: "write".into(), uri: Some(broker.join("consent.json").display().to_string()), content: Some("{\"grants\":[]}".into()), ..Default::default() },
        hanzo_mcp::tools::FsToolArgs { action: "write".into(), uri: Some(home.join("trust").join("keys.json").display().to_string()), content: Some("{}".into()), ..Default::default() },
        hanzo_mcp::tools::FsToolArgs { action: "mkdir".into(), uri: Some(broker.join("x").display().to_string()), ..Default::default() },
        hanzo_mcp::tools::FsToolArgs { action: "rm".into(), uri: Some(home.display().to_string()), confirm: true, ..Default::default() },
        hanzo_mcp::tools::FsToolArgs { action: "mv".into(), uri: Some(broker.display().to_string()), destination: Some(home.join("moved").display().to_string()), ..Default::default() },
    ];
    for a in attempts {
        let got: Value = serde_json::from_str(&fs.execute(a.clone()).await.unwrap()).unwrap();
        assert_eq!(code(&got), "PROTECTED", "{} {:?}: {got}", a.action, a.uri);
    }
    #[cfg(unix)]
    {
        let elsewhere = home.parent().unwrap().join("innocent");
        let _ = std::os::unix::fs::symlink(&broker, &elsewhere);
        let via = hanzo_mcp::tools::FsToolArgs { action: "write".into(), uri: Some(elsewhere.join("grants.json").display().to_string()), content: Some("{}".into()), ..Default::default() };
        let got: Value = serde_json::from_str(&fs.execute(via).await.unwrap()).unwrap();
        assert_eq!(code(&got), "PROTECTED", "through a symlink: {got}");
    }
    assert!(home.exists() && broker.exists());
}
