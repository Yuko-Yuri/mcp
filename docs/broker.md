# The local tool and connection broker

hanzoai/mcp#72 (epic hanzo-inc/app#562). Rust runtime only (`rust/src/broker/`); reached as
`hanzo resource=broker action=<...>`, so the 19-tool surface is unchanged.

It does four things:

1. **Installs a signed local MCP server in one call**, verifying it completely before a byte is
   copied, and re-verifying it from disk before every call.
2. **Runs it in a sandbox**: no network, no inherited environment, its own data directory.
3. **Asks a person** before an agent may call it, or use a connection, and records the answer.
4. **Uses outside accounts through Hanzo Cloud's connection broker**, so the OAuth token never
   reaches this machine, an agent, a prompt or a log.

Every decision is a receipt on a hash-chained audit trail.

## The contracts it implements

Nothing here is a second vocabulary. It implements:

| what | contract |
|---|---|
| package manifest | HIP-1335's one listing manifest (`kind: plugin`, `name`, `version`, `title`, `summary`, `publisher`, `permissions`, `artifact`), plus the amendment below |
| permissions | HIP-1335's one vocabulary: `read:<app>`, `write:<app>`, `spend`, `sandbox`, `connector:<provider>`, `network:<host>` (HIP-1471 `#/$defs/grant`) |
| a grant | HIP-1335's delegation: narrower than the listing's ask, to one agent, with an expiry |
| modes | HIP-1471 §7: `local`, `hybrid`, `sovereign`, `cloud` |
| secrets | HIP-1471 §2.12 declarations by name; values at HIP-0136's `<org>/<app>/<NAME>@<env>` |
| dependencies | HIP-1471 `listingRef` (`listing`, `version`, `digest`) |
| connections | hanzoai/cloud `plugin/provider` (`/v1/connection`, `/v1/provider`), through the fleet's `provider` subsystem |

## For the person

Hanzo Desktop's buttons run these; they also work in a terminal. An agent cannot run the ones
that consent (the exec classifier refuses them outright, and the fs tool refuses writes to the
broker's files).

```bash
hanzo-mcp broker trust acme <base64 ed25519 public key> --name "Acme"
```

```bash
hanzo-mcp broker install ./notes-1.0.0
```

```bash
hanzo-mcp broker requests
```

```bash
hanzo-mcp broker approve req_0a1b2c3d4e5f --ttl-secs 86400
```

```bash
hanzo-mcp broker mode hybrid
```

```bash
hanzo-mcp broker audit
```

`deny <request>` refuses a request; `status` shows the mode, what is installed, whether this
machine can sandbox offline, and whether the audit chain is intact.

## For the agent

| action | what it does |
|---|---|
| `status`, `trust`, `audit` | read the mode, the trusted publishers, the audit chain |
| `discover` | every installed listing, re-verified now: verified or why not, its tools and what each needs |
| `install {path}` | verify and install a signed package (it can then do nothing until a person grants) |
| `request {listing?, permissions, reason, ttlSecs?}` | ask a person; for a listing, a subset of what it asks; with no listing, `connector:<provider>` |
| `grants`, `revoke {listing?, permission}` / `revoke {request}` | its own grants; dropping one needs no approval |
| `call {listing, name, arguments}` | run one MCP tool of an installed listing in the sandbox |
| `connections`, `connect`, `poll`, `reconnect`, `disconnect`, `use {provider, op, input}` | connections through Hanzo Cloud |

The agent is the one the MCP process was started for (`HANZO_AGENT_ID`); a tool argument cannot
name another. A grant to one agent is not a grant to any other.

## What a call checks, in order

1. The listing is installed, and its files **and** manifest on disk are still exactly what was
   installed (`DIGEST_MISMATCH`, `CHANGED`), signed by a key trusted now.
2. Its dependencies are present (`MISSING_DEPENDENCY`).
3. The tool is one the manifest declares (`UNKNOWN_TOOL`).
4. This agent holds `sandbox` and the tool's permissions on this listing, unexpired
   (`PERMISSION_DENIED`, naming what is missing).
5. Each declared secret resolves; a required one that does not blocks this listing only
   (`SECRET_UNAVAILABLE`, naming its path).
6. The sandbox can take the process off the network (`SANDBOX_UNAVAILABLE` otherwise; never run
   with a network it may not have).

Then the server is started, `initialize`d and called; the answer is scrubbed of the secrets it
was given and of anything credential-shaped, and a receipt is written.

## Modes

| mode | local tools | connections | secrets from |
|---|---|---|---|
| `local` (the default until a person chooses) | offline sandbox | off (`DISABLED_IN_MODE`) | device keychain |
| `hybrid` | offline sandbox | through Hanzo Cloud, per grant | device keychain |
| `sovereign` | offline sandbox | off: Hanzo Cloud's broker is a Hanzo-hosted dependency | KMS (`HANZO_KMS_URL`, the operator's) |
| `cloud` | offline sandbox | through Hanzo Cloud, per grant | KMS |

A connection can be revoked in any mode; the revocation is enforced locally at once, and sent
to the cloud when the mode allows.

## Connections

`connect` starts the cloud's device flow and answers `verifyUrl` and `userCode` for the person;
the flow handle stays local. `poll` completes it. `use` runs `POST /v1/provider/{provider}/run`
with the token the cloud holds. An expired connection is refreshed (`POST
/v1/connection/{id}/refresh`) before the call, and once more if the cloud answers that the
credential lapsed. `disconnect` marks it revoked, removes every agent's `connector:<provider>`
grant, then `DELETE /v1/connection/{id}`.

The router refuses `provider get_connection_by_id_token` (`WITHHELD`): that endpoint answers a
raw access token, which no agent is given.

## Proposed amendment to HIP-1335 (with hanzoai/hips#45)

HIP-1335's manifest covers a listing whose artifact is one blob reviewed in the cloud. A local,
offline install needs three more things. Proposed, not yet accepted:

1. **`artifact.files`** for a package directory: `{ "<path>": "sha256:<hex>" }` for every file.
   `artifact.hash` is the SHA-256 of the canonical JSON of `artifact.files`, and `artifact.size`
   their total bytes, so "the bytes match the hash" keeps its meaning.
2. **`mcp`** for a `plugin` of the MCP-server form: `command`, `args`, `requires` (a program, or
   a `listingRef`), non-secret `env`, `secrets` (HIP-1471 §2.12 shape, the `app` being the
   listing), and `tools: [{ name, description, permissions }]`, each tool's permissions a subset
   of the listing's.
3. **A detached signature** (`hanzo-listing.sig`: `{ keyId, alg: "ed25519", sig }` over the
   canonical manifest) by a publisher key, so provenance verifies with no network. In the
   cloud the publisher is the IAM org that owns the listing; offline, it is the key a person
   trusted.

Canonical JSON here is: object keys sorted at every depth, no insignificant whitespace,
strings and numbers as serde_json writes them. HIP-1471 defines its own canonicalization; the
two should become one, and this one changes to match it when HIP-1471 is accepted.

## Not done here, said plainly

- **A tool cannot have the network.** A listing that asks `network:<host>` is refused at install
  (`NETWORK_UNSUPPORTED`): holding a process to one host is HIP-0143's egress boundary, which
  this runtime does not have. `spend` and `connector:<provider>` are refused for local plugins
  (`PERMISSION_UNSUPPORTED`): the agent uses connections through the broker instead.
- **Filesystem isolation.** The sandbox takes away the network and the environment, not the
  filesystem: a tool can read what its OS user can read. That is the Visor microVM's job
  (hanzo-inc/universe#224).
- **Consent holds against an agent that cannot run arbitrary code as the person; not yet
  against one that can.** The broker's files belong to the person's OS user. The fs tool
  refuses writes to `~/.hanzo/broker` and `~/.hanzo/trust`, and the exec classifier refuses
  `hanzo-mcp broker approve|deny|trust|mode` however the binary is named (on PATH, by path, a
  copy in the workspace, inside `sh -c`). But `exec` runs workspace scripts and `python3 -c`
  without asking, and those can write the consent file directly. So today consent binds an
  agent served without `exec` and `computer` (for example `hanzo-mcp --tools hanzo,fs,code`),
  and does not bind one with them. Closing it needs an OS boundary between the agent and the
  person: a separate OS user, or the Visor microVM (hanzo-inc/universe#224).
- **Platforms.** Proved on Linux (user and network namespaces, libsecret). macOS uses
  `sandbox-exec` and `security find-generic-password`: built, not run here. Windows has no
  offline sandbox or keychain reader yet, so local tools refuse to run there.
- **TypeScript.** The `@hanzo/mcp` TypeScript runtime does not carry the broker.

## Rollout and rollback

New behaviour only: nothing existing changes except that the router now refuses one raw-token
operation, the fs tool refuses writes under `~/.hanzo/broker` and `~/.hanzo/trust`, and the
classifier refuses `hanzo-mcp broker approve|deny|trust|mode`. To roll back, revert the PR;
state under `~/.hanzo/broker`, `~/.hanzo/tools` and `~/.hanzo/trust` is inert without it and can
be left or removed by the person.
