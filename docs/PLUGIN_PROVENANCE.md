# Plugin Provenance (`qat provenance`)

`qat provenance` creates and verifies offline, publisher-signed provenance manifests for Claude Code plugin, skill and MCP directories. A manifest (`qat-provenance/1`) lists every included file with its SHA-256 and size, the declared capability inventory extracted from the Claude plugin layout, and an Ed25519 signature by a publisher key.

> **What it proves:** the holder of Ed25519 key K signed the exact listed file bytes and the declared capability inventory, and the directory on disk currently matches them under the verifier's pinned copy of K.
>
> **What it does not prove:** who owns K (publisher identity), that the content is safe, that any installer, marketplace or agent enforces the manifest, that K is unrevoked or unexpired (there is no revocation or expiry field), or that files do not change between verification and use (TOCTOU). Pin the public key out of band.

This is a local, complementary provenance primitive. It does not replace marketplace review, SHA-pinned installs, code signing or sandboxing, and it makes no claim of overall superiority over any other supply-chain mechanism.

## Why this matters now (2026-12-27)

The [LeaderboardCoup campaign](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
reported by JFrog Security Research on 2026-12-21 used thousands of fake agent skills — distributed through
`skills.sh` leaderboards and hundreds of GitHub `-kit` repositories — to make Claude Code, Cursor, Codex and
other agents run a bundled Node.js script that delivered a Windows infostealer. Secondary reporting says
Vercel removed more than 9,100 malicious skills after the disclosure, and that a malicious skill was marked
"Safe" by the scanners displayed on its page. Treat those figures and scanner results as third-party reports,
not as something QAT measured.

That campaign is why a local, pinned-key provenance check is useful: **hashes and signatures give a verifier a
stable object to check**, independently of a leaderboard, install counter or scanner label. It is not a fix for
malicious publishers. An attacker can sign their own skill with their own key and pass `qat provenance verify`
if the verifier pins the attacker's key. Provenance only becomes a trust signal when the public key is pinned
out of band to a publisher you already chose to trust, and when the verifier also runs the content through
whatever review, scanning or sandboxing it requires. QAT's manifest records declared capabilities (hooks,
MCP servers, skills, commands, executables) so a reviewer can see what a skill asks to do — it does not
classify a payload as malicious, and it does not claim to detect the LeaderboardCoup infostealer.

The practical rule: verify the manifest with a pinned key **before** install, treat `inspect` as a summary
only (it does not verify), and never treat "signed" as "safe".

## Build and test

```powershell
cargo build -p qat-cli --bin qat
target\debug\qat.exe provenance --help

cargo test -p qat-provenance
cargo test -p qat-cli --test provenance_cli
```

On Unix use `./target/debug/qat`. `cargo fmt --check` and the two test commands above are the verification path for this feature.

## Quick start

Keys belong **outside** any directory you sign and must never be committed.

```powershell
# 1. Generate a publisher key pair (private key is 0600 on Unix; never printed).
target\debug\qat.exe provenance keygen --out C:\keys\my-plugin --json

# 2. Sign a plugin tree. The manifest must be written outside the tree.
$env:SOURCE_DATE_EPOCH = "1767235200"   # optional, for reproducible created_at
target\debug\qat.exe provenance sign .\my-plugin `
  --key C:\keys\my-plugin\provenance.key `
  --out .\my-plugin.manifest.json

# 3. Distribute the public key out of band, then verify a fresh checkout.
target\debug\qat.exe provenance verify .\my-plugin `
  --manifest .\my-plugin.manifest.json `
  --public-key C:\keys\my-plugin\provenance.pub

# 4. Summarize a manifest. inspect does NOT verify the signature.
target\debug\qat.exe provenance inspect .\my-plugin.manifest.json --json
```

`sign` defaults `--name` and `--version` to the `.claude-plugin/plugin.json` values (name falls back to the directory name); pass `--name` / `--version` for non-plugin directories. `--created-at <RFC3339>` or `SOURCE_DATE_EPOCH` fixes the only time-varying input. With the same tree bytes, key, name, version and `created_at`, the manifest and signature are byte-identical across re-runs. Equivalent RFC3339 offsets are normalized to UTC whole seconds.

`verify` requires `--public-key`. There is no self-consistent default: a manifest whose embedded publisher key differs from the pinned key is rejected before any signature check.

### Example output

```text
> qat provenance verify .\my-plugin --manifest .\my-plugin.manifest.json --public-key C:\keys\my-plugin\provenance.pub --json
{
  "ok": true,
  "verified": true,
  "schema": "qat-provenance/1",
  "name": "my-plugin",
  "version": "1.2.3",
  "created_at": "2026-01-01T00:00:00Z",
  "publisher_key_id": "<sha256 of the raw public key>",
  "publisher_public_key": "<64 hex>",
  "root_sha256": "<sha256 of canonical files array>",
  "file_count": 7,
  "signature": "valid_under_pinned_key",
  "capabilities": { "plugin": { ... }, "hooks": { ... }, "skills": [ ... ], "commands": [ ... ], "mcp_servers": [ ... ], "executables": [ ... ] }
}
```

`qat provenance inspect --json` includes the manifest fields plus `"verified": false` and a `verification` note stating that no signature verification was performed. Use `verify` for trust decisions.

## Manifest schema `qat-provenance/1`

```json
{
  "schema": "qat-provenance/1",
  "name": "my-plugin",
  "version": "1.2.3",
  "created_at": "2026-01-01T00:00:00Z",
  "publisher": {
    "key_id": "<lowercase hex SHA-256 of the raw 32-byte Ed25519 public key>",
    "public_key": "<lowercase hex 32-byte Ed25519 public key>"
  },
  "root_sha256": "<lowercase hex SHA-256 of canonical JSON of files>",
  "file_count": 2,
  "files": [
    { "path": ".claude-plugin/plugin.json", "sha256": "<64 hex>", "size": 123 },
    { "path": "README.md", "sha256": "<64 hex>", "size": 45 }
  ],
  "capabilities": {
    "plugin": { "path": ".claude-plugin/plugin.json", "name": "my-plugin", "version": "1.2.3" },
    "hooks": {
      "sources": [
        {
          "path": "hooks/hooks.json",
          "entries": [
            { "event": "PreToolUse", "matcher": "Bash", "kind": "command", "command": "bash hooks/check.sh", "args": null, "prompt": null }
          ]
        }
      ]
    },
    "skills": [ { "path": "skills/review/SKILL.md", "name": "review" } ],
    "commands": [ "commands/review.md" ],
    "mcp_servers": [
      { "name": "local", "source": ".claude-plugin/plugin.json", "kind": "stdio", "command": "node", "args": ["server.js"], "url": null, "env_keys": ["PLUGIN_TOKEN"] }
    ],
    "executables": [ "bin/tool.sh" ]
  },
  "signature": { "algorithm": "ed25519", "signature": "<128 lowercase hex chars>" }
}
```

Unknown fields are rejected at every level.

### Canonical bytes and signature

The signed bytes are the **canonical JSON** of the manifest with the `signature` field removed: UTF-8, no whitespace, object keys sorted by Unicode code point at every nesting level, numbers formatted as `serde_json` formats them, standard JSON string escapes. This is the same canonical form as the QAT ledger (`qat-ledger` `canonical.rs`), implemented independently in `qat-provenance/src/canonical.rs`.

`signature.signature` is the lowercase hex Ed25519 signature over those bytes. Verification uses `verify_strict` (cofactorless; malleable and small-order signatures rejected). The manifest file itself is pretty-printed JSON with a trailing newline; its formatting is not signed.

`root_sha256` is `SHA-256(canonical_json(files))` where `files` is the sorted array of `{path, sha256, size}` objects. File paths are relative, use `/`, and are sorted in byte order (Rust `str` ordering). Paths containing `..`, `.`, empty components, backslashes, drive/colon prefixes, NUL or control characters are rejected.

### Key files

`provenance.key` (`qat-provenance-key/1`): `format`, `algorithm` (`ed25519`), `secret_key` (32-byte seed hex), `public_key`, `key_id`, `created_at`. Created with mode `0600` on Unix; loading refuses a Unix key readable or writable by group/other; the loader checks that `public_key` and `key_id` match the seed.

`provenance.pub` (`qat-provenance-pubkey/1`): `format`, `algorithm`, `public_key`, `key_id`. `verify --public-key` also accepts a bare 64-character hex public key. A public key file whose `key_id` does not match its public key is rejected. `keygen` refuses to overwrite existing files and never prints secret material.

## Directory coverage and exclusions

`sign` and `verify` walk the entire directory. Every regular file is included. The only exclusions are directories named `.git` and `__pycache__` at any depth; nothing else is skipped. A manifest placed inside the signed tree would be an extra file and is refused by `sign --out`.

The walk refuses, rather than follows:

- symlinks (including Windows directory junctions),
- non-UTF-8 paths,
- relative paths that are absolute, contain `..`/`.`/empty components, backslashes, colons or control characters,
- filesystem objects that are neither regular files nor directories.

The scan is iterative-friendly and deterministic: entries are sorted before walking and then sorted again by relative path in the manifest. Files are read once; the hash and size come from the bytes actually read.

## Capability inventory

The inventory is declared in the manifest and **re-extracted from the bytes on disk during `verify`**. Verification compares declared and extracted inventories and fails closed on any difference, including when the manifest's signature is valid under the pinned key (for example, a buggy signer under-declaring capabilities). `verify` also rejects a manifest whose declared capability paths are not listed in its own file list.

| Source | Inventory |
|---|---|
| `.claude-plugin/plugin.json` | `plugin` (`path`, required `name`, optional `version`), inline `mcpServers`, inline `hooks` |
| `.mcp.json` | `mcpServers` object at the plugin root (source `.mcp.json`) |
| `hooks/hooks.json` | hook groups keyed by event, with `matcher`, hook `type`, `command`, `args`, `prompt` (accepts `{"hooks": {...}}` or a bare event map) |
| `skills/<name>/SKILL.md` | one `skills` entry (`path`, `name`); other files under `skills/` are covered by `files` but not separately named |
| `commands/**` | every file below `commands/`, sorted by path |
| `bin/**` | every file below `bin/`, sorted by path (treated as executables regardless of mode bits so the inventory is identical on Windows and Unix) |

MCP server entries record `name`, `source`, `type`, `command`, `args`, `url`, and sorted `env` **keys only**. Environment values are deliberately not copied into the manifest. Hook and MCP declarations that are not the expected JSON shapes are errors, not empty inventories: a directory that cannot be inventoried cannot be signed or verified.

## What verification checks

`qat provenance verify <dir> --manifest <file> --public-key <file>` checks, in order:

1. Manifest schema is `qat-provenance/1`; unknown fields are rejected; `name`/`version` non-empty; `created_at` is RFC3339; the embedded `key_id` matches the embedded public key; the signature block is well formed.
2. Every file path is a safe relative path, unique, strictly sorted; every SHA-256 is lowercase hex; `file_count` and `root_sha256` match the `files` array; declared capability paths exist in `files` and use `commands/` / `bin/` prefixes where required.
3. The manifest's embedded publisher equals the pinned key (public key and `key_id`). A different key fails before signature verification.
4. The Ed25519 signature verifies over the canonical signing bytes with the pinned key.
5. The directory is rescanned with symlink refusal and exclusions; the file sets must be identical (reports `missing [...]` and `unexpected [...]`), and every file's actual SHA-256 and size must equal the declared values.
6. The actual root and file count equal the manifest values.
7. The capability inventory re-extracted from the actual file bytes equals the declared inventory; any difference fails as `capability drift` naming the drifted fields.

Any failure exits non-zero (`qat: <reason>` on stderr) and is fail-closed. With `--json`, a successful verify emits the report shown above.

## Trust ladder and limits

| Level | What the verifier knows | What it establishes |
|---|---|---|
| 0 — bare hash pin | You pinned a SHA-256 of a file or archive in a trusted channel | The bytes you obtained match that hash; no metadata, file list, capability declaration or signer is bound. |
| 1 — signed manifest under a pinned key (this feature) | You have a public key file obtained out of band and trust it as key K | K signed the exact manifest bytes: the listed relative paths, sizes, SHA-256s, root, name, version, created_at and declared capability inventory; and the directory now matches them, with declared capabilities equal to the inventory re-extracted from disk. |
| 2 — bound publisher identity | Key K is bound to a publisher identity through a trusted channel you verified | Adds *who* K is claimed to be. `qat provenance` does not supply this binding. |

What a passing `verify` **does** establish:

- The holder of private key K produced a signature over the canonical manifest bytes.
- The manifest lists the exact files, hashes, sizes and declared capabilities that the verifier parsed.
- The scanned directory's contents (minus `.git`/`__pycache__`) match every hash and size, has no missing or extra files, matches `root_sha256` and `file_count`, and its re-extracted capability inventory equals the declared inventory.

What it **does not** establish:

- **Publisher identity.** Anyone can generate a key and call it `my-plugin`. key_id is a hash of a key, not a name, domain, organisation or marketplace account. Without an out-of-band binding between K and an identity you trust, a valid signature only says "the holder of K signed this".
- **Safety, correctness, quality, intent or license compliance.** A validly signed manifest can describe malicious hooks, MCP servers, skills or executables. The inventory makes declared capabilities visible; it does not judge them.
- **Install-time or runtime enforcement.** Nothing in `qat provenance` intercepts installation, file access, hooks, MCP calls or skill loading. An installer or agent must separately call `verify` (and act on its exit status) to benefit. A passing verify at install time does not constrain later runs.
- **Revocation or expiry.** The schema has no revocation, key-rotation, expiry, not-before or transparency-log fields, and there is no online lookup. A leaked private key can sign a new tree for the same key_id indefinitely; rotating keys requires distributing a new pin out of band. `created_at` is self-asserted and may be backdated or forward-dated, and RFC3339 offsets are normalized without a trusted clock.
- **Absence of TOCTOU.** Verification reads the directory at one point in time; files can be replaced between verification and use, and between the individual reads. A verifier that wants to act only on verified bytes must still close that race at the point of use (for example, operate from a private copy whose contents it verified). Hashing does not lock files.
- **Key custody or authenticity of the pin.** The private key file is protected only by filesystem permissions on Unix (`0600`, refusal on loose permissions) and platform ACLs on Windows. If the pin itself is delivered over an untrusted channel, an attacker can substitute both manifest and key. `key_id` is self-certifying only in the sense that it is derived from the public key.
- **Completeness of the capability model.** The inventory is a heuristic over documented Claude plugin paths (`plugin.json`, `.mcp.json`, `hooks/hooks.json`, `skills/*/SKILL.md`, `commands/**`, `bin/**`). Code under other paths (for example `hooks/check.sh`, `scripts/**`, `lib/**`) is covered by `files` hashes but is not individually interpreted. JSON fields not listed in the table (other than the hook/MCP fields recorded) are not analysed. A plugin can use naming schemes outside these paths; files are still signed and hashed, so changing them fails verification, but their semantics are not classified as capabilities.
- **Platform/OS-level integrity.** There is no attestation of the OS, binary, verifier implementation, build provenance, network or disk. Windows has no permission-mode check equivalent to the Unix `0600` check; NTFS ACLs are the operator's responsibility.
- **Anything about other tools.** This says nothing about the security properties or behaviour of Claude Code, Anthropic's marketplace, other signing systems, or the absence of vulnerabilities in them. It is an independent local primitive.

## Reproducible tests

`crate qat-provenance` unit tests (in `crates/qat-provenance/src/*.rs`) cover: canonical JSON and escaping, path validation, key id derivation, key file round-trip and tamper, key permissions on Unix, capability extraction (plugin, hooks, skills, commands, MCP servers with env keys only, executables, malformed declarations), directory sign/verify round-trip, manifest determinism, signature/manifest/file tamper, wrong pinned key, missing/extra files, capability drift with a valid re-signature, path escapes, symlink refusal (and Windows junction refusal), empty/generic directories.

`crates/qat-cli/tests/provenance_cli.rs` drives the real `qat` binary for: keygen + overwrite refusal, sign + JSON output, verify + JSON output, inspect + JSON output and `verified: false`, deterministic re-sign, wrong pinned key, manifest inside the signed tree, tampered file/manifest/signature/root, path escape, extra and missing files, capability drift, symlink/junction refusal, and the required `--public-key` flag.

## Files

- `crates/qat-provenance/` — library: `canonical.rs`, `keys.rs`, `capability.rs`, `manifest.rs`, `error.rs`, `lib.rs`.
- `crates/qat-cli/src/provenance.rs` — CLI subcommands and output.
- `crates/qat-cli/tests/provenance_cli.rs` — real-binary integration tests.
- `crates/qat-cli/src/lib.rs` — `qat provenance` wiring.
- Workspace: `Cargo.toml`, `Cargo.lock`.

There is deliberately no private key, fixture key or signed sample committed. Generate keys in a temp directory or an operator-controlled path outside the repository.
