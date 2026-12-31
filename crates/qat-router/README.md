# qat-router

Hybrid cloud/local inference router for **PROJECT QAT**.

| Area | What it does |
| --- | --- |
| Cloud | Real OpenAI-compatible Chat Completions client (`reqwest`, Rustls), DeepSeek by default: Bearer auth, timeouts, JSON request/response, parallel tool-call parsing. |
| Routing | Connectivity probe (real TCP connect), air-gap switch, forced-local switch, automatic local survival on any cloud failure. |
| Prompt stability | BLAKE3 digest over the stable system prefix plus canonically sorted tool declarations. Tool schemas are sorted and sent in the same canonical order. |
| Embeddings | Deterministic 384-d hashing-trick embedder (always available), optional ONNX `embedding.onnx` in feature or token mode. Always L2-normalised. |
| Log anomaly | Online statistical token-rarity model seeded with a normal baseline corpus, optional ONNX `anomaly.onnx` classifier. |
| Whisper | Real `ort` encoder + greedy decoder session invocation when `whisper_encoder.onnx` + `whisper_decoder.onnx` exist; `ModelUnavailable` when absent. Never fabricates transcripts. |
| Diagnostics | `LocalBackendReport` / `HybridRouter::backend_report()` with ORT availability, DirectML attempt/winner, CPU fallback, per-model state and IO names. |

Verified with `cargo test -p qat-router` (offline, no API keys): **51 tests pass** —
28 unit tests, 20 router/integration tests (including a real loopback TCP HTTP
server), and 3 generated-ONNX fixture tests that execute real ONNX Runtime
sessions (feature embedding, token embedding, anomaly classifier and Whisper
encoder/decoder).

---

## Quick start

```rust
use qat_router::{ChatRequest, HybridRouter, RouterConfig, ToolSpec};

let router = HybridRouter::new(RouterConfig::from_env())?;

let request = ChatRequest::system_user("You are QAT, a cybernetics router.", "Summarise the incident")
    .with_tool(ToolSpec::new(
        "ledger_query",
        "Query ledger nodes by label",
        serde_json::json!({
            "type": "object",
            "properties": {"label": {"type": "string"}},
            "required": ["label"]
        }),
    ));

let response = router.complete(request).await?;
println!("route = {:?}, finish = {}", response.route, response.finish_reason);
println!("{}", response.content);
for call in &response.tool_calls {
    println!("tool {} id={} args={}", call.name, call.id, call.arguments);
}
```

`RouterConfig::from_env()` reads:

| Variable | Meaning | Default |
| --- | --- | --- |
| `QAT_DEEPSEEK_ENDPOINT` | Full Chat Completions URL or base URL | `https://api.deepseek.com/v1/chat/completions` |
| `QAT_DEEPSEEK_API_KEY` / `DEEPSEEK_API_KEY` | Bearer key (first wins) | none |
| `QAT_DEEPSEEK_MODEL` | Cloud model | `DeepSeek-V4.1-Flash-1214` |
| `QAT_LOCAL_MODEL_DIR` | Directory of optional ONNX artifacts | empty → `HybridRouter::new` resolves `./models`; `qat-core` substitutes `<data_dir>/models` |
| `QAT_FORCE_LOCAL` | `1/true/yes/on` force the local path | off |
| `QAT_NET_PROBE` | `host:port` or URL used by `refresh_connectivity` | derived from the endpoint host:port |

`RouterConfig::from_env()` and `RouterConfig::default()` leave `local_model_dir`
**empty** when no directory is configured. `HybridRouter::new` resolves an empty
directory to `DEFAULT_LOCAL_MODEL_DIR` (`"models"`); `qat-core` checks
`is_empty()` and substitutes `<data_dir>/models`. `with_local_model_dir`,
`with_endpoint`, `with_api_key`, `with_model`, `with_force_local`,
`with_timeout_secs`, `with_probe_addr` are available for builder-style config.

The endpoint may be a full `.../chat/completions` URL or a base URL: base URLs
are extended with `/v1/chat/completions` (or `/chat/completions` after `/v1`).
`HybridRouter::route()` (see below) reports the configured `endpoint` verbatim.

---

## Routing semantics

`HybridRouter::route()` evaluates, in order:

| Condition | `RouteDecision` |
| --- | --- |
| `set_air_gap(true)` | `Local { reason: AirGap }` |
| `config.force_local` | `Local { reason: ForcedLocal }` |
| remote endpoint without an API key | `Local { reason: NoApiKey }` |
| last probe or transport failure marked offline | `Local { reason: Offline }` |
| otherwise | `Cloud { endpoint, model }` |

* Connectivity is optimistic (`None`) until `refresh_connectivity()` runs.
  `refresh_connectivity()` performs a real `tokio::net::TcpStream::connect` to
  `probe_addr` (bounded by `min(timeout_secs, 5)` seconds), records the result
  and returns it. In air-gap mode it opens no socket and returns `false`.
* Loopback endpoints (`localhost`, `127.0.0.0/8`, `::1`) are allowed to omit an
  API key so local OpenAI-compatible servers work without credentials. A remote
  endpoint without a key routes to `NoApiKey`.
* `set_air_gap(false)` restores the previous connectivity observation; call
  `refresh_connectivity()` to re-measure.
* A cloud **transport** failure (connect/TLS/timeout/body I/O) records
  connectivity `false`, so subsequent calls route `Offline` without retrying.
  A non-success HTTP status or malformed body does not mark the network down.

`HybridRouter::complete(ChatRequest)`:

1. Validates the request (non-empty messages, at least one non-system message
   with content, finite non-negative temperature, `max_tokens >= 1`, non-empty
   unique tool names).
2. On the cloud route, POSTs to `chat_completions_url()` with
   `Authorization: Bearer <key>` when a key is configured.
3. On transport failure / HTTP status failure / malformed response, switches to
   the **local survival path** and returns a `ChatResponse` whose `route` is the
   mapped `LocalReason`:
   * transport → `CloudUnreachable`
   * non-success status → `CloudHttpError`
   * invalid body → `CloudProtocolError`
4. If the local survival path cannot answer either (only possible for an
   unusable request), returns `RouterError::BothRoutesFailed`.

The local survival path is a **deterministic offline responder, not a language
model**. It performs no I/O and returns `finish_reason = "local_survival"`,
empty `tool_calls`, and a structured brief containing: the reason, the echoed
last message (sanitised/truncated to 1200 chars), the request's prefix digest,
message count, sorted available tool names, active local backends, and a
recovery hint. It never fabricates a cloud answer. Repeated calls with the same
request produce byte-identical content.

### `RouteDecision` / `LocalReason` JSON

```json
{ "kind": "cloud", "endpoint": "https://api.deepseek.com/v1/chat/completions", "model": "DeepSeek-V4.1-Flash-1214" }
{ "kind": "local", "reason": "air_gap" }
```

`LocalReason` values: `forced_local`, `air_gap`, `no_api_key`, `offline`,
`cloud_unreachable`, `cloud_http_error`, `cloud_protocol_error`.

---

## Cloud wire format

`build_cloud_request(model, &request)` (also on the router as
`router.build_cloud_request(&request)`) produces:

* `model` — `ChatRequest::model` override if non-empty, else the configured
  model; `stream: false`;
* `messages` — the top-level `system` prompt first (if any), then
  `request.messages` as `{role, content}` plus `tool_call_id` only when set;
* `tools` — sorted by tool name (canonical JSON tie-break), exact duplicates
  collapsed, each as `{"type":"function","function":{"name","description","parameters"}}`;
  `parameters: null` is normalised to an empty object schema;
* optional `temperature`, `max_tokens`;
* no unknown fields are sent.

`parse_cloud_response(&body, route)` handles:

* `content` as string, `null` (tool-call-only), or a content-part array (`text`
  parts concatenated);
* multiple parallel `tool_calls`, preserving provider order and ids; a missing
  id becomes `call_<index>`; `function.arguments` is parsed from its JSON
  string; an unparseable non-empty string is preserved as a JSON string; empty
  and `null` arguments become `{}`;
* the legacy single `function_call` object (id `call_legacy_0`);
* `finish_reason` (defaults to `tool_calls` when tool calls are present, else
  `stop`);
* `usage` (`prompt_tokens`, `completion_tokens`, `total_tokens`; total is
  derived when omitted).

Errors are typed via `RouterError`: `CloudTransport(_)`, `CloudStatus { status, body }`
(body truncated to 2048 chars), `CloudProtocol(_)`, `InvalidRequest(_)`,
`Config(_)`, `ModelUnavailable(_)`, `Inference(_)`, `BackendUnavailable(_)`,
`Io(_)`, `BothRoutesFailed { cloud, local }`.

Not implemented: streaming (`stream: true`/SSE), `reasoning_content`,
`response_format`, image/audio content parts, or a `tools` history field on
assistant messages (the contract's `ChatMessage` has only `role`, `content`,
`tool_call_id`; assistant tool-call turns are returned in `ChatResponse`).

---

## Stable prefix digest

`prefix_digest(request)` (free function; accepts `&ChatRequest` or an owned
`ChatRequest`; also `request.prefix_digest()`) returns a 64-character lowercase
BLAKE3 hex digest over this canonical JSON preimage:

```json
{"schema":"qat.prefix.v1","system":[{"content":"...","role":"system"}],"tools":[ /* cloud tool JSON, sorted by name */ ]}
```

* `system` = top-level `ChatRequest::system` (if set) followed by the contiguous
  leading `role = "system"` messages. Later system messages are conversation
  content and are not part of the prefix.
* `tools` = the same canonical, name-sorted, duplicate-collapsed declarations
  that are sent to the cloud.
* Canonical JSON is emitted with recursively sorted object keys and no
  whitespace, so schema key order and `serde_json` map ordering cannot change
  the digest.
* **Excluded**: user/assistant/tool turns, `temperature`, `max_tokens`,
  `model`. Re-ordering tools, changing generation controls, or appending
  conversation turns keeps the digest stable; changing system content or a tool
  declaration changes it.

Helpers: `prefix_preimage`, `same_prefix`, `sorted_tool_specs`,
`stable_system_prefix`, `canonical_json`, `PREFIX_DIGEST_SCHEMA`.

---

## Local ONNX backends

### Environment, loading and DirectML → CPU fallback

`HybridRouter::new` initialises **one process-wide** ONNX Runtime environment
(`ort::init().with_name("qat-router")`, lazily shared by every router and
standalone `WhisperRecognizer`; ONNX Runtime permits only one environment per
process). Then it attempts, in order, `embedding.onnx`, `anomaly.onnx`,
`whisper_encoder.onnx`, `whisper_decoder.onnx` from `local_model_dir`.

* Missing file → `ModelState::Absent`, never an error.
* File exists but fails to load / fails contract validation → `ModelState::Failed`
  with `error`, and the corresponding fallback is used.
* On Windows each session is first created with the DirectML execution
  provider. If DirectML registration or session creation fails, the same model
  is loaded on CPU and the fallback is recorded. Mixed outcomes are possible:
  `directml_active == true` and `cpu_fallback_used == true` at the same time
  (one model on DirectML, another on CPU). The per-model
  `ModelBackendStatus::execution_provider` says which one each session uses.
* Without the ORT environment or any models, construction still succeeds and
  the hashing embedder, statistical anomaly model and `ModelUnavailable`
  Whisper path are used.

`LocalBackendReport` fields (serializable JSON, `#[serde(rename_all = "snake_case")]`):

| Field | Meaning |
| --- | --- |
| `model_dir` | directory inspected |
| `ort_runtime_available`, `ort_runtime_error`, `ort_version` | environment state |
| `directml_build_supported` | linked ONNX Runtime exposes the DirectML EP |
| `directml_attempted`, `directml_active`, `cpu_fallback_used`, `cpu_fallback_reason` | EP outcome |
| `embedding_backend` | `onnx:embedding.onnx` or `hashing-trick:blake3-384` |
| `anomaly_backend` | `onnx:anomaly.onnx` or `statistical:online-token-rarity` |
| `embedding`, `anomaly`, `whisper_encoder`, `whisper_decoder` | `ModelBackendStatus { file, path, state, execution_provider, fallback_reason, inputs, outputs, error }` |
| `whisper_available` | both sessions loaded and contract supported |
| `notes` | human-readable initialisation notes |

Helpers: `ort_available()`, `embedding_onnx_loaded()`, `anomaly_onnx_loaded()`,
`whisper_ready()`, `active_execution_provider()` (`"directml"` / `"cpu"` /
`"none"`), `loaded_models()`.

Observed on the QAT Windows build: `directml_build_supported = true`,
`directml_attempted = true`; in the verification run for the generated-ONNX
fixtures, the `OneHot` decoder loaded on DirectML while the `Identity`-based
models hit ONNX Runtime's `DmlGraphFusionHelper` failure and fell back to CPU —
both paths are recorded in the report. DirectML availability and graph support
depend on the machine's GPU/driver.

### `embedding.onnx`

The router sends an `Identity`-compatible 384-d vector through the model and
L2-normalises the result. If inference fails at runtime, `embed` silently falls
back to hashing (the report reflects load-time state). Two supported contracts
are auto-detected from session inputs unless `embedding.meta.json` selects
`mode`:

**Feature mode** (no tokenizer needed)

* one `Float32` input (default name `features`; override with
  `features_input`) of shape `[1, 384]` (or dynamic) receiving the normalised
  hashing vector;
* output `embedding` / `sentence_embedding` / `output` (or `output_name` /
  first output) with shape `[1, 384]` or `[384]`, or `[1, seq, 384]`
  (mean/CLS pooled).

**Token mode** (WordPiece)

* `input_ids: int64 [1, seq]`, optional `attention_mask: int64 [1, seq]`,
  optional `token_type_ids: int64 [1, seq]` (zero-filled); no other inputs;
* a WordPiece vocabulary `vocab.txt` (one token per line) or `vocab.json`
  (token → id) in the model directory; lowest-id matching can be provided in
  meta via `vocab_file`;
* output `[1, 384]`, `[384]`, or `[1, seq, 384]`; rank-3 outputs are pooled
  with `pooling: "mean"` (default) or `"cls"`;
* WordPiece settings: `max_length` (default 512), `lowercase` (default true),
  special tokens resolved from `[CLS]`/`<s>`/`<|startoftext|>`,
  `[SEP]`/`</s>`/`<|endoftext|>`, `[UNK]`/`<unk>`/`<|unk|>` or overridden by
  `cls_token`, `sep_token`, `unk_token` (token string or integer id).

`embedding.meta.json` keys (all optional): `mode` (`auto|features|tokens`),
`features_input`, `input_ids_name`, `attention_mask_name`, `vocab_file`,
`output_name`, `pooling`, `dim` (must be 384), `max_length`, `lowercase`,
`cls_token`, `sep_token`, `unk_token`.

Example:

```json
{ "mode": "tokens", "vocab_file": "vocab.txt", "output_name": "last_hidden_state", "pooling": "mean", "max_length": 512 }
```

### `anomaly.onnx`

* One `Float32` input (default name `features`; override `input_name`) of shape
  `[1, 384]` (or `[384]`) receiving the normalised hashing embedding of the log
  line.
* One output (default first; override `output_name`). A scalar / one-element
  tensor is used directly; for multi-element outputs the element at
  `positive_index` is used, defaulting to the **last** element (so a 2-class
  `[normal, anomaly]` softmax works).
* `activation`: `"sigmoid"` (default) applies `sigmoid(raw)`; `"none"` /
  `"raw"` / `"probability"` clamps the output to `[0, 1]`.
* `threshold`: decision threshold on the resulting score, default `0.5`.
* Score is always `[0, 1]`; `backend` is `onnx:anomaly.onnx`. Runtime failure
  falls back to the statistical model.

`anomaly.meta.json` keys: `input_name`, `output_name`, `activation`,
`positive_index`, `threshold`.

**Statistical fallback** (`statistical:online-token-rarity`):

* Tokeniser lowercases, replaces IPv4 addresses → `ipaddr`, UUIDs → `uuid`,
  `0x…` hex → `hex`, and digit runs → `<num>`, so variable literals do not
  create spurious novelty.
* Category: normal baseline corpus of 49 common Linux/Windows/QAT log lines
  learned at construction (`BASELINE_LOGS`).
* Score = `0.40 * template_novelty + 0.35 * unknown_token_mass +
  0.15 * token_rarity + 0.10 * unknown_ratio`, where template novelty is
  `1 - max LCS similarity` against known normal templates, unknown-token mass
  saturates `1 - exp(-unknown_count / 2.5)`, and token rarity is the mean
  smoothed negative log-probability normalised by the maximum surprise.
* Decision threshold `0.55`; a line scores `0.0` and is not an anomaly when it
  yields no tokens.
* Online learning: lines classified **normal** update document frequencies and
  the template set (capped at 512 templates) so recurring benign formats stop
  looking novel; lines classified **anomalous** are not absorbed, so repeated
  attacks remain visible. `score()` is read-only; `observe()` / `router.score_log_anomaly`
  learn after scoring.

`StatisticalAnomalyModel::new()` can be used standalone; `observe`, `score`,
`learned_lines`, `template_count`, `threshold` are public.

### `whisper_encoder.onnx` + `whisper_decoder.onnx`

`WhisperRecognizer::new(model_dir)` and `HybridRouter::whisper()` expose:

* `encode(&WhisperFeatures) -> Result<WhisperEncoderOutput, RouterError>` —
  feeds `[1, n_mels, n_frames]` float32 to the encoder input (`input_features`
  by default) and returns the selected float output (`last_hidden_state`,
  `encoder_hidden_states`, `output`, first output, or `encoder_output`).
* `decode(&WhisperEncoderOutput, tokens: &[i64]) -> Result<WhisperDecoderOutput, RouterError>`
  — feeds `input_ids` and `encoder_hidden_states` and returns the last-position
  logits, full logits shape and greedy argmax token.
* `transcribe(&WhisperFeatures) -> Result<WhisperTranscript, RouterError>` —
  encoder pass then greedy decoder loop until `eos_token` or
  `max_decode_tokens`; returns token ids, optional text, decode steps, encoder
  shape and `stopped_on_eos`.
* `is_available()`, `has_vocab()`, `encoder_status()`, `decoder_status()`,
  `compatibility_error()`, `model_dir()`.

Honest scope and limits:

* The caller supplies log-mel features; there is **no PCM/WAV → mel front-end**.
* Supported decoder contract: `input_ids: int64 [1, seq]` +
  `encoder_hidden_states: float32 [1, frames, d_model]` → `logits [1, seq, vocab]`.
  Decoders requiring `past_key_values.*` (cached exports) are rejected with a
  compatibility error; no inputs are invented.
* Greedy argmax only (no beam search, sampling, timestamp rules, suppression
  lists or `no_speech` thresholds).
* `text` is `Some` only when a Whisper BPE vocabulary JSON (`whisper_vocab.json`,
  or `vocab_file` in meta) is available. Array form (id → token) or object form
  (token → id) is accepted; GPT-2 byte-level tokens are decoded and `<|…|>`
  special tokens skipped. Without a vocabulary, only the real token ids are
  returned (`text: None`). No transcript is ever synthesised.
* If either model file is missing (or loading fails / the contract is
  unsupported), `transcribe` and `encode` return `RouterError::ModelUnavailable`
  with a description; construction still succeeds.

`whisper.meta.json` keys (all optional; defaults follow Whisper conventions):
`n_mels` (80), `n_frames` (3000), `start_tokens` (`[50258, 50259, 50359, 50363]`
= `<|startoftranscript|><|en|><|transcribe|><|notimestamps|>`), `eos_token`
(50257), `max_decode_tokens` (64, max 4096), `encoder_input` (`input_features`),
`encoder_output`, `decoder_input_ids` (`input_ids`),
`decoder_encoder_hidden_states` (`encoder_hidden_states`),
`decoder_logits_output`, `vocab_file`.

Example:

```json
{
  "n_mels": 80,
  "n_frames": 3000,
  "start_tokens": [50258, 50259, 50359, 50363],
  "eos_token": 50257,
  "max_decode_tokens": 64,
  "vocab_file": "whisper_vocab.json"
}
```

---

## API map (contract + extensions)

Contract exports:

* `RouterConfig { endpoint, api_key, model, local_model_dir, force_local, timeout_secs, probe_addr }`
  — `Default`, `from_env()`, `from_lookup(|key| Option<String>)` (pure testable variant)
* `RouteDecision::{Cloud{endpoint, model}, Local{reason}}`, `LocalReason`
* `ChatMessage { role, content, tool_call_id? }`
* `ToolSpec { name, description, parameters }`
* `ToolCall { id, name, arguments }` — `arguments: serde_json::Value`
* `ChatRequest` — `messages`, `system: Option<String>`, `tools`, `temperature`,
  `max_tokens`, `model` (builder fields beyond the minimum contract)
* `ChatResponse { content, tool_calls, finish_reason, route, usage? }`,
  `Usage { prompt_tokens, completion_tokens, total_tokens }`
* `HybridRouter::new(RouterConfig) -> Result<HybridRouter, RouterError>`
* `HybridRouter::route`, `async refresh_connectivity`, `set_air_gap(bool)`,
  `async complete(ChatRequest)`, `embed(&str)`, `score_log_anomaly(&str)`,
  `backend_report()`
* `LocalBackendReport`, `ModelBackendStatus`, `ModelState`
* `WhisperRecognizer`, `WhisperFeatures`, `WhisperEncoderOutput`,
  `WhisperDecoderOutput`, `WhisperTranscript`
* `prefix_digest(request)`, `build_cloud_request(model, &request)` (free
  functions; also `router.build_cloud_request(&request)`)
* `AnomalyScore { score, is_anomaly, backend }`

Extensions: `ChatRequest::system`/`model`, builder methods, `hybrid_router`
accessors (`config`, `is_air_gap`, `last_connectivity`, `embedding_backend`,
`anomaly_backend`, `whisper`, `transcribe`), `cloud::{parse_cloud_response,
validate_chat_request, resolve_model, canonical_json helpers}`, `embedding::{EMBEDDING_DIM,
HASHING_BACKEND, hashing_embedding, cosine_similarity, normalize_vector}`,
`anomaly::{StatisticalAnomalyModel, STATISTICAL_BACKEND, STATISTICAL_THRESHOLD}`,
`ort_backend::{directml_build_supported, ...}`, `prefix::{...}`.

Signature notes / deviations:

* `prefix_digest` accepts `impl Borrow<ChatRequest>` (by reference or by value).
* `ToolCall.arguments` is parsed JSON (`serde_json::Value`), not the raw string.
* `ChatResponse.finish_reason` is a `String` (`"local_survival"` for the offline
  brief); `usage` is `Option<Usage>`.
* `WhisperRecognizer::transcribe` takes `&WhisperFeatures` (log-mel tensor), not
  audio bytes; see above.
* `HybridRouter::route().Cloud.endpoint` is the configured endpoint string;
  `complete` posts to `config.chat_completions_url()` (base URLs are resolved).
* `RouterConfig::default().local_model_dir` is empty; `HybridRouter::new`
  resolves empty to `"models"`.

---

## Tests

`cargo test -p qat-router` runs entirely offline:

* **Unit (28)**: config parsing (`from_lookup`), endpoint/probe resolution,
  loopback detection, prefix digest stability/canonicalisation and schema key
  order, tool sorting, tokeniser normalisation, baseline non-anomalies,
  obvious anomalies, online learning, empty-line handling, hashing embedding
  determinism/normalisation/similarity, WordPiece tokenisation + truncation,
  vector pooling, Whisper feature validation/vocab decoding/argmax/meta
  defaults, missing-model `ModelUnavailable`.
* **Router integration (20)** in `tests/router_integration.rs`:
  * forced-local route returns a deterministic brief and never touches a
    listener bound on the configured endpoint;
  * air-gap blocks both completion and `refresh_connectivity` (no socket);
  * connectivity probe reports a reachable listener and a closed port
    (`Offline`);
  * cloud route over a **real local TCP HTTP server**: captures
    `POST /v1/chat/completions`, `Authorization: Bearer …`, JSON body
    (system + user messages, sorted tools, temperature, max_tokens) and parses
    a response with two parallel tool calls + usage;
  * HTTP 503 / malformed 200 / closed port all fall back to local survival with
    the mapped reason; transport failure marks offline; HTTP failure does not;
  * parallel tool-call parsing variants (invalid JSON preserved, missing id,
    legacy `function_call`, content parts, missing choices → `CloudProtocol`);
  * request validation, wire-type serialization/round-trip, `Send + Sync`
    sharing under `Arc`, second live router reuses the shared ORT environment,
    corrupt optional model files degrade to fallbacks.
* **Generated ONNX fixtures (3)** in `tests/onnx_fixtures.rs`: hand-built valid
  ONNX protobuf graphs exercise real ORT sessions:
  * Identity feature embedding equals the hashing vector after normalisation;
  * Identity anomaly output → sigmoid of the last feature;
  * OneHot token embedding through a WordPiece `vocab.txt` with mean pooling;
  * Identity Whisper encoder + OneHot Whisper decoder greedy loop → token ids
    `[1, 1]`, vocab text `" hi hi"`, `decode_steps = 2`;
  * contract-invalid models are reported `Failed` and fall back.

---

## Caveats

* No streaming/SSE completions, no `reasoning_content`, no `response_format`,
  no multimodal content, and no `tool_calls` field on `ChatMessage` history
  (contract shape). Parallel tool calls are returned in `ChatResponse`.
* Local survival is a deterministic structured brief, not an LLM. There is no
  local chat model in this crate.
* ONNX runtime failures after load silently fall back (`embed` → hashing,
  `score_log_anomaly` → statistical). `backend_report()` describes the
  load-time decision; it is captured at construction.
* ONNX Runtime allows one environment per process. If another library created
  an ORT environment first, `HybridRouter::new` reports
  `ort_runtime_available = false` and uses the fallbacks.
* `ort`'s workspace `download-binaries` feature needs a TLS backend for its
  `ureq` downloader; this crate's `Cargo.toml` adds the `tls-native` feature to
  the workspace `ort` dependency (`ort = { workspace = true, features = ["tls-native"] }`).
  No root manifest change was made.
* `Cargo.lock` at the workspace root was updated by cargo for the new
  dependencies (shared generated file).
* Tool names are validated non-empty/unique, not against OpenAI's character
  set. `max_tokens`/temperature are validated but not clamped to provider
  limits.
* The anomaly baseline corpus and thresholds are fixed in source; tune
  `STATISTICAL_THRESHOLD` / ONNX `threshold` for a different environment.

## Files

`Cargo.toml`, `src/lib.rs`, `src/types.rs`, `src/config.rs`, `src/error.rs`,
`src/prefix.rs`, `src/cloud.rs`, `src/ort_backend.rs`, `src/embedding.rs`,
`src/anomaly.rs`, `src/whisper.rs`, `src/router.rs`, `src/meta.rs`,
`tests/router_integration.rs`, `tests/onnx_fixtures.rs`, `README.md`.
