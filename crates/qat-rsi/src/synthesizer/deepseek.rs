//! DeepSeek synthesis worker backed by a real `HybridRouter::complete` call.
//!
//! The worker sends the WIT contract, the guest scaffold, the operation
//! semantics and concrete input/output examples, then extracts the first
//! fenced `rust`/`rs` code block from the completion. Nothing is mounted until
//! the extracted source compiles and passes the sandbox tests.

use std::sync::Arc;

use qat_router::{ChatMessage, ChatRequest, HybridRouter, RouteDecision};

use crate::builder::{validate_guest_source, TEMPLATE_LIB_RS};
use crate::error::RsiError;
use crate::synthesizer::{
    SynthesisBackend, SynthesisFuture, SynthesisOutcome, SynthesisRequest, Synthesizer,
};

/// Default completion budget for a tool source (roughly a few hundred lines).
pub const DEFAULT_MAX_TOKENS: u32 = 8192;

/// Build the system prompt: WIT contract, guest constraints, scaffold.
pub fn synthesis_system_prompt() -> String {
    let mut prompt = String::new();
    prompt.push_str(
        "You are QAT's Rust tool synthesis worker. Emit exactly one complete Rust source file for a WebAssembly component tool.\n\n",
    );
    prompt.push_str("Required WIT world (package qat:tool@0.1.0):\n```wit\n");
    prompt.push_str(crate::builder::TEMPLATE_WIT);
    prompt.push_str("\n```\n\nHard requirements:\n");
    prompt.push_str("- Target `wasm32-wasip2`, crate-type cdylib, crate attributes `#![no_std]` and `#![no_main]`.\n");
    prompt.push_str("- Use `wit_bindgen::generate!({ path: \"wit/tool.wit\", world: \"tool\" });`; implement `impl Guest for Tool { fn run(input: String) -> String { ... } }`; end with `export!(Tool);`.\n");
    prompt.push_str("- Only `core` and `alloc` are available. Do not use `std`, external crates, filesystem, network, environment, clocks, randomness, threads, or any WIT imports.\n");
    prompt.push_str("- Keep the supplied ABI scaffold (allocator, `cabi_realloc`, panic handler, bindgen invocation) unchanged; replace the `run` body and add private helper functions only if needed.\n");
    prompt.push_str("- `run` must be deterministic and total: never panic. Invalid input returns an output beginning with `error: ` as specified by the operation semantics.\n");
    prompt.push_str(
        "- The compiled component must export exactly the WIT `run` export and import nothing.\n",
    );
    prompt.push_str("- Output ONLY one fenced ```rust code block containing the complete source. No prose before or after it.\n\n");
    prompt.push_str("Scaffold to preserve (first source block is the template; replace its marked `run` body):\n```rust\n");
    prompt.push_str(TEMPLATE_LIB_RS);
    prompt.push_str("\n```\n");
    prompt
}

/// Build the user prompt from the request and its sandbox test cases.
pub fn synthesis_user_prompt(request: &SynthesisRequest) -> Result<String, RsiError> {
    let cases = request.test_cases()?;
    let mut prompt = String::new();
    prompt.push_str(&format!("Tool name: {}\n", request.tool_name));
    prompt.push_str(&format!("Tool version: {}\n", request.version));
    prompt.push_str(&format!("Description: {}\n", request.description));
    prompt.push_str(&format!("Operation: {}\n", request.operation.kind()));
    prompt.push_str("Operation semantics:\n");
    prompt.push_str(&request.operation.description());
    prompt.push_str("\n\nRequired input -> output behavior (JSON-quoted strings):\n");
    for case in cases.iter().take(32) {
        prompt.push_str(&format!(
            "- {} => {}\n",
            serde_json::to_string(&case.input)?,
            serde_json::to_string(&case.expected)?
        ));
    }
    if cases.len() > 32 {
        prompt.push_str(&format!("- ... ({} more test cases)\n", cases.len() - 32));
    }
    if !request.constraints.is_empty() {
        prompt.push_str("\nAdditional constraints:\n");
        for constraint in &request.constraints {
            prompt.push_str(&format!("- {constraint}\n"));
        }
    }
    prompt.push_str(
        "\nReturn the complete Rust source file in a single fenced ```rust block. It will be compiled with `cargo build --target wasm32-wasip2 --release --locked` and must pass every behavior case above.\n",
    );
    Ok(prompt)
}

/// Extract the first fenced `rust` or `rs` code block from a completion.
///
/// A bare (language-less) fenced block is accepted as a last resort. Prose
/// around the fence is ignored. An unclosed fence or a response with no fence
/// is a typed synthesis error so the caller can fall back honestly.
pub fn extract_fenced_rust_code(content: &str) -> Result<String, RsiError> {
    struct Block {
        language: String,
        lines: Vec<String>,
    }
    let mut blocks: Vec<Block> = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for line in content.lines() {
        let trimmed = line.trim_start();
        if let Some((language, lines)) = current.as_mut() {
            if trimmed.starts_with("```") {
                blocks.push(Block {
                    language: language.clone(),
                    lines: std::mem::take(lines),
                });
                current = None;
            } else {
                lines.push(line.to_string());
            }
        } else if trimmed.starts_with("```") {
            let info = trimmed.trim_start_matches('`').trim();
            let language = info
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            current = Some((language, Vec::new()));
        }
    }
    if current.is_some() {
        return Err(RsiError::Synthesis(
            "model response ended inside an unclosed fenced code block".to_string(),
        ));
    }
    let selected = blocks
        .iter()
        .find(|block| matches!(block.language.as_str(), "rust" | "rs"))
        .or_else(|| blocks.iter().find(|block| block.language.is_empty()))
        .ok_or_else(|| {
            RsiError::Synthesis(
                "model response did not contain a fenced Rust code block".to_string(),
            )
        })?;
    let code = selected.lines.join("\n").trim().to_string();
    if code.is_empty() {
        return Err(RsiError::Synthesis(
            "model response contained an empty fenced code block".to_string(),
        ));
    }
    Ok(code)
}

/// A real synthesis worker that calls `HybridRouter::complete`.
pub struct DeepSeekSynthesizer {
    router: Arc<HybridRouter>,
    model: Option<String>,
    max_tokens: u32,
}

impl DeepSeekSynthesizer {
    /// Create a worker over the runtime's hybrid router.
    pub fn new(router: Arc<HybridRouter>) -> Self {
        Self {
            router,
            model: None,
            max_tokens: DEFAULT_MAX_TOKENS,
        }
    }

    /// Override the router's default model for this worker.
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Override the completion token budget.
    pub fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = max_tokens;
        self
    }

    /// Build the OpenAI-compatible chat request sent to the router.
    pub fn build_chat_request(&self, request: &SynthesisRequest) -> Result<ChatRequest, RsiError> {
        request.validate()?;
        Ok(ChatRequest {
            system: Some(synthesis_system_prompt()),
            messages: vec![ChatMessage::user(synthesis_user_prompt(request)?)],
            temperature: Some(0.0),
            max_tokens: Some(self.max_tokens),
            model: self.model.clone(),
            ..ChatRequest::default()
        })
    }

    /// Call `HybridRouter::complete`, extract and statically validate source.
    pub async fn synthesize_remote(
        &self,
        request: &SynthesisRequest,
    ) -> Result<SynthesisOutcome, RsiError> {
        let chat_request = self.build_chat_request(request)?;
        let response = self.router.complete(chat_request).await.map_err(|error| {
            RsiError::Synthesis(format!("HybridRouter::complete failed: {error}"))
        })?;
        let model = match &response.route {
            RouteDecision::Cloud { model, .. } => model.clone(),
            RouteDecision::Local { reason } => {
                return Err(RsiError::Synthesis(format!(
                    "HybridRouter::complete fell back to the local survival path ({}); no model-generated source is available",
                    reason.as_str()
                )));
            }
        };
        let source = extract_fenced_rust_code(&response.content)?;
        validate_guest_source(&source)?;
        let mut notes = vec![
            format!(
                "HybridRouter::complete returned a cloud completion (finish_reason={})",
                response.finish_reason
            ),
            "source parsed from a fenced Rust code block".to_string(),
        ];
        if let Some(usage) = &response.usage {
            notes.push(format!(
                "usage: prompt_tokens={} completion_tokens={} total_tokens={}",
                usage.prompt_tokens, usage.completion_tokens, usage.total_tokens
            ));
        }
        Ok(SynthesisOutcome {
            tool_name: request.tool_name.clone(),
            version: request.version.clone(),
            operation: request.operation.clone(),
            source,
            backend: SynthesisBackend::DeepSeek,
            model: Some(model),
            fallback_reason: None,
            notes,
        })
    }
}

impl Synthesizer for DeepSeekSynthesizer {
    fn name(&self) -> &'static str {
        "deepseek"
    }

    fn synthesize<'a>(&'a self, request: &'a SynthesisRequest) -> SynthesisFuture<'a> {
        Box::pin(self.synthesize_remote(request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations::ToolOperation;

    #[test]
    fn fenced_code_extraction_prefers_rust_blocks() {
        let content = "Here is a sketch:\n```text\nnot rust\n```\nAnd the tool:\n```rust\n#![no_std]\nfn run(input: String) -> String { input }\n```\nDone.";
        let code = extract_fenced_rust_code(content).unwrap();
        assert!(code.starts_with("#![no_std]"));
        assert!(!code.contains("not rust"));

        let content = "```rs\nfn run() {}\n```";
        assert_eq!(extract_fenced_rust_code(content).unwrap(), "fn run() {}");

        let content = "```\nfn run() {}\n```";
        assert_eq!(extract_fenced_rust_code(content).unwrap(), "fn run() {}");
    }

    #[test]
    fn fenced_code_extraction_rejects_missing_or_unclosed_fences() {
        assert!(extract_fenced_rust_code("no code here").is_err());
        assert!(extract_fenced_rust_code("```rust\nfn run() {}").is_err());
        assert!(extract_fenced_rust_code("```rust\n\n```").is_err());
        assert!(extract_fenced_rust_code("```python\nprint(1)\n```").is_err());
    }

    #[test]
    fn prompts_carry_wit_scaffold_semantics_and_examples() {
        let request =
            SynthesisRequest::new("hex-demo", "Decode hex to text", ToolOperation::HexDecode);
        let system = synthesis_system_prompt();
        assert!(system.contains("world tool"));
        assert!(system.contains("export!(Tool);"));
        assert!(system.contains("cabi_realloc"));
        assert!(system.contains("#![no_std]"));

        let user = synthesis_user_prompt(&request).unwrap();
        assert!(user.contains("hex_decode"));
        assert!(user.contains("\"68656c6c6f\" => \"hello\""));
        assert!(user.contains("error: invalid hex digit"));
    }
}
