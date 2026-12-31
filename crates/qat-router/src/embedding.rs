//! Deterministic 384-dimensional text embeddings.
//!
//! Two backends exist:
//!
//! 1. **Hashing-trick embedder** (always available): BLAKE3-hashed word
//!    unigrams, word bigrams and character trigrams are feature-hashed into
//!    384 dimensions with signed accumulation, then L2-normalised. It is
//!    deterministic across processes and platforms and needs no files.
//! 2. **Optional ONNX embedder** (`embedding.onnx`): a real ORT session is
//!    run in either *feature* mode (consumes the 384-d hashing vector through
//!    a single float input, e.g. a trained projection) or *token* mode
//!    (consumes `input_ids` plus optional `attention_mask` from a WordPiece
//!    `vocab.txt`, mean- or CLS-pooled). See `README.md` for the exact model
//!    contract and `embedding.meta.json` keys. Any model failure falls back to
//!    the hashing embedder.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use ort::session::Session;
use ort::value::Tensor;
use serde_json::Value;

use crate::meta;
use crate::ort_backend::{float_input_names, input_shape, input_tensor_type, integer_input_names};

/// Fixed embedding width required by the public contract.
pub const EMBEDDING_DIM: usize = 384;
/// Identifier of the deterministic hashing fallback.
pub const HASHING_BACKEND: &str = "hashing-trick:blake3-384";
/// Optional sidecar describing the ONNX embedding model.
pub const EMBEDDING_META_FILE: &str = "embedding.meta.json";
/// Default WordPiece vocabulary file.
pub const EMBEDDING_VOCAB_FILE: &str = "vocab.txt";

/// Maximum number of input characters consumed by the hashing embedder.
/// Longer documents are deterministically truncated at a char boundary.
const MAX_EMBEDDING_CHARS: usize = 262_144;
/// Maximum number of word tokens consumed by the hashing embedder.
const MAX_EMBEDDING_TOKENS: usize = 32_768;

/// L2-normalise a vector in place and return the norm that was divided out.
///
/// If the vector is empty, contains non-finite values, or has zero norm, it is
/// replaced by a deterministic unit vector (`index 0 = 1.0`) and `0.0` is
/// returned.
pub fn normalize_vector(values: &mut [f32]) -> f32 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sum = 0.0f64;
    let mut finite = true;
    for value in values.iter() {
        if !value.is_finite() {
            finite = false;
            break;
        }
        let widened = f64::from(*value);
        sum += widened * widened;
    }
    if !finite {
        for value in values.iter_mut() {
            *value = 0.0;
        }
        values[0] = 1.0;
        return 0.0;
    }
    let norm = sum.sqrt();
    if norm <= f64::EPSILON {
        for value in values.iter_mut() {
            *value = 0.0;
        }
        values[0] = 1.0;
        return 0.0;
    }
    for value in values.iter_mut() {
        *value = (f64::from(*value) / norm) as f32;
    }
    norm as f32
}

/// Cosine similarity between two equal-length vectors (0.0 when mismatched or
/// when either vector has zero norm).
pub fn cosine_similarity(left: &[f32], right: &[f32]) -> f32 {
    if left.len() != right.len() || left.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut left_norm = 0.0f64;
    let mut right_norm = 0.0f64;
    for (a, b) in left.iter().zip(right.iter()) {
        let (a, b) = (f64::from(*a), f64::from(*b));
        dot += a * b;
        left_norm += a * a;
        right_norm += b * b;
    }
    let denominator = (left_norm * right_norm).sqrt();
    if denominator <= f64::EPSILON {
        0.0
    } else {
        (dot / denominator) as f32
    }
}

/// The canonical empty-text vector: a unit vector at a deterministic index.
fn empty_text_vector() -> Vec<f32> {
    let digest = blake3::hash(b"\0qat-empty-text\0");
    let bytes = digest.as_bytes();
    let mut index_bytes = [0u8; 8];
    index_bytes.copy_from_slice(&bytes[..8]);
    let index = (u64::from_le_bytes(index_bytes) as usize) % EMBEDDING_DIM;
    let mut vector = vec![0.0f32; EMBEDDING_DIM];
    vector[index] = 1.0;
    vector
}

/// Extract weighted hashing features from text.
///
/// * word unigrams — weight 1.0
/// * adjacent word bigrams — weight 0.6
/// * character trigrams of words with 4+ characters — weight 0.25
fn embedding_features(text: &str) -> Vec<(String, f32)> {
    let limited: String = text.chars().take(MAX_EMBEDDING_CHARS).collect();
    let lowered = limited.to_lowercase();
    let words: Vec<&str> = lowered
        .split(|character: char| !character.is_alphanumeric() && character != '_')
        .filter(|word| !word.is_empty())
        .take(MAX_EMBEDDING_TOKENS)
        .collect();

    let mut features: Vec<(String, f32)> = Vec::with_capacity(words.len() * 3);
    for word in &words {
        features.push((format!("w:{word}"), 1.0));
    }
    for pair in words.windows(2) {
        features.push((format!("b:{}|{}", pair[0], pair[1]), 0.6));
    }
    for word in &words {
        let characters: Vec<char> = word.chars().collect();
        if characters.len() >= 4 {
            for trigram in characters.windows(3) {
                let mut key = String::with_capacity(10);
                key.push_str("c:");
                key.extend(trigram);
                features.push((key, 0.25));
            }
        }
    }
    features
}

fn feature_index_sign(feature: &str) -> (usize, f32) {
    let digest = blake3::hash(feature.as_bytes());
    let bytes = digest.as_bytes();
    let mut index_bytes = [0u8; 8];
    index_bytes.copy_from_slice(&bytes[..8]);
    let index = (u64::from_le_bytes(index_bytes) as usize) % EMBEDDING_DIM;
    let sign = if bytes[8] & 1 == 0 { 1.0 } else { -1.0 };
    (index, sign)
}

/// Deterministic hashing-trick embedding: 384 dims, L2-normalised.
///
/// The same input always produces the same vector on every platform; an empty
/// input produces a deterministic unit vector rather than a zero vector.
pub fn hashing_embedding(text: &str) -> Vec<f32> {
    if text.trim().is_empty() {
        return empty_text_vector();
    }
    let mut accumulator = vec![0.0f64; EMBEDDING_DIM];
    let mut feature_count = 0usize;
    for (feature, weight) in embedding_features(text) {
        let (index, sign) = feature_index_sign(&feature);
        accumulator[index] += f64::from(sign * weight);
        feature_count += 1;
    }
    if feature_count == 0 {
        return empty_text_vector();
    }
    let mut vector: Vec<f32> = accumulator.iter().map(|value| *value as f32).collect();
    let norm = normalize_vector(&mut vector);
    if norm == 0.0 {
        return empty_text_vector();
    }
    vector
}

/// Pooling strategy for token-mode ONNX embedding outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pooling {
    Mean,
    Cls,
}

impl Pooling {
    fn parse(value: Option<String>) -> Result<Self, String> {
        match value.as_deref() {
            None | Some("mean") => Ok(Pooling::Mean),
            Some("cls") => Ok(Pooling::Cls),
            Some(other) => Err(format!(
                "embedding.meta.json: unsupported pooling `{other}` (expected `mean` or `cls`)"
            )),
        }
    }
}

enum EmbeddingMode {
    Features {
        input_name: String,
    },
    Tokens {
        input_ids_name: String,
        attention_mask_name: Option<String>,
        token_type_ids_name: Option<String>,
        tokenizer: WordPieceTokenizer,
        pooling: Pooling,
    },
}

struct EmbeddingSpec {
    mode: EmbeddingMode,
    output_name: Option<String>,
    dimension: usize,
}

/// A loaded, contract-validated ONNX embedding session.
pub(crate) struct EmbeddingModel {
    session: Mutex<Session>,
    spec: EmbeddingSpec,
}

impl EmbeddingModel {
    /// Validate an ONNX session against the embedding contract and build the
    /// runtime wrapper. Errors describe why the model cannot be used; the
    /// router records them and falls back to hashing.
    pub(crate) fn from_session(session: Session, model_dir: &Path) -> Result<Self, String> {
        let meta_value = crate::ort_backend::read_optional_json(model_dir, EMBEDDING_META_FILE)?
            .unwrap_or_else(|| serde_json::json!({}));
        if !meta_value.is_object() {
            return Err(format!("{EMBEDDING_META_FILE} must contain a JSON object"));
        }

        let inputs: Vec<String> = session
            .inputs()
            .iter()
            .map(|o| o.name().to_string())
            .collect();
        let outputs: Vec<String> = session
            .outputs()
            .iter()
            .map(|o| o.name().to_string())
            .collect();
        if outputs.is_empty() {
            return Err("embedding.onnx has no outputs".to_string());
        }

        let dimension = meta::usize_field(&meta_value, "dim").unwrap_or(EMBEDDING_DIM);
        if dimension != EMBEDDING_DIM {
            return Err(format!(
                "embedding.onnx must produce {EMBEDDING_DIM}-dimensional vectors; model metadata declares dim={dimension}"
            ));
        }

        let output_name = match meta::str_field(&meta_value, "output_name") {
            Some(name) => {
                if !outputs.iter().any(|candidate| candidate == &name) {
                    return Err(format!(
                        "embedding.meta.json: output `{name}` is not produced by embedding.onnx (outputs: {outputs:?})"
                    ));
                }
                Some(name)
            }
            None => {
                let preferred = [
                    "embedding",
                    "sentence_embedding",
                    "last_hidden_state",
                    "pooler_output",
                    "output",
                ];
                preferred
                    .iter()
                    .find(|candidate| outputs.iter().any(|name| name == *candidate))
                    .map(|name| (*name).to_string())
            }
        };

        let mode_meta = meta::str_field(&meta_value, "mode");
        let tokens_mode = match mode_meta.as_deref() {
            Some("tokens") => true,
            Some("features") => false,
            Some(other) => {
                return Err(format!(
                    "embedding.meta.json: unknown mode `{other}` (expected `auto`, `features` or `tokens`)"
                ));
            }
            None => inputs.iter().any(|name| name == "input_ids"),
        };

        let mode = if tokens_mode {
            build_token_mode(&session, &inputs, &meta_value, model_dir)?
        } else {
            build_feature_mode(&session, &inputs, &meta_value)?
        };

        Ok(Self {
            session: Mutex::new(session),
            spec: EmbeddingSpec {
                mode,
                output_name,
                dimension,
            },
        })
    }

    /// Run the ONNX embedding model and return an L2-normalised 384-d vector.
    pub(crate) fn embed(&self, text: &str) -> Result<Vec<f32>, String> {
        let hashed = hashing_embedding(text);
        let mut session = self
            .session
            .lock()
            .map_err(|_| "embedding session lock was poisoned".to_string())?;

        let raw = match &self.spec.mode {
            EmbeddingMode::Features { input_name } => {
                let tensor = Tensor::from_array((vec![1i64, EMBEDDING_DIM as i64], hashed.clone()))
                    .map_err(|error| {
                        format!("could not build embedding features tensor: {error}")
                    })?;
                let outputs = session
                    .run(ort::inputs![input_name.as_str() => tensor])
                    .map_err(|error| format!("embedding.onnx inference failed: {error}"))?;
                extract_output(
                    &outputs,
                    self.spec.output_name.as_deref(),
                    self.spec.dimension,
                    Pooling::Mean,
                )?
            }
            EmbeddingMode::Tokens {
                input_ids_name,
                attention_mask_name,
                token_type_ids_name,
                tokenizer,
                pooling,
            } => {
                let (ids, mask) = tokenizer.encode(text);
                let sequence = ids.len() as i64;
                let mut feeds: Vec<(String, ort::session::SessionInputValue<'_>)> = Vec::new();
                let ids_tensor = Tensor::from_array((vec![1i64, sequence], ids))
                    .map_err(|error| format!("could not build input_ids tensor: {error}"))?;
                feeds.push((input_ids_name.clone(), ids_tensor.into()));
                if let Some(name) = attention_mask_name {
                    let mask_tensor =
                        Tensor::from_array((vec![1i64, sequence], mask)).map_err(|error| {
                            format!("could not build attention_mask tensor: {error}")
                        })?;
                    feeds.push((name.clone(), mask_tensor.into()));
                }
                if let Some(name) = token_type_ids_name {
                    let zeros = vec![0i64; sequence.max(0) as usize];
                    let type_tensor =
                        Tensor::from_array((vec![1i64, sequence], zeros)).map_err(|error| {
                            format!("could not build token_type_ids tensor: {error}")
                        })?;
                    feeds.push((name.clone(), type_tensor.into()));
                }
                let outputs = session
                    .run(feeds)
                    .map_err(|error| format!("embedding.onnx inference failed: {error}"))?;
                extract_output(
                    &outputs,
                    self.spec.output_name.as_deref(),
                    self.spec.dimension,
                    *pooling,
                )?
            }
        };

        if raw.len() != self.spec.dimension {
            return Err(format!(
                "embedding.onnx returned {} values, expected {}",
                raw.len(),
                self.spec.dimension
            ));
        }
        if raw.iter().any(|value| !value.is_finite()) {
            return Err("embedding.onnx returned non-finite values".to_string());
        }
        let mut normalized = raw;
        let norm = normalize_vector(&mut normalized);
        if norm == 0.0 {
            return Err("embedding.onnx returned a zero vector".to_string());
        }
        Ok(normalized)
    }
}

fn build_feature_mode(
    session: &Session,
    inputs: &[String],
    meta_value: &Value,
) -> Result<EmbeddingMode, String> {
    if inputs.is_empty() {
        return Err("embedding.onnx has no inputs".to_string());
    }
    let float_inputs = float_input_names(session);
    let input_name = if let Some(name) = meta::str_field(meta_value, "features_input") {
        if !inputs.iter().any(|candidate| candidate == &name) {
            return Err(format!(
                "embedding.meta.json: features input `{name}` is not present in embedding.onnx (inputs: {inputs:?})"
            ));
        }
        name
    } else if inputs.iter().any(|name| name == "features") {
        "features".to_string()
    } else if inputs.iter().any(|name| name == "input") {
        "input".to_string()
    } else if float_inputs.len() == 1 {
        float_inputs[0].clone()
    } else {
        return Err(format!(
            "embedding.onnx: cannot choose the feature input automatically (inputs: {inputs:?}); set `features_input` in {EMBEDDING_META_FILE}"
        ));
    };

    let unsupported: Vec<&String> = inputs.iter().filter(|name| **name != input_name).collect();
    if !unsupported.is_empty() {
        return Err(format!(
            "embedding.onnx: feature mode supports exactly one input, found unsupported inputs {unsupported:?}"
        ));
    }
    match input_tensor_type(session, &input_name) {
        Some(ort::value::TensorElementType::Float32) => {}
        Some(other) => {
            return Err(format!(
                "embedding.onnx: feature input `{input_name}` has dtype {other:?}; expected Float32"
            ));
        }
        None => {
            return Err(format!(
                "embedding.onnx: feature input `{input_name}` is not a tensor"
            ));
        }
    }

    if let Some(shape) = input_shape(session, &input_name) {
        if shape.len() == 2 && shape[1] > 0 && shape[1] as usize != EMBEDDING_DIM {
            return Err(format!(
                "embedding.onnx: feature input `{input_name}` has width {}, expected {EMBEDDING_DIM}",
                shape[1]
            ));
        }
    }

    Ok(EmbeddingMode::Features { input_name })
}

fn build_token_mode(
    session: &Session,
    inputs: &[String],
    meta_value: &Value,
    model_dir: &Path,
) -> Result<EmbeddingMode, String> {
    let integer_inputs = integer_input_names(session);
    let input_ids_name = if let Some(name) = meta::str_field(meta_value, "input_ids_name") {
        if !inputs.iter().any(|candidate| candidate == &name) {
            return Err(format!(
                "embedding.meta.json: input_ids name `{name}` is not present in embedding.onnx (inputs: {inputs:?})"
            ));
        }
        name
    } else if inputs.iter().any(|name| name == "input_ids") {
        "input_ids".to_string()
    } else if integer_inputs.len() == 1 {
        integer_inputs[0].clone()
    } else {
        return Err(format!(
            "embedding.onnx: cannot locate `input_ids` among inputs {inputs:?}; set `mode: \"features\"` or name the input `input_ids`"
        ));
    };

    let require_int64 = |name: &str| -> Result<(), String> {
        match input_tensor_type(session, name) {
            Some(ort::value::TensorElementType::Int64) => Ok(()),
            Some(other) => Err(format!(
                "embedding.onnx: token input `{name}` has dtype {other:?}; only Int64 token inputs are supported"
            )),
            None => Err(format!("embedding.onnx: token input `{name}` is not a tensor")),
        }
    };
    require_int64(&input_ids_name)?;

    let attention_mask_name = match meta::str_field(meta_value, "attention_mask_name") {
        Some(name) => {
            if !inputs.iter().any(|candidate| candidate == &name) {
                return Err(format!(
                    "embedding.meta.json: attention mask input `{name}` is not present in embedding.onnx"
                ));
            }
            require_int64(&name)?;
            Some(name)
        }
        None => {
            if inputs.iter().any(|name| name == "attention_mask") {
                require_int64("attention_mask")?;
                Some("attention_mask".to_string())
            } else {
                None
            }
        }
    };

    let token_type_ids_name = if inputs.iter().any(|name| name == "token_type_ids") {
        require_int64("token_type_ids")?;
        Some("token_type_ids".to_string())
    } else {
        None
    };

    let unsupported: Vec<&String> = inputs
        .iter()
        .filter(|name| {
            **name != input_ids_name
                && attention_mask_name.as_deref() != Some(name.as_str())
                && token_type_ids_name.as_deref() != Some(name.as_str())
        })
        .collect();
    if !unsupported.is_empty() {
        return Err(format!(
            "embedding.onnx: token mode cannot feed inputs {unsupported:?}; use the feature mode contract or export a plain input_ids/attention_mask encoder"
        ));
    }

    let pooling = Pooling::parse(meta::str_field(meta_value, "pooling"))?;
    let tokenizer = WordPieceTokenizer::from_dir(model_dir, meta_value)?;

    Ok(EmbeddingMode::Tokens {
        input_ids_name,
        attention_mask_name,
        token_type_ids_name,
        tokenizer,
        pooling,
    })
}

fn extract_output(
    outputs: &ort::session::SessionOutputs<'_>,
    output_name: Option<&str>,
    dimension: usize,
    pooling: Pooling,
) -> Result<Vec<f32>, String> {
    let output = match output_name {
        Some(name) => outputs
            .get(name)
            .ok_or_else(|| format!("embedding.onnx did not return output `{name}`"))?,
        None => &outputs[0],
    };
    let (dims, values): (Vec<i64>, Vec<f32>) = match output.try_extract_tensor::<f32>() {
        Ok((shape, data)) => (shape.to_vec(), data.to_vec()),
        Err(first_error) => match output.try_extract_tensor::<f64>() {
            Ok((shape, data)) => (
                shape.to_vec(),
                data.iter().map(|value| *value as f32).collect(),
            ),
            Err(_) => {
                return Err(format!(
                    "embedding.onnx output is not a float tensor: {first_error}"
                ));
            }
        },
    };
    vector_from_output(&dims, &values, dimension, pooling)
}

fn vector_from_output(
    dims: &[i64],
    values: &[f32],
    dimension: usize,
    pooling: Pooling,
) -> Result<Vec<f32>, String> {
    match dims {
        [1, width] if *width as usize == dimension => {
            if values.len() < dimension {
                return Err(format!(
                    "embedding.onnx output has shape {dims:?} but only {} values",
                    values.len()
                ));
            }
            Ok(values[..dimension].to_vec())
        }
        [width] if *width as usize == dimension => Ok(values[..dimension].to_vec()),
        [1, sequence, hidden] if *hidden as usize == dimension => {
            let sequence = *sequence as usize;
            let hidden = *hidden as usize;
            if sequence == 0 {
                return Err("embedding.onnx returned an empty sequence".to_string());
            }
            if values.len() < sequence * hidden {
                return Err(format!(
                    "embedding.onnx output has shape {dims:?} but only {} values",
                    values.len()
                ));
            }
            match pooling {
                Pooling::Cls => Ok(values[..hidden].to_vec()),
                Pooling::Mean => {
                    let mut mean = vec![0.0f64; hidden];
                    for row in 0..sequence {
                        let start = row * hidden;
                        for (offset, slot) in mean.iter_mut().enumerate() {
                            *slot += f64::from(values[start + offset]);
                        }
                    }
                    let divisor = sequence as f64;
                    Ok(mean.iter().map(|value| (value / divisor) as f32).collect())
                }
            }
        }
        other => Err(format!(
            "embedding.onnx returned unsupported shape {other:?}; expected [1, {dimension}] or [1, seq, {dimension}]"
        )),
    }
}

/// Minimal WordPiece tokenizer for BERT-style `vocab.txt` / `vocab.json` files.
struct WordPieceTokenizer {
    vocab: HashMap<String, i64>,
    cls_id: i64,
    sep_id: i64,
    unk_id: i64,
    lowercase: bool,
    max_length: usize,
}

const MAX_WORDPIECE_INPUT_CHARS: usize = 100;

impl WordPieceTokenizer {
    fn from_dir(dir: &Path, meta_value: &Value) -> Result<Self, String> {
        let vocab_file = match meta::str_field(meta_value, "vocab_file") {
            Some(name) => name,
            None => {
                if dir.join(EMBEDDING_VOCAB_FILE).is_file() {
                    EMBEDDING_VOCAB_FILE.to_string()
                } else if dir.join("vocab.json").is_file() {
                    "vocab.json".to_string()
                } else {
                    return Err(format!(
                        "token-mode embedding.onnx requires a WordPiece vocabulary; expected `{}` or `vocab.json` next to the model",
                        dir.join(EMBEDDING_VOCAB_FILE).display()
                    ));
                }
            }
        };
        let vocab_path = dir.join(&vocab_file);
        let vocab = load_vocab(&vocab_path)?;
        if vocab.is_empty() {
            return Err(format!(
                "embedding vocabulary `{}` is empty",
                vocab_path.display()
            ));
        }

        let resolve = |meta_key: &str, candidates: &[&str]| -> Result<i64, String> {
            if let Some(specified) = meta::str_field(meta_value, meta_key) {
                if let Ok(id) = specified.parse::<i64>() {
                    return Ok(id);
                }
                if let Some(id) = vocab.get(&specified) {
                    return Ok(*id);
                }
                return Err(format!(
                    "embedding.meta.json: {meta_key} `{specified}` is neither a token in the vocabulary nor an integer id"
                ));
            }
            for candidate in candidates {
                if let Some(id) = vocab.get(*candidate) {
                    return Ok(*id);
                }
            }
            Err(format!(
                "embedding vocabulary `{}` lacks any of {candidates:?}; set the token names in {EMBEDDING_META_FILE}",
                vocab_path.display()
            ))
        };

        let cls_id = resolve("cls_token", &["[CLS]", "<s>", "<|startoftext|>"])?;
        let sep_id = resolve("sep_token", &["[SEP]", "</s>", "<|endoftext|>"])?;
        let unk_id = resolve("unk_token", &["[UNK]", "<unk>", "<|unk|>"])?;
        let lowercase = meta::bool_field(meta_value, "lowercase").unwrap_or(true);
        let max_length = meta::usize_field(meta_value, "max_length")
            .unwrap_or(512)
            .max(2);

        Ok(Self {
            vocab,
            cls_id,
            sep_id,
            unk_id,
            lowercase,
            max_length,
        })
    }

    /// Encode text to `(input_ids, attention_mask)`, both length
    /// `min(max_length, 2 + pieces)`.
    fn encode(&self, text: &str) -> (Vec<i64>, Vec<i64>) {
        let normalized = if self.lowercase {
            text.to_lowercase()
        } else {
            text.to_string()
        };

        let mut pieces: Vec<i64> = Vec::new();
        let mut current = String::new();
        let flush = |current: &mut String, pieces: &mut Vec<i64>| {
            if current.is_empty() {
                return;
            }
            self.tokenize_word(current, pieces);
            current.clear();
        };

        for character in normalized.chars() {
            if character.is_alphanumeric() {
                current.push(character);
            } else if character.is_whitespace() {
                flush(&mut current, &mut pieces);
            } else {
                flush(&mut current, &mut pieces);
                let single = character.to_string();
                match self.vocab.get(&single) {
                    Some(id) => pieces.push(*id),
                    None => pieces.push(self.unk_id),
                }
            }
        }
        flush(&mut current, &mut pieces);

        let budget = self.max_length.saturating_sub(2);
        if pieces.len() > budget {
            pieces.truncate(budget);
        }
        let mut ids = Vec::with_capacity(pieces.len() + 2);
        ids.push(self.cls_id);
        ids.extend(pieces);
        ids.push(self.sep_id);
        let mask = vec![1i64; ids.len()];
        (ids, mask)
    }

    fn tokenize_word(&self, word: &str, pieces: &mut Vec<i64>) {
        let characters: Vec<char> = word.chars().collect();
        if characters.len() > MAX_WORDPIECE_INPUT_CHARS {
            pieces.push(self.unk_id);
            return;
        }
        let mut start = 0usize;
        let mut word_pieces: Vec<i64> = Vec::new();
        while start < characters.len() {
            let mut end = characters.len();
            let mut found: Option<(i64, usize)> = None;
            while start < end {
                let mut candidate = String::new();
                if start > 0 {
                    candidate.push_str("##");
                }
                candidate.extend(&characters[start..end]);
                if let Some(id) = self.vocab.get(&candidate) {
                    found = Some((*id, end));
                    break;
                }
                end -= 1;
            }
            match found {
                Some((id, next)) => {
                    word_pieces.push(id);
                    start = next;
                }
                None => {
                    word_pieces.clear();
                    word_pieces.push(self.unk_id);
                    break;
                }
            }
        }
        pieces.extend(word_pieces);
    }
}

fn load_vocab(path: &Path) -> Result<HashMap<String, i64>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("could not read vocabulary `{}`: {error}", path.display()))?;
    let mut vocab = HashMap::new();
    if path
        .extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.eq_ignore_ascii_case("json"))
        .unwrap_or(false)
    {
        let value: Value = serde_json::from_str(&text)
            .map_err(|error| format!("invalid JSON vocabulary `{}`: {error}", path.display()))?;
        let object = value.as_object().ok_or_else(|| {
            format!(
                "vocabulary `{}` must be a JSON object mapping tokens to ids",
                path.display()
            )
        })?;
        for (token, id) in object {
            let id = id
                .as_i64()
                .or_else(|| id.as_str().and_then(|text| text.parse::<i64>().ok()))
                .ok_or_else(|| {
                    format!(
                        "vocabulary `{}`: token `{token}` has a non-integer id",
                        path.display()
                    )
                })?;
            vocab.insert(token.clone(), id);
        }
    } else {
        let mut next_id = 0i64;
        for line in text.lines() {
            let token = line.trim_end_matches('\r');
            if token.is_empty() {
                continue;
            }
            vocab.insert(token.to_string(), next_id);
            next_id += 1;
        }
    }
    Ok(vocab)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashing_embedding_is_deterministic_and_normalized() {
        let first = hashing_embedding("sshd accepted publickey for alice from 192.0.2.10");
        let second = hashing_embedding("sshd accepted publickey for alice from 192.0.2.10");
        assert_eq!(first.len(), EMBEDDING_DIM);
        assert_eq!(first, second);
        let norm: f32 = first.iter().map(|value| value * value).sum::<f32>().sqrt();
        assert!((norm - 1.0).abs() < 1e-5, "norm was {norm}");
        assert!(first.iter().all(|value| value.is_finite()));
        assert!(first.iter().any(|value| *value != 0.0));
    }

    #[test]
    fn related_texts_are_closer_than_unrelated_texts() {
        let auth = hashing_embedding("sshd accepted publickey for alice from 192.0.2.10");
        let auth_paraphrase =
            hashing_embedding("sshd accepted publickey for alice from 192.0.2.11");
        let kernel = hashing_embedding("kernel panic corrupted stack pointer in module");
        let sim_related = cosine_similarity(&auth, &auth_paraphrase);
        let sim_unrelated = cosine_similarity(&auth, &kernel);
        assert!(
            sim_related > sim_unrelated + 0.2,
            "related {sim_related} vs unrelated {sim_unrelated}"
        );
        assert!((sim_related - 1.0).abs() < 0.2 || sim_related > 0.6);
    }

    #[test]
    fn empty_and_punctuation_only_inputs_produce_unit_vectors() {
        for input in ["", "   ", "!!! ???"] {
            let vector = hashing_embedding(input);
            assert_eq!(vector.len(), EMBEDDING_DIM);
            let norm: f32 = vector.iter().map(|value| value * value).sum::<f32>().sqrt();
            assert!((norm - 1.0).abs() < 1e-5);
        }
        assert_eq!(hashing_embedding(""), hashing_embedding(""));
    }

    #[test]
    fn normalize_vector_handles_zero_and_non_finite() {
        let mut values = vec![3.0f32, 4.0];
        assert!((normalize_vector(&mut values) - 5.0).abs() < 1e-5);
        assert!((values[0] - 0.6).abs() < 1e-6);
        assert!((values[1] - 0.8).abs() < 1e-6);

        let mut zero = vec![0.0f32; 4];
        assert_eq!(normalize_vector(&mut zero), 0.0);
        assert_eq!(zero, vec![1.0, 0.0, 0.0, 0.0]);

        let mut broken = vec![f32::NAN, 1.0, 2.0];
        assert_eq!(normalize_vector(&mut broken), 0.0);
        assert_eq!(broken, vec![1.0, 0.0, 0.0]);
    }

    #[test]
    fn wordpiece_tokenizer_matches_bert_style_vocab() {
        let dir = tempfile::tempdir().expect("tempdir");
        let vocab = "[PAD]\n[UNK]\n[CLS]\n[SEP]\nhello\nworld\n##s\nplay\n##ing\n,\n";
        std::fs::write(dir.path().join("vocab.txt"), vocab).expect("write vocab");
        let tokenizer =
            WordPieceTokenizer::from_dir(dir.path(), &serde_json::json!({})).expect("tokenizer");
        let (ids, mask) = tokenizer.encode("Hello worlds, playing!");
        assert_eq!(ids.len(), mask.len());
        assert_eq!(ids[0], 2, "[CLS] first");
        assert_eq!(*ids.last().unwrap(), 3, "[SEP] last");
        assert!(mask.iter().all(|value| *value == 1));
        // hello -> 4, world + ##s -> 5, 6, "," -> 9, playing -> play + ##ing -> 7, 8, "!" -> [UNK] -> 1
        assert_eq!(ids, vec![2, 4, 5, 6, 9, 7, 8, 1, 3]);

        let (empty_ids, empty_mask) = tokenizer.encode("   ");
        assert_eq!(empty_ids, vec![2, 3]);
        assert_eq!(empty_mask, vec![1, 1]);
    }

    #[test]
    fn wordpiece_truncates_to_max_length() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("vocab.txt"), "[UNK]\n[CLS]\n[SEP]\na\nb\n")
            .expect("write vocab");
        let tokenizer =
            WordPieceTokenizer::from_dir(dir.path(), &serde_json::json!({"max_length": 4}))
                .expect("tokenizer");
        let (ids, mask) = tokenizer.encode("a b a b a b a b");
        assert_eq!(ids.len(), 4);
        assert_eq!(mask.len(), 4);
        assert_eq!(ids[0], 1);
        assert_eq!(ids[3], 2);
    }

    #[test]
    fn vector_from_output_handles_rank_two_three_and_bad_shapes() {
        let dim = 4usize;
        let flat = vec![1.0f32, 2.0, 3.0, 4.0];
        assert_eq!(
            vector_from_output(&[1, 4], &flat, dim, Pooling::Mean).unwrap(),
            flat
        );
        let seq = vec![1.0f32, 1.0, 1.0, 1.0, 3.0, 3.0, 3.0, 3.0];
        assert_eq!(
            vector_from_output(&[1, 2, 4], &seq, dim, Pooling::Mean).unwrap(),
            vec![2.0, 2.0, 2.0, 2.0]
        );
        assert_eq!(
            vector_from_output(&[1, 2, 4], &seq, dim, Pooling::Cls).unwrap(),
            vec![1.0, 1.0, 1.0, 1.0]
        );
        assert!(vector_from_output(&[1, 5], &vec![0.0; 5], dim, Pooling::Mean).is_err());
        assert!(vector_from_output(&[2, 4], &vec![0.0; 8], dim, Pooling::Mean).is_err());
    }
}
