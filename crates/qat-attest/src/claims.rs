use std::collections::HashSet;
use std::fmt;

use ciborium::Value as CborValue;
use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};

use crate::error::{AttestError, Result};
use crate::hexbytes::{decode_hex_nonempty, HexBytes};

/// RFC 8392 / RFC 9711 claim labels used by this profile.
pub const CLAIM_ISS: i64 = 1;
pub const CLAIM_SUB: i64 = 2;
pub const CLAIM_AUD: i64 = 3;
pub const CLAIM_EXP: i64 = 4;
pub const CLAIM_NBF: i64 = 5;
pub const CLAIM_IAT: i64 = 6;
pub const CLAIM_CTI: i64 = 7;
pub const CLAIM_EAT_NONCE: i64 = 10;
pub const CLAIM_UEID: i64 = 256;
pub const CLAIM_OEMID: i64 = 258;
pub const CLAIM_HWMODEL: i64 = 259;
pub const CLAIM_HWVERSION: i64 = 260;
pub const CLAIM_DBGSTAT: i64 = 263;
/// Profile-specific measurement claim label (also accepted as text `measurement`).
pub const CLAIM_MEASUREMENT: i64 = 1000;
/// Profile-specific subject digest claim label (text `subject_digest` / `report_data`).
pub const CLAIM_SUBJECT_DIGEST: i64 = 1001;
/// Alias for [`CLAIM_SUBJECT_DIGEST`] (text `report_data`).
pub const CLAIM_REPORT_DATA: i64 = 1002;

/// CWT `aud` value: a single StringOrURI or a non-empty array of them.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

/// RFC 9711 section 4.2.9 `dbgstat` values.
///
/// The numeric wire values are:
/// - `0` = `enabled` (debug facilities are enabled; NOT acceptable);
/// - `1` = `disabled` (all debug facilities currently disabled);
/// - `2` = `disabled-since-boot`;
/// - `3` = `disabled-permanently`;
/// - `4` = `disabled-fully-and-permanently`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DebugStatus {
    Enabled,
    Disabled,
    DisabledSinceBoot,
    DisabledPermanently,
    DisabledFullyAndPermanently,
}

impl DebugStatus {
    pub const fn code(self) -> u8 {
        match self {
            Self::Enabled => 0,
            Self::Disabled => 1,
            Self::DisabledSinceBoot => 2,
            Self::DisabledPermanently => 3,
            Self::DisabledFullyAndPermanently => 4,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::DisabledSinceBoot => "disabled-since-boot",
            Self::DisabledPermanently => "disabled-permanently",
            Self::DisabledFullyAndPermanently => "disabled-fully-and-permanently",
        }
    }

    pub fn from_code(code: i64) -> Option<Self> {
        match code {
            0 => Some(Self::Enabled),
            1 => Some(Self::Disabled),
            2 => Some(Self::DisabledSinceBoot),
            3 => Some(Self::DisabledPermanently),
            4 => Some(Self::DisabledFullyAndPermanently),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "enabled" => Some(Self::Enabled),
            "disabled" => Some(Self::Disabled),
            "disabled-since-boot" => Some(Self::DisabledSinceBoot),
            "disabled-permanently" => Some(Self::DisabledPermanently),
            "disabled-fully-and-permanently" => Some(Self::DisabledFullyAndPermanently),
            _ => None,
        }
    }

    /// Explicit default allowlist: debug facilities are currently disabled
    /// (RFC 9711 `dbgstat` 1, 2, 3 or 4). Value 0 (`enabled`) is never allowed.
    pub const fn debug_disabled(self) -> bool {
        matches!(
            self,
            Self::Disabled
                | Self::DisabledSinceBoot
                | Self::DisabledPermanently
                | Self::DisabledFullyAndPermanently
        )
    }

    /// Stricter allowlist used by `--require-secure`: debug disabled since
    /// boot or permanently (RFC 9711 `dbgstat` 2, 3 or 4).
    pub const fn secure_disabled(self) -> bool {
        matches!(
            self,
            Self::DisabledSinceBoot | Self::DisabledPermanently | Self::DisabledFullyAndPermanently
        )
    }
}

impl Serialize for DebugStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.code())
    }
}

impl<'de> Deserialize<'de> for DebugStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Code(u8),
            Name(String),
        }

        match Repr::deserialize(deserializer)? {
            Repr::Code(code) => Self::from_code(i64::from(code))
                .ok_or_else(|| de::Error::custom("invalid dbgstat code")),
            Repr::Name(name) => Self::from_name(&name)
                .ok_or_else(|| de::Error::custom(format!("invalid dbgstat name: {name}"))),
        }
    }
}

impl fmt::Display for DebugStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({})", self.code(), self.name())
    }
}

/// Extracted, typed EAT/CWT claims. Unknown claims are ignored per RFC 9711.
/// Byte-string claims serialize as lowercase hex in JSON.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Claims {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cti: Option<HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ueid: Option<HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oemid: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hwmodel: Option<HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hwversion: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dbgstat: Option<DebugStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measurement: Option<HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_digest: Option<HexBytes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub report_data: Option<HexBytes>,
}

impl Claims {
    /// Canonical subject digest: `subject_digest` if present, else
    /// `report_data`.
    pub fn effective_subject_digest(&self) -> Option<&HexBytes> {
        self.subject_digest.as_ref().or(self.report_data.as_ref())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClaimSlot {
    Iss,
    Sub,
    Aud,
    Exp,
    Nbf,
    Iat,
    Cti,
    Nonce,
    Ueid,
    Oemid,
    Hwmodel,
    Hwversion,
    Dbgstat,
    Measurement,
    SubjectDigest,
    ReportData,
}

fn classify_key(key: &CborValue) -> Option<ClaimSlot> {
    match key {
        CborValue::Integer(number) => match i128::from(*number) {
            1 => Some(ClaimSlot::Iss),
            2 => Some(ClaimSlot::Sub),
            3 => Some(ClaimSlot::Aud),
            4 => Some(ClaimSlot::Exp),
            5 => Some(ClaimSlot::Nbf),
            6 => Some(ClaimSlot::Iat),
            7 => Some(ClaimSlot::Cti),
            10 => Some(ClaimSlot::Nonce),
            256 => Some(ClaimSlot::Ueid),
            258 => Some(ClaimSlot::Oemid),
            259 => Some(ClaimSlot::Hwmodel),
            260 => Some(ClaimSlot::Hwversion),
            263 => Some(ClaimSlot::Dbgstat),
            1000 => Some(ClaimSlot::Measurement),
            1001 => Some(ClaimSlot::SubjectDigest),
            1002 => Some(ClaimSlot::ReportData),
            _ => None,
        },
        CborValue::Text(text) => match text.as_str() {
            "iss" => Some(ClaimSlot::Iss),
            "sub" => Some(ClaimSlot::Sub),
            "aud" => Some(ClaimSlot::Aud),
            "exp" => Some(ClaimSlot::Exp),
            "nbf" => Some(ClaimSlot::Nbf),
            "iat" => Some(ClaimSlot::Iat),
            "cti" => Some(ClaimSlot::Cti),
            "eat_nonce" | "nonce" => Some(ClaimSlot::Nonce),
            "ueid" => Some(ClaimSlot::Ueid),
            "oemid" => Some(ClaimSlot::Oemid),
            "hwmodel" => Some(ClaimSlot::Hwmodel),
            "hwversion" => Some(ClaimSlot::Hwversion),
            "dbgstat" => Some(ClaimSlot::Dbgstat),
            "measurement" => Some(ClaimSlot::Measurement),
            "subject_digest" => Some(ClaimSlot::SubjectDigest),
            "report_data" => Some(ClaimSlot::ReportData),
            _ => None,
        },
        _ => None,
    }
}

fn describe_key(key: &CborValue) -> String {
    match key {
        CborValue::Integer(number) => i128::from(*number).to_string(),
        CborValue::Text(text) => format!("{text:?}"),
        _ => "<non-integer/non-text claim label>".to_string(),
    }
}

fn parse_integer(value: &CborValue, name: &str) -> Result<i64> {
    match value {
        CborValue::Integer(number) => i64::try_from(i128::from(*number))
            .map_err(|_| AttestError::new(format!("claim {name} is outside the i64 range"))),
        _ => Err(AttestError::new(format!(
            "claim {name} must be an integer (CWT NumericDate in seconds)"
        ))),
    }
}

fn parse_text(value: &CborValue, name: &str) -> Result<String> {
    match value {
        CborValue::Text(text) => Ok(text.clone()),
        _ => Err(AttestError::new(format!(
            "claim {name} must be a text string"
        ))),
    }
}

fn parse_audience(value: &CborValue) -> Result<Audience> {
    match value {
        CborValue::Text(text) => Ok(Audience::Single(text.clone())),
        CborValue::Array(items) if !items.is_empty() => {
            let mut audiences = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    CborValue::Text(text) => audiences.push(text.clone()),
                    _ => {
                        return Err(AttestError::new(
                            "claim aud array entries must be text strings",
                        ))
                    }
                }
            }
            Ok(Audience::Multiple(audiences))
        }
        _ => Err(AttestError::new(
            "claim aud must be a text string or a non-empty array of text strings",
        )),
    }
}

fn parse_bytes_claim(value: &CborValue, name: &str, allow_hex_text: bool) -> Result<HexBytes> {
    match value {
        CborValue::Bytes(bytes) if !bytes.is_empty() => Ok(HexBytes(bytes.clone())),
        CborValue::Text(text) if allow_hex_text => {
            decode_hex_nonempty(text).map(HexBytes).map_err(|error| {
                AttestError::new(format!("claim {name} hex text is invalid: {error}"))
            })
        }
        _ => {
            let expected = if allow_hex_text {
                "non-empty byte string or hex text"
            } else {
                "non-empty byte string"
            };
            Err(AttestError::new(format!(
                "claim {name} must be a {expected}"
            )))
        }
    }
}

fn cbor_to_json(value: &CborValue, name: &str) -> Result<serde_json::Value> {
    match value {
        CborValue::Integer(number) => {
            let number = i128::from(*number);
            if let Ok(value) = i64::try_from(number) {
                Ok(serde_json::json!(value))
            } else if let Ok(value) = u64::try_from(number) {
                Ok(serde_json::json!(value))
            } else {
                Err(AttestError::new(format!(
                    "claim {name} integer is out of JSON range"
                )))
            }
        }
        CborValue::Bytes(bytes) => Ok(serde_json::json!(hex::encode(bytes))),
        CborValue::Text(text) => Ok(serde_json::json!(text)),
        CborValue::Bool(value) => Ok(serde_json::json!(value)),
        CborValue::Null => Ok(serde_json::Value::Null),
        CborValue::Float(value) => serde_json::Number::from_f64(*value)
            .map(serde_json::Value::Number)
            .ok_or_else(|| AttestError::new(format!("claim {name} contains a non-JSON float"))),
        CborValue::Array(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(cbor_to_json(item, name)?);
            }
            Ok(serde_json::Value::Array(values))
        }
        CborValue::Map(_) | CborValue::Tag(_, _) => Err(AttestError::new(format!(
            "claim {name} contains an unsupported CBOR value"
        ))),
        _ => Err(AttestError::new(format!(
            "claim {name} contains an unsupported CBOR value"
        ))),
    }
}

fn parse_oemid(value: &CborValue) -> Result<serde_json::Value> {
    match value {
        CborValue::Integer(_) | CborValue::Bytes(_) | CborValue::Text(_) => {
            cbor_to_json(value, "oemid")
        }
        _ => Err(AttestError::new(
            "claim oemid must be an integer PEN, a byte string, or a text string",
        )),
    }
}

fn parse_hwversion(value: &CborValue) -> Result<serde_json::Value> {
    match value {
        CborValue::Text(_) | CborValue::Array(_) => cbor_to_json(value, "hwversion"),
        _ => Err(AttestError::new(
            "claim hwversion must be a text string or the RFC 9711 version array",
        )),
    }
}

fn parse_dbgstat(value: &CborValue) -> Result<DebugStatus> {
    match value {
        CborValue::Integer(number) => {
            let code = i64::try_from(i128::from(*number))
                .map_err(|_| AttestError::new("claim dbgstat code is out of range"))?;
            DebugStatus::from_code(code).ok_or_else(|| {
                AttestError::new(format!(
                    "claim dbgstat code {code} is not a registered RFC 9711 value (0..=4)"
                ))
            })
        }
        CborValue::Text(text) => DebugStatus::from_name(text).ok_or_else(|| {
            AttestError::new(format!(
                "claim dbgstat name {text:?} is not a registered RFC 9711 value"
            ))
        }),
        _ => Err(AttestError::new(
            "claim dbgstat must be an integer code or registered text name",
        )),
    }
}

/// Parse the CBOR claims map from a verified (or about-to-be-rejected)
/// COSE_Sign1 payload.
pub fn parse_claims(payload: &[u8]) -> Result<Claims> {
    let mut cursor = payload;
    let value: CborValue = ciborium::de::from_reader(&mut cursor)
        .map_err(|error| AttestError::new(format!("claims CBOR decode failed: {error}")))?;
    if !cursor.is_empty() {
        return Err(AttestError::new(format!(
            "trailing bytes in claims payload: {}",
            cursor.len()
        )));
    }
    let CborValue::Map(entries) = value else {
        return Err(AttestError::new("claims payload is not a CBOR map"));
    };

    let mut claims = Claims::default();
    let mut seen = HashSet::new();

    for (key, value) in &entries {
        let Some(slot) = classify_key(key) else {
            continue;
        };
        if !seen.insert(slot) {
            return Err(AttestError::new(format!(
                "duplicate claim key {}",
                describe_key(key)
            )));
        }

        match slot {
            ClaimSlot::Iss => claims.iss = Some(parse_text(value, "iss")?),
            ClaimSlot::Sub => claims.sub = Some(parse_text(value, "sub")?),
            ClaimSlot::Aud => claims.aud = Some(parse_audience(value)?),
            ClaimSlot::Exp => claims.exp = Some(parse_integer(value, "exp")?),
            ClaimSlot::Nbf => claims.nbf = Some(parse_integer(value, "nbf")?),
            ClaimSlot::Iat => claims.iat = Some(parse_integer(value, "iat")?),
            ClaimSlot::Cti => match value {
                CborValue::Bytes(bytes) => claims.cti = Some(HexBytes(bytes.clone())),
                _ => return Err(AttestError::new("claim cti must be a byte string")),
            },
            ClaimSlot::Nonce => {
                if matches!(value, CborValue::Array(_)) {
                    return Err(AttestError::new(
                        "eat_nonce arrays are not supported by this single-nonce profile",
                    ));
                }
                claims.nonce = Some(parse_bytes_claim(value, "eat_nonce", false)?);
            }
            ClaimSlot::Ueid => {
                claims.ueid = Some(parse_bytes_claim(value, "ueid", false)?);
            }
            ClaimSlot::Oemid => claims.oemid = Some(parse_oemid(value)?),
            ClaimSlot::Hwmodel => {
                claims.hwmodel = Some(parse_bytes_claim(value, "hwmodel", false)?);
            }
            ClaimSlot::Hwversion => claims.hwversion = Some(parse_hwversion(value)?),
            ClaimSlot::Dbgstat => claims.dbgstat = Some(parse_dbgstat(value)?),
            ClaimSlot::Measurement => {
                claims.measurement = Some(parse_bytes_claim(value, "measurement", true)?);
            }
            ClaimSlot::SubjectDigest => {
                claims.subject_digest = Some(parse_bytes_claim(value, "subject_digest", true)?);
            }
            ClaimSlot::ReportData => {
                claims.report_data = Some(parse_bytes_claim(value, "report_data", true)?);
            }
        }
    }

    if let (Some(subject_digest), Some(report_data)) = (&claims.subject_digest, &claims.report_data)
    {
        if subject_digest != report_data {
            return Err(AttestError::new(
                "subject_digest and report_data claims are both present but disagree",
            ));
        }
    }

    Ok(claims)
}
