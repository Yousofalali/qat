//! SOFTWARE TEST ATTESTERS ONLY — NOT HARDWARE TEE.
//!
//! Every fixture in this module is signed by a software-held key generated
//! deterministically inside the test process. These helpers exist to exercise
//! parsing, signature verification, claim appraisal and binding export; they
//! are not hardware attestation evidence, quotes, endorsement chains or
//! vendor-rooted TEE fixtures.

#![allow(dead_code)]

use ciborium::Value as CborValue;
use coset::{
    iana, AsCborValue, CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder,
    TaggedCborSerializable,
};
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use p256::ecdsa::SigningKey as P256SigningKey;
use qat_attest::{AttestationAlgorithm, DebugStatus, TrustKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTag {
    Bare,
    Tag18,
    Tag61,
    Tag61Tag18,
}

#[derive(Debug, Clone)]
pub struct FixtureClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub aud_as_array: bool,
    pub exp: Option<i64>,
    pub nbf: Option<i64>,
    pub iat: Option<i64>,
    pub cti: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ueid: Vec<u8>,
    pub oemid: i64,
    pub hwmodel: Vec<u8>,
    pub hwversion: Vec<String>,
    pub dbgstat: Option<i64>,
    pub dbgstat_as_text: bool,
    pub measurement: Vec<u8>,
    pub subject_digest: Vec<u8>,
    pub textual_custom_keys: bool,
    pub use_report_data_alias: bool,
    pub digest_values_as_hex_text: bool,
}

impl FixtureClaims {
    pub fn valid(now: i64, nonce: &[u8], measurement: &[u8], subject_digest: &[u8]) -> Self {
        Self {
            iss: "https://software-test-attester.invalid/qat".to_string(),
            sub: "qat-ati-software-fixture".to_string(),
            aud: vec!["qat-receipt".to_string()],
            aud_as_array: false,
            exp: Some(now + 3600),
            nbf: Some(now - 60),
            iat: Some(now - 60),
            cti: vec![0xc7; 16],
            nonce: nonce.to_vec(),
            ueid: vec![
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
                0x0f, 0x10,
            ],
            oemid: 32473,
            hwmodel: b"QAT-SW-MODEL".to_vec(),
            hwversion: vec!["1.0.0".to_string(), "semver".to_string()],
            dbgstat: Some(2),
            dbgstat_as_text: false,
            measurement: measurement.to_vec(),
            subject_digest: subject_digest.to_vec(),
            textual_custom_keys: false,
            use_report_data_alias: false,
            digest_values_as_hex_text: false,
        }
    }

    pub fn to_cbor(&self) -> CborValue {
        let integer = |value: i64| CborValue::Integer(value.into());
        let mut entries = Vec::new();

        entries.push((integer(1), CborValue::Text(self.iss.clone())));
        entries.push((integer(2), CborValue::Text(self.sub.clone())));
        let aud_value = if self.aud_as_array {
            CborValue::Array(
                self.aud
                    .iter()
                    .map(|item| CborValue::Text(item.clone()))
                    .collect(),
            )
        } else {
            CborValue::Text(self.aud.first().cloned().unwrap_or_default())
        };
        entries.push((integer(3), aud_value));
        if let Some(exp) = self.exp {
            entries.push((integer(4), integer(exp)));
        }
        if let Some(nbf) = self.nbf {
            entries.push((integer(5), integer(nbf)));
        }
        if let Some(iat) = self.iat {
            entries.push((integer(6), integer(iat)));
        }
        entries.push((integer(7), CborValue::Bytes(self.cti.clone())));
        entries.push((integer(10), CborValue::Bytes(self.nonce.clone())));
        entries.push((integer(256), CborValue::Bytes(self.ueid.clone())));
        entries.push((integer(258), integer(self.oemid)));
        entries.push((integer(259), CborValue::Bytes(self.hwmodel.clone())));
        entries.push((
            integer(260),
            CborValue::Array(
                self.hwversion
                    .iter()
                    .map(|item| CborValue::Text(item.clone()))
                    .collect(),
            ),
        ));
        if let Some(dbgstat) = self.dbgstat {
            let value = if self.dbgstat_as_text {
                let name = DebugStatus::from_code(dbgstat)
                    .map(DebugStatus::name)
                    .unwrap_or("invalid-dbgstat");
                CborValue::Text(name.to_string())
            } else {
                integer(dbgstat)
            };
            entries.push((integer(263), value));
        }

        let measurement_value = if self.digest_values_as_hex_text {
            CborValue::Text(hex::encode(&self.measurement))
        } else {
            CborValue::Bytes(self.measurement.clone())
        };
        let digest_value = if self.digest_values_as_hex_text {
            CborValue::Text(hex::encode(&self.subject_digest))
        } else {
            CborValue::Bytes(self.subject_digest.clone())
        };
        let measurement_key = if self.textual_custom_keys {
            CborValue::Text("measurement".to_string())
        } else {
            integer(1000)
        };
        entries.push((measurement_key, measurement_value));

        let (digest_key, digest_key_int) = if self.use_report_data_alias {
            ("report_data", 1002)
        } else {
            ("subject_digest", 1001)
        };
        let digest_key = if self.textual_custom_keys {
            CborValue::Text(digest_key.to_string())
        } else {
            integer(digest_key_int)
        };
        entries.push((digest_key, digest_value));

        CborValue::Map(entries)
    }

    pub fn payload(&self) -> Vec<u8> {
        encode_cbor(&self.to_cbor())
    }
}

pub fn encode_cbor(value: &CborValue) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes).expect("CBOR test fixture serialization");
    bytes
}

pub enum SoftwareSigner {
    Es256(P256SigningKey),
    EdDsa(Ed25519SigningKey),
}

/// Software-only test attester. Holds a test private key in process memory
/// and signs CBOR claims into COSE_Sign1. This is NOT a TEE and provides no
/// hardware-backed isolation or attestation root.
pub struct SoftwareAttester {
    algorithm: AttestationAlgorithm,
    signer: SoftwareSigner,
}

impl SoftwareAttester {
    pub fn es256(seed: [u8; 32]) -> Self {
        let signer = P256SigningKey::from_slice(&seed).expect("valid P-256 test seed");
        Self {
            algorithm: AttestationAlgorithm::Es256,
            signer: SoftwareSigner::Es256(signer),
        }
    }

    pub fn eddsa(seed: [u8; 32]) -> Self {
        let signer = Ed25519SigningKey::from_bytes(&seed);
        Self {
            algorithm: AttestationAlgorithm::EdDsa,
            signer: SoftwareSigner::EdDsa(signer),
        }
    }

    pub fn algorithm(&self) -> AttestationAlgorithm {
        self.algorithm
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        match &self.signer {
            SoftwareSigner::Es256(signer) => {
                let point = signer.verifying_key().to_sec1_point(false);
                point.as_ref().to_vec()
            }
            SoftwareSigner::EdDsa(signer) => signer.verifying_key().to_bytes().to_vec(),
        }
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    pub fn trust_key(&self) -> TrustKey {
        TrustKey::from_bytes(self.algorithm, &self.public_key_bytes())
            .expect("software fixture public key must parse")
    }

    fn sign_tbs(&self, tbs: &[u8]) -> Vec<u8> {
        match &self.signer {
            SoftwareSigner::Es256(signer) => {
                use p256::ecdsa::signature::Signer as _;
                let signature: p256::ecdsa::Signature = signer.sign(tbs);
                signature.to_bytes().to_vec()
            }
            SoftwareSigner::EdDsa(signer) => {
                use ed25519_dalek::Signer as _;
                let signature: ed25519_dalek::Signature = signer.sign(tbs);
                signature.to_bytes().to_vec()
            }
        }
    }

    pub fn sign_payload(&self, payload: &[u8], protected_alg: iana::Algorithm) -> CoseSign1 {
        let protected = HeaderBuilder::new().algorithm(protected_alg).build();
        CoseSign1Builder::new()
            .protected(protected)
            .payload(payload.to_vec())
            .create_signature(b"", |tbs| self.sign_tbs(tbs))
            .build()
    }

    pub fn sign_payload_with_empty_protected(&self, payload: &[u8]) -> CoseSign1 {
        let protected = HeaderBuilder::new().build();
        CoseSign1Builder::new()
            .protected(protected)
            .payload(payload.to_vec())
            .create_signature(b"", |tbs| self.sign_tbs(tbs))
            .build()
    }

    pub fn sign_claims(&self, claims: &FixtureClaims) -> CoseSign1 {
        self.sign_payload(&claims.payload(), self.algorithm.cose_algorithm())
    }

    pub fn sign_payload_with_wrong_alg(
        &self,
        payload: &[u8],
        protected_alg: iana::Algorithm,
    ) -> CoseSign1 {
        self.sign_payload(payload, protected_alg)
    }

    pub fn sign_token(&self, claims: &FixtureClaims, tag: TokenTag) -> Vec<u8> {
        encode_sign1(self.sign_claims(claims), tag)
    }
}

pub fn encode_sign1(sign1: CoseSign1, tag: TokenTag) -> Vec<u8> {
    match tag {
        TokenTag::Bare => sign1.to_vec().expect("bare COSE_Sign1 serialization"),
        TokenTag::Tag18 => sign1
            .to_tagged_vec()
            .expect("tag-18 COSE_Sign1 serialization"),
        TokenTag::Tag61 => encode_cbor(&CborValue::Tag(
            61,
            Box::new(sign1.to_cbor_value().expect("COSE_Sign1 to CBOR value")),
        )),
        TokenTag::Tag61Tag18 => encode_cbor(&CborValue::Tag(
            61,
            Box::new(CborValue::Tag(
                18,
                Box::new(sign1.to_cbor_value().expect("COSE_Sign1 to CBOR value")),
            )),
        )),
    }
}

pub fn encode_with_outer_tag(sign1: CoseSign1, tag: u64) -> Vec<u8> {
    encode_cbor(&CborValue::Tag(
        tag,
        Box::new(sign1.to_cbor_value().expect("COSE_Sign1 to CBOR value")),
    ))
}

pub fn issue_codes(appraisal: &qat_attest::Appraisal) -> Vec<&str> {
    appraisal
        .issues
        .iter()
        .map(|issue| issue.code.as_str())
        .collect()
}

pub fn valid_fixture(now: i64) -> (FixtureClaims, Vec<u8>, Vec<u8>, Vec<u8>) {
    let nonce = vec![0x11; 32];
    let measurement = vec![0x22; 32];
    let subject_digest = vec![0x33; 48];
    let claims = FixtureClaims::valid(now, &nonce, &measurement, &subject_digest);
    (claims, nonce, measurement, subject_digest)
}
