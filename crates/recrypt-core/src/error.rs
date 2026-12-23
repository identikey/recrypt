use thiserror::Error;

#[derive(Error, Debug)]
pub enum CoreError {
    #[error("PRE backend error: {0}")]
    PreBackend(#[from] PreError),

    #[error("Signature error: {0}")]
    Signature(String),

    #[error("Encryption failed: {0}")]
    Encryption(String),

    #[error("Decryption failed: {0}")]
    Decryption(String),

    #[error("Verification failed: {0}")]
    Verification(String),

    #[error("Invalid key: {0}")]
    InvalidKey(String),

    #[error("FFI error: {0}")]
    Ffi(#[from] recrypt_ffi::error::FfiError),

    #[error("File too large: {size} bytes exceeds maximum of {max} bytes")]
    FileTooLarge { size: u64, max: u64 },

    #[error("Integrity check failed: ciphertext or outboard has been tampered with")]
    IntegrityCheckFailed,

    #[error("Range out of bounds: requested range exceeds plaintext size {plaintext_size}")]
    RangeOutOfBounds { plaintext_size: u64 },

    /// Caller-supplied length does not match the size inside trusted key material,
    /// or the signed root does not match the root presented for this call.
    #[error("Ciphertext metadata does not match trusted key material")]
    MetadataMismatch,

    /// The proof window is not a bounded run of whole 16 KiB groups, or the
    /// requested slice is outside the authorized groups.
    #[error("Proof window is outside the authorized 16 KiB group bounds")]
    ProofWindowBounds,

    #[error("Proof stream exceeds the {max} byte bound")]
    ProofTooLarge { max: u64 },

    /// A verified leaf starts at a different ciphertext offset than the
    /// authorized group window.
    #[error("Verified leaf offset does not match the authorized window")]
    OffsetMismatch,

    #[error("Proof does not cover the requested range")]
    ProofCoverage,

    #[error("Trailing bytes after the verified proof")]
    TrailingProofBytes,
}

pub type CoreResult<T> = Result<T, CoreError>;

/// Errors from PRE operations
#[derive(Error, Debug)]
pub enum PreError {
    #[error("Key generation failed: {0}")]
    KeyGeneration(String),

    #[error("Encryption failed: {0}")]
    Encryption(String),

    #[error("Decryption failed: {0}")]
    Decryption(String),

    #[error("Recryption failed: {0}")]
    Recryption(String),

    #[error("Recrypt key generation failed: {0}")]
    RecryptKeyGeneration(String),

    #[error("Serialization failed: {0}")]
    Serialization(String),

    #[error("Deserialization failed: {0}")]
    Deserialization(String),

    #[error("Invalid key material: {0}")]
    InvalidKey(String),

    #[error("Backend not available: {0}")]
    BackendUnavailable(String),
}

pub type PreResult<T> = Result<T, PreError>;
