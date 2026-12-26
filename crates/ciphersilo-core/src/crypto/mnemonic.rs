//! 24-word English BIP39 recovery mnemonic generation, encoding, and validation.

use bip39::{Language, Mnemonic};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::constants::{BIP39_WORD_COUNT, KEY_SIZE_BYTES};
use crate::error::CoreError;

/// Generates 256 bits of CSPRNG entropy and encodes it as a 24-word English BIP39 mnemonic.
pub fn generate_recovery_mnemonic() -> Result<Vec<String>, CoreError> {
    let mut entropy = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    OsRng.fill_bytes(entropy.as_mut());
    entropy_to_mnemonic(&entropy)
}

/// Encodes 32 bytes (256 bits) of raw entropy as a 24-word English BIP39 mnemonic.
pub fn entropy_to_mnemonic(entropy: &[u8; KEY_SIZE_BYTES]) -> Result<Vec<String>, CoreError> {
    let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy)
        .map_err(|e| CoreError::Internal(format!("BIP39 encoding failed: {e}")))?;
    Ok(mnemonic.words().map(str::to_owned).collect())
}

/// Normalizes and validates a 24-word English BIP39 mnemonic, returning its 32-byte entropy.
pub fn mnemonic_to_entropy(words: &[String]) -> Result<Zeroizing<[u8; KEY_SIZE_BYTES]>, CoreError> {
    if words.len() != BIP39_WORD_COUNT {
        return Err(CoreError::InvalidMnemonic);
    }

    let mut normalized = Vec::with_capacity(BIP39_WORD_COUNT);
    for word in words {
        let cleaned = word.trim().to_ascii_lowercase();
        if cleaned.is_empty() || cleaned.chars().any(char::is_whitespace) {
            return Err(CoreError::InvalidMnemonic);
        }
        normalized.push(cleaned);
    }

    let joined = Zeroizing::new(normalized.join(" "));
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, &joined)
        .map_err(|_| CoreError::InvalidMnemonic)?;
    if mnemonic.word_count() != BIP39_WORD_COUNT {
        return Err(CoreError::InvalidMnemonic);
    }

    let entropy_vec = Zeroizing::new(mnemonic.to_entropy());
    if entropy_vec.len() != KEY_SIZE_BYTES {
        return Err(CoreError::InvalidMnemonic);
    }

    let mut out = Zeroizing::new([0u8; KEY_SIZE_BYTES]);
    out.copy_from_slice(&entropy_vec);
    Ok(out)
}

/// Returns `true` if `words` is a valid 24-word English BIP39 mnemonic with valid checksum.
pub fn validate_recovery_mnemonic(words: &[String]) -> bool {
    mnemonic_to_entropy(words).is_ok()
}
