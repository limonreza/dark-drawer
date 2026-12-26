#![forbid(unsafe_code)]

//! Recovery mnemonic parsing and generation.
//!
//! Input validation follows `FORMAT.md` section 2.4: at most 4096 raw bytes,
//! ASCII letters and ASCII whitespace only, folded to single ASCII spaces,
//! exactly 24 English words, then the BIP39 checksum.

use bip39::{Language, Mnemonic};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::random::fill_random;
use crate::error::{Result, VaultError};
use crate::limits::MAX_RECOVERY_INPUT_BYTES;

const RECOVERY_WORDS: usize = 24;
const ENTROPY_BYTES: usize = 32;

/// Generate 256-bit recovery entropy from the OS CSPRNG.
pub fn generate_recovery_entropy() -> Result<Zeroizing<[u8; ENTROPY_BYTES]>> {
    let mut entropy = Zeroizing::new([0u8; ENTROPY_BYTES]);
    fill_random(&mut entropy[..])?;
    Ok(entropy)
}

/// Encode 256-bit entropy as a 24-word English BIP39 mnemonic.
pub fn mnemonic_from_entropy(entropy: &[u8; ENTROPY_BYTES]) -> Result<Zeroizing<String>> {
    let mnemonic =
        Mnemonic::from_entropy(entropy).map_err(|_| VaultError::InvalidRecoveryPhrase)?;
    if mnemonic.word_count() != RECOVERY_WORDS {
        return Err(VaultError::InvalidRecoveryPhrase);
    }
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Parse and validate a recovery phrase into 256-bit entropy.
///
/// The returned entropy is zeroized on drop. The crate's `Mnemonic` is also
/// dropped with the `zeroize` feature; unzeroized parser-stack temporaries in
/// the dependency are an accepted, documented limitation.
pub fn entropy_from_recovery_input(input: &[u8]) -> Result<Zeroizing<[u8; ENTROPY_BYTES]>> {
    if input.len() > MAX_RECOVERY_INPUT_BYTES {
        return Err(VaultError::InvalidRecoveryPhrase);
    }
    if input.is_empty() {
        return Err(VaultError::InvalidRecoveryPhrase);
    }
    for &byte in input {
        if !(byte.is_ascii_alphabetic() || is_ascii_whitespace(byte)) {
            return Err(VaultError::InvalidRecoveryPhrase);
        }
    }

    let mut normalized = Zeroizing::new(String::new());
    let mut word_count = 0usize;
    for word in input
        .split(|&byte| is_ascii_whitespace(byte))
        .filter(|word| !word.is_empty())
    {
        word_count = word_count
            .checked_add(1)
            .ok_or(VaultError::InvalidRecoveryPhrase)?;
        if word_count > RECOVERY_WORDS {
            return Err(VaultError::InvalidRecoveryPhrase);
        }
        if word_count > 1 {
            normalized.push(' ');
        }
        for &byte in word {
            normalized.push(byte as char);
        }
    }
    if word_count != RECOVERY_WORDS {
        return Err(VaultError::InvalidRecoveryPhrase);
    }

    let mnemonic = Mnemonic::parse_in_normalized(Language::English, normalized.as_str())
        .map_err(|_| VaultError::InvalidRecoveryPhrase)?;
    if mnemonic.word_count() != RECOVERY_WORDS {
        return Err(VaultError::InvalidRecoveryPhrase);
    }
    let (array, length) = mnemonic.to_entropy_array();
    let mut array = array;
    let result = if length == ENTROPY_BYTES {
        let mut entropy = [0u8; ENTROPY_BYTES];
        entropy.copy_from_slice(&array[..ENTROPY_BYTES]);
        Ok(Zeroizing::new(entropy))
    } else {
        Err(VaultError::InvalidRecoveryPhrase)
    };
    array.zeroize();
    result
}

fn is_ascii_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}
