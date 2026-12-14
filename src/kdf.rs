//! Key derivation from a password using scrypt.

use crate::format::{KEY_LEN, ScryptCost};
use scrypt::Params;

/// Derive a 256-bit AES key from `password` and `salt` using scrypt with the
/// given cost parameters.
///
/// Returns the key as an owned `Vec<u8>`; the caller should zero it after use.
pub fn derive_key(password: &[u8], salt: &[u8], cost: &ScryptCost) -> Vec<u8> {
    cost.validate().expect("cost validated by caller");
    let log_n = cost.n.trailing_zeros() as u8;
    let params = Params::new(log_n, cost.r, cost.p, KEY_LEN)
        .expect("cost validated by caller");
    let mut key = vec![0u8; KEY_LEN];
    scrypt::scrypt(password, salt, &params, &mut key).expect("scrypt derive");
    key
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::DEFAULT_SCYPT;

    #[test]
    fn deterministic_for_same_inputs() {
        let a = derive_key(b"pw", &[1u8; 16], &DEFAULT_SCYPT);
        let b = derive_key(b"pw", &[1u8; 16], &DEFAULT_SCYPT);
        assert_eq!(a, b);
    }

    #[test]
    fn different_passwords_differ() {
        let a = derive_key(b"pw", &[1u8; 16], &DEFAULT_SCYPT);
        let b = derive_key(b"other", &[1u8; 16], &DEFAULT_SCYPT);
        assert_ne!(a, b);
    }
}
