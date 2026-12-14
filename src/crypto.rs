//! AES-256-GCM encryption of the compressed archive.

use crate::format::{container_header_bytes, container_parse, ScryptCost, SALT_LEN, IV_LEN};
use crate::kdf::derive_key;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::Aes256Gcm;
use generic_array::typenum::{U12, U16, U32};
use generic_array::GenericArray;
use rand::RngCore;
use zeroize::Zeroize;

type Key = GenericArray<u8, U32>;
type Nonce = GenericArray<u8, U12>;
type Tag = GenericArray<u8, U16>;

/// Encrypt `plaintext` into a `.seal` container byte slice.
///
/// A random salt and IV are generated; the scrypt cost is recorded in the
/// header. The returned bytes are self-describing: header + salt + IV + tag +
/// ciphertext.
pub fn encrypt(
    plaintext: &[u8],
    password: &[u8],
    cost: &ScryptCost,
) -> crate::Result<Vec<u8>> {
    cost.validate().map_err(crate::CrateSealError::Scrypt)?;

    let mut rng = rand::thread_rng();
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);
    let mut iv = [0u8; IV_LEN];
    rng.fill_bytes(&mut iv);

    let mut key_bytes = derive_key(password, &salt, cost);
    let key = Key::from_slice(&key_bytes);

    let mut buf = plaintext.to_vec();
    let tag = Aes256Gcm::new(key)
        .encrypt_in_place_detached(Nonce::from_slice(&iv), &[], &mut buf)
        .expect("aes-gcm: in-place encrypt");

    key_bytes.zeroize();

    let mut out = container_header_bytes(cost, &salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(tag.as_slice());
    out.extend_from_slice(&buf);
    Ok(out)
}

/// Decrypt a `.seal` container back into the original plaintext.
pub fn decrypt(container: &[u8], password: &[u8]) -> crate::Result<Vec<u8>> {
    let (cost, salt, iv, tag, ciphertext) =
        container_parse(container).map_err(crate::CrateSealError::Container)?;

    let mut key_bytes = derive_key(password, &salt, &cost);
    let key = Key::from_slice(&key_bytes);

    let mut buf = ciphertext.to_vec();
    let result = Aes256Gcm::new(key).decrypt_in_place_detached(
        Nonce::from_slice(&iv),
        &[],
        &mut buf,
        Tag::from_slice(&tag),
    );
    key_bytes.zeroize();

    match result {
        Ok(()) => Ok(buf),
        Err(_) => Err(crate::CrateSealError::AuthFailed),
    }
}
