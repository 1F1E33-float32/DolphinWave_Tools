//! Crypto helpers matching the native request envelope.

use aes::Aes128;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

use crate::error::{NetworkError, Result};

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// Encryption and signing material used by the native client path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoKeys {
    aes_key: [u8; 16],
    hmac_key: [u8; 32],
}

impl CryptoKeys {
    /// Creates the key material observed in `GameStart_Req`.
    #[must_use]
    pub fn game_start() -> Self {
        let mut aes_key = [0_u8; 16];
        aes_key.copy_from_slice(b"T6y_LPS,|2QZdM)R");

        let mut hmac_key = [0_u8; 32];
        hmac_key.copy_from_slice(b"b.dhc#pNnp/t3Tw~TxEK-LAwYtFGPs)j");

        Self { aes_key, hmac_key }
    }

    /// Encrypts bytes with AES-128-CBC and PKCS#7 padding.
    ///
    /// # Errors
    ///
    /// Returns an error if the key or IV cannot initialize the cipher.
    pub fn encrypt(&self, plaintext: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>> {
        let cipher = Aes128CbcEnc::new_from_slices(&self.aes_key, iv).map_err(|_| NetworkError::Crypto("invalid aes key or iv"))?;
        Ok(cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext))
    }

    /// Decrypts bytes with AES-128-CBC and PKCS#7 padding.
    ///
    /// # Errors
    ///
    /// Returns an error if the key or IV cannot initialize the cipher, or
    /// padding validation fails.
    pub fn decrypt(&self, ciphertext: &[u8], iv: &[u8; 16]) -> Result<Vec<u8>> {
        let cipher = Aes128CbcDec::new_from_slices(&self.aes_key, iv).map_err(|_| NetworkError::Crypto("invalid aes key or iv"))?;
        cipher.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| NetworkError::Crypto("invalid aes padding"))
    }

    /// Computes request sugar bytes from IV, random key, and plaintext body.
    ///
    /// The output is `iv || random_key || hmac_sha256(random_key || plaintext_body)`.
    ///
    /// # Errors
    ///
    /// Returns an error if HMAC initialization fails.
    pub fn request_sugar_bytes(&self, iv: &[u8; 16], random_key: &[u8; 16], plaintext_body: &[u8]) -> Result<Vec<u8>> {
        let digest = self.hmac_digest(random_key, plaintext_body)?;

        let mut sugar = Vec::with_capacity(iv.len() + random_key.len() + digest.len());
        sugar.extend_from_slice(iv);
        sugar.extend_from_slice(random_key);
        sugar.extend_from_slice(&digest);
        Ok(sugar)
    }

    /// Computes the native HMAC over `random_key || body`.
    ///
    /// # Errors
    ///
    /// Returns an error if HMAC initialization fails.
    pub fn hmac_digest(&self, random_key: &[u8; 16], body: &[u8]) -> Result<[u8; 32]> {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).map_err(|_| NetworkError::Crypto("invalid hmac key"))?;
        mac.update(random_key);
        mac.update(body);
        Ok(mac.finalize().into_bytes().into())
    }
}

/// Generates 16 random bytes for the request IV/key material.
#[must_use]
pub fn random_key() -> [u8; 16] {
    let mut key = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    key
}

/// Encodes bytes as standard base64.
#[must_use]
pub fn to_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes standard base64 bytes.
///
/// # Errors
///
/// Returns an error if the input is not valid base64.
pub fn from_base64(value: &str) -> Result<Vec<u8>> {
    Ok(STANDARD.decode(value)?)
}
