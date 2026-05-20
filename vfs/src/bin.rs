//! Parser and encoder for native save-data `.bin` files.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::pak::FileListResources;
use crate::{Result, VfsError};

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

const SAVE_DATA_AES_KEY: &[u8; 16] = b"[=]Px}~aFN#Armmm";
const SAVE_DATA_AES_IV: &[u8; 16] = b"U6Dl:`dSJ?6]9pnZ";
const SAVE_DATA_HMAC_KEY: &[u8] = b"E[GFhrN7o]ZW~)A=x2qqMZ{L";
const HMAC_LEN: usize = 32;

/// Parsed `savedataDL.bin` content.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SaveDataDownloadList {
    /// Resource release number.
    #[serde(default)]
    pub release_no: i64,
    /// Resource creation number.
    #[serde(default)]
    pub creation_no: i64,
    /// Reserved number.
    #[serde(default)]
    pub spare_no: i64,
    /// Master and asset resources already downloaded by the updater.
    pub resources: FileListResources,
}

impl SaveDataDownloadList {
    /// Returns the total number of downloaded resource entries.
    #[must_use]
    pub fn resource_count(&self) -> usize {
        self.resources.masters.len() + self.resources.assets.len()
    }
}

/// Decrypts and parses a native `savedataDL.bin` download cache.
///
/// # Errors
///
/// Returns an error if the save data is malformed, fails HMAC validation,
/// cannot be decrypted, or cannot be decoded as MessagePack.
pub fn parse_savedata_dl_bin(bytes: &[u8]) -> Result<SaveDataDownloadList> {
    let plaintext = decode_save_data(bytes)?;
    Ok(rmp_serde::from_slice(&plaintext)?)
}

/// Encodes and encrypts a native `savedataDL.bin` download cache.
///
/// # Errors
///
/// Returns an error if MessagePack encoding or AES-CBC encryption fails.
pub fn encode_savedata_dl_bin(list: &SaveDataDownloadList) -> Result<Vec<u8>> {
    let plaintext = rmp_serde::to_vec_named(list)?;
    encode_save_data(&plaintext)
}

/// Decrypts a native save-data file and returns its raw MessagePack payload.
///
/// # Errors
///
/// Returns an error if the file is malformed, fails HMAC validation, or cannot
/// be decrypted.
pub fn decode_save_data(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() <= HMAC_LEN {
        return Err(VfsError::PackageTooShort);
    }

    let (ciphertext, expected_hmac) = bytes.split_at(bytes.len() - HMAC_LEN);
    let mut mac = HmacSha256::new_from_slice(SAVE_DATA_HMAC_KEY).map_err(|_| VfsError::InvalidHmac)?;
    mac.update(ciphertext);
    mac.verify_slice(expected_hmac).map_err(|_| VfsError::InvalidHmac)?;

    let cipher = Aes128CbcDec::new(SAVE_DATA_AES_KEY.into(), SAVE_DATA_AES_IV.into());
    cipher.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| VfsError::Decrypt)
}

/// Encrypts a native save-data MessagePack payload.
///
/// # Errors
///
/// Returns an error if AES-CBC encryption fails.
pub fn encode_save_data(plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes128CbcEnc::new(SAVE_DATA_AES_KEY.into(), SAVE_DATA_AES_IV.into());
    let mut output = cipher.encrypt_padded_vec_mut::<Pkcs7>(plaintext);

    let mut mac = HmacSha256::new_from_slice(SAVE_DATA_HMAC_KEY).map_err(|_| VfsError::InvalidHmac)?;
    mac.update(&output);
    let hmac = mac.finalize().into_bytes();
    output.extend_from_slice(&hmac);

    Ok(output)
}
