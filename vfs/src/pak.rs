//! Parser for CDN `file_list.pak`.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{Result, VfsError};

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

const FILE_LIST_AES_KEY: &[u8; 16] = b"(V%((kWBL32drZvn";
const FILE_LIST_AES_IV: &[u8; 16] = b"eW/x/.rNrji3dCxL";
const FILE_LIST_HMAC_KEY: &[u8; 32] = b"zFqms8EL3vFM+QnyN7,Ekup/DGdU+|fj";
const HMAC_LEN: usize = 32;

/// Parsed `file_list.pak` content.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileListPak {
    /// Resource release number.
    #[serde(default)]
    pub release_no: Option<i64>,
    /// Older/native list version field.
    #[serde(default)]
    pub version: Option<i64>,
    /// Resource creation number when present.
    #[serde(default)]
    pub creation_no: Option<i64>,
    /// Reserved number.
    #[serde(default)]
    pub spare_no: Option<i64>,
    /// Master and asset resources.
    pub resources: FileListResources,
}

/// Resource groups inside `file_list.pak`.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct FileListResources {
    /// Master-data packages.
    #[serde(default)]
    pub masters: Vec<FileInfo>,
    /// Asset packages.
    #[serde(default)]
    pub assets: Vec<FileInfo>,
}

/// Resource entry matching native `CFileInfo`.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct FileInfo {
    /// CDN package path. The native code trims a leading separator for search use.
    pub path: String,
    /// Logical file name without the hash suffix.
    #[serde(default)]
    pub name: Option<String>,
    /// Package byte size.
    pub size: i64,
    /// Optional MD5 field used by older lists.
    #[serde(default)]
    pub md5: Option<String>,
    /// Optional SHA-1 field used by current lists.
    #[serde(default)]
    pub sha1: Option<String>,
}

impl FileListPak {
    /// Returns the total number of resource entries.
    #[must_use]
    pub fn resource_count(&self) -> usize {
        self.resources.masters.len() + self.resources.assets.len()
    }
}

impl FileInfo {
    /// Returns the game-style search path with a leading separator removed.
    #[must_use]
    pub fn normalized_path(&self) -> &str {
        self.path.trim_start_matches(['/', '\\'])
    }

    /// Returns the file name used for lookup, preferring the explicit `name` field.
    #[must_use]
    pub fn file_name(&self) -> &str {
        self.name.as_deref().unwrap_or(self.path.as_str())
    }

    /// Returns the strongest available hash string.
    #[must_use]
    pub fn hash(&self) -> Option<&str> {
        self.sha1.as_deref().or(self.md5.as_deref())
    }
}

/// Decrypts and parses a CDN `file_list.pak`.
///
/// # Errors
///
/// Returns an error if decryption, HMAC validation, or MessagePack decoding fails.
pub fn parse_file_list_pak(bytes: &[u8]) -> Result<FileListPak> {
    let plaintext = decode_file_list_pak(bytes)?;
    Ok(rmp_serde::from_slice(&plaintext)?)
}

/// Decrypts a CDN `file_list.pak` and returns the raw MessagePack bytes.
///
/// # Errors
///
/// Returns an error if the package is malformed, decryption fails, or HMAC validation fails.
pub fn decode_file_list_pak(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() <= HMAC_LEN {
        return Err(VfsError::PackageTooShort);
    }

    let (ciphertext, expected_hmac) = bytes.split_at(bytes.len() - HMAC_LEN);
    let cipher = Aes128CbcDec::new(FILE_LIST_AES_KEY.into(), FILE_LIST_AES_IV.into());
    let plaintext = cipher.decrypt_padded_vec_mut::<Pkcs7>(ciphertext).map_err(|_| VfsError::Decrypt)?;

    let mut mac = HmacSha256::new_from_slice(FILE_LIST_HMAC_KEY).map_err(|_| VfsError::InvalidHmac)?;
    mac.update(&plaintext);
    mac.verify_slice(expected_hmac).map_err(|_| VfsError::InvalidHmac)?;

    Ok(plaintext)
}
