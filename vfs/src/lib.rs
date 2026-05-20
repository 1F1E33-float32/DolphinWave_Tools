//! Parsers for Dolphin Wave VFS metadata and archive packages.

pub mod bin;
pub mod lza;
pub mod pak;

use thiserror::Error;

/// Result alias for VFS package parsing.
pub type Result<T> = std::result::Result<T, VfsError>;

/// Errors returned by VFS package parsing.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VfsError {
    /// The package is too short to contain a body and HMAC.
    #[error("encrypted package is too short")]
    PackageTooShort,

    /// AES-CBC decryption failed.
    #[error("aes-cbc decryption failed")]
    Decrypt,

    /// AES-CBC encryption failed.
    #[error("aes-cbc encryption failed")]
    Encrypt,

    /// HMAC verification failed.
    #[error("hmac verification failed")]
    InvalidHmac,

    /// MessagePack decoding failed.
    #[error("msgpack decoding failed")]
    Msgpack(#[from] rmp_serde::decode::Error),

    /// MessagePack encoding failed.
    #[error("msgpack encoding failed")]
    MsgpackEncode(#[from] rmp_serde::encode::Error),

    /// LZA archive parsing failed.
    #[error("invalid lza archive: {0}")]
    InvalidLza(&'static str),

    /// LZA entry data cannot be decoded.
    #[error("lza entry decode failed: {0}")]
    LzaDecode(&'static str),
}

pub use bin::{SaveDataDownloadList, decode_save_data, encode_save_data, encode_savedata_dl_bin, parse_savedata_dl_bin};
pub use lza::{LzaArchive, LzaCompression, LzaDecoded, LzaEntry, LzaExtractedFile, LzaTableFormat, decode_lza, extract_lza, parse_lza_archive};
pub use pak::{FileInfo, FileListPak, FileListResources, decode_file_list_pak, parse_file_list_pak};
