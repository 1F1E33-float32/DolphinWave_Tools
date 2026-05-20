//! Parser for native `.lza` CArc archives and `.lzs` compressed payloads.

use aes::Aes128;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};

use crate::{Result, VfsError};

type Aes128CbcDec = cbc::Decryptor<Aes128>;

const LZA_AES_KEY: &[u8; 16] = &[0x11, 0x22, 0x34, 0x55, 0x67, 0x88, 0x9a, 0xaf, 0x5e, 0xb4, 0xcc, 0x88, 0x4a, 0xb6, 0xdd, 0x00];
const LZA_AES_IV: &[u8; 16] = &[0x00, 0x01, 0x02, 0x03, 0xf0, 0xf5, 0xe1, 0xa2, 0xf1, 0x51, 0xc6, 0x9a, 0x39, 0x0a, 0xde, 0xfb];
const LZ4H_MAGIC: &[u8; 4] = b"LZ4H";
const LZ4H_HEADER_SIZE: usize = 0x0c;
const LONG_ENTRY_SIZE: usize = 0x40;
const SHORT_ENTRY_SIZE: usize = 0x14;
const LONG_NAME_OFFSET: usize = 0x10;
const SHORT_NAME_OFFSET: usize = 0x10;
const ENTRY_TYPE_OFFSET: usize = 0x02;
const ENTRY_DATA_OFFSET: usize = 0x04;
const ENTRY_SIZE_OFFSET: usize = 0x08;
const NESTED_ARCHIVE_TYPE: u16 = 0x78;

/// Parsed `.lza` archive metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzaArchive {
    /// Packed size field from the archive header.
    pub packed_size: u32,
    /// Entry table layout.
    pub table_format: LzaTableFormat,
    /// Archive compression method selected by the archive flags.
    pub compression: LzaCompression,
    /// Top-level entries.
    pub entries: Vec<LzaEntry>,
}

/// `.lza` archive entry table format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzaTableFormat {
    /// Native 0x40-byte table entries with inline names.
    Long,
    /// Native 0x14-byte table entries with name offsets.
    Short,
}

/// `.lza` entry compression method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LzaCompression {
    /// Native `CLzs` block compression.
    Lzs,
    /// LZ4 block compression.
    Lz4,
}

/// Parsed `.lza` archive entry metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzaEntry {
    /// Entry index inside its containing archive.
    pub index: usize,
    /// Native file type.
    pub file_type: u16,
    /// Entry data offset relative to the containing archive.
    pub data_offset: u32,
    /// Native uncompressed size field.
    pub size: u32,
    /// Entry name.
    pub name: String,
}

/// Decoded file extracted from a `.lza` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LzaExtractedFile {
    /// Native file type.
    pub file_type: u16,
    /// Output path assembled from archive entry names.
    pub path: String,
    /// Decoded file bytes.
    pub data: Vec<u8>,
}

/// Decoded game file payload.
///
/// Native callers use the same `ArcUtil::GetInfo`/`ArcUtil::Decode` block
/// format for both CArc archives and standalone `.lzs` payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LzaDecoded {
    /// Decoded CArc archive bytes.
    Archive(Vec<u8>),
    /// Decoded standalone payload bytes, for example ADV script `.lzs`.
    Payload(Vec<u8>),
}

#[derive(Debug, Clone, Copy)]
struct ArchiveInfo {
    packed_size: u32,
    table_format: LzaTableFormat,
    compression: LzaCompression,
}

/// Parses `.lza` archive metadata without decoding entry bodies.
///
/// # Errors
///
/// Returns an error if the archive header, table, offsets, or names are malformed.
pub fn parse_lza_archive(bytes: &[u8]) -> Result<LzaArchive> {
    let archive = decode_lza_archive(bytes)?;
    let info = parse_archive_info(&archive)?;
    let entries = parse_entries(&archive, info.table_format)?;

    Ok(LzaArchive {
        packed_size: info.packed_size,
        table_format: info.table_format,
        compression: info.compression,
        entries,
    })
}

/// Extracts all non-nested entries from a `.lza` archive.
///
/// Nested type `0x78` entries are recursively parsed, matching native
/// `bul::CArc::__ArcMapping`.
///
/// # Errors
///
/// Returns an error if metadata parsing or entry decompression fails.
pub fn extract_lza(bytes: &[u8]) -> Result<Vec<LzaExtractedFile>> {
    let archive = match decode_lza(bytes)? {
        LzaDecoded::Archive(archive) => archive,
        LzaDecoded::Payload(_) => return Err(VfsError::InvalidLza("decoded payload is not an archive")),
    };
    let mut files = Vec::new();
    extract_archive(&archive, "", &mut files)?;
    Ok(files)
}

/// Decodes a native `.lza`/`.lzs` file exactly at the game file layer.
///
/// # Errors
///
/// Returns an error if optional `LZ4H` stripping, AES-CBC decoding, or
/// `ArcUtil::Decode`-compatible decompression fails.
pub fn decode_lza(bytes: &[u8]) -> Result<LzaDecoded> {
    let bytes = strip_lz4h_header(bytes)?;

    if let Ok(decoded) = decode_file_layer(bytes) {
        return Ok(decoded);
    }

    let decrypted = decrypt_lza(bytes)?;
    decode_file_layer(&decrypted)
}

fn decode_lza_archive(bytes: &[u8]) -> Result<Vec<u8>> {
    match decode_lza(bytes)? {
        LzaDecoded::Archive(archive) => Ok(archive),
        LzaDecoded::Payload(_) => Err(VfsError::InvalidLza("decoded payload is not an archive")),
    }
}

fn strip_lz4h_header(bytes: &[u8]) -> Result<&[u8]> {
    if bytes.len() >= LZ4H_HEADER_SIZE && &bytes[..4] == LZ4H_MAGIC {
        let header_size = read_u32(bytes, 4)? as usize;
        if header_size != LZ4H_HEADER_SIZE {
            return Err(VfsError::InvalidLza("invalid lz4h header size"));
        }
        return Ok(&bytes[LZ4H_HEADER_SIZE..]);
    }

    Ok(bytes)
}

fn decrypt_lza(bytes: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes128CbcDec::new(LZA_AES_KEY.into(), LZA_AES_IV.into());
    cipher.decrypt_padded_vec_mut::<Pkcs7>(bytes).map_err(|_| VfsError::Decrypt)
}

fn is_plain_archive(bytes: &[u8]) -> bool {
    parse_archive_info(bytes).and_then(|info| validate_archive_table(bytes, info)).is_ok()
}

fn decode_file_layer(bytes: &[u8]) -> Result<LzaDecoded> {
    if is_plain_archive(bytes) {
        return Ok(LzaDecoded::Archive(bytes.to_vec()));
    }

    let info = parse_archive_info(bytes)?;
    let decoded = decode_archive_block(bytes, info)?;
    if is_plain_archive(&decoded) {
        return Ok(LzaDecoded::Archive(decoded));
    }

    Ok(LzaDecoded::Payload(decoded))
}

fn decode_archive_block(bytes: &[u8], info: ArchiveInfo) -> Result<Vec<u8>> {
    match info.compression {
        LzaCompression::Lzs => decode_lzs_block(bytes),
        LzaCompression::Lz4 => decode_lz4_block(bytes, info.packed_size),
    }
}

fn extract_archive(bytes: &[u8], prefix: &str, files: &mut Vec<LzaExtractedFile>) -> Result<()> {
    let info = parse_archive_info(bytes)?;
    let entries = parse_entries(bytes, info.table_format)?;

    for entry in entries {
        let data = entry_data(bytes, &entry)?;
        let path = joined_entry_path(prefix, &entry);

        if entry.file_type == NESTED_ARCHIVE_TYPE {
            let nested = entry_sized_data(data, entry.size)?;
            extract_archive(nested, &path, files)?;
            continue;
        }

        let decoded = entry_sized_data(data, entry.size)?.to_vec();
        files.push(LzaExtractedFile {
            file_type: entry.file_type,
            path,
            data: decoded,
        });
    }

    Ok(())
}

fn parse_archive_info(bytes: &[u8]) -> Result<ArchiveInfo> {
    if bytes.len() < 4 {
        return Err(VfsError::InvalidLza("archive header is too short"));
    }

    let byte2 = bytes[2];
    let byte3 = bytes[3];
    let packed_size = u32::from(read_u16(bytes, 0)?) | (u32::from(byte2) << 16) | (u32::from(byte3 & 0x3f) << 24);
    let table_format = if byte3 & 0x40 != 0 { LzaTableFormat::Short } else { LzaTableFormat::Long };
    let compression = if byte3 & 0x80 != 0 { LzaCompression::Lz4 } else { LzaCompression::Lzs };

    Ok(ArchiveInfo {
        packed_size,
        table_format,
        compression,
    })
}

fn parse_entries(bytes: &[u8], table_format: LzaTableFormat) -> Result<Vec<LzaEntry>> {
    let count = usize::from(read_u16(bytes, 0)?);
    let stride = entry_size(table_format);
    let table_len = count.checked_mul(stride).ok_or(VfsError::InvalidLza("entry table is too large"))?;
    if table_len > bytes.len() {
        return Err(VfsError::InvalidLza("entry table exceeds archive size"));
    }

    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let base = index * stride;
        let file_type = read_u16(bytes, base + ENTRY_TYPE_OFFSET)?;
        let data_offset = read_u32(bytes, base + ENTRY_DATA_OFFSET)?;
        let size = read_u32(bytes, base + ENTRY_SIZE_OFFSET)?;
        let name = match table_format {
            LzaTableFormat::Long => read_inline_name(bytes, base + LONG_NAME_OFFSET, stride - LONG_NAME_OFFSET)?,
            LzaTableFormat::Short => {
                let offset = read_u32(bytes, base + SHORT_NAME_OFFSET)? as usize;
                read_c_string(bytes, offset)?
            }
        };

        entries.push(LzaEntry {
            index,
            file_type,
            data_offset,
            size,
            name,
        });
    }

    Ok(entries)
}

fn validate_archive_table(bytes: &[u8], info: ArchiveInfo) -> Result<()> {
    let entries = parse_entries(bytes, info.table_format)?;
    for entry in &entries {
        let data = entry_data(bytes, entry)?;
        let _ = entry_sized_data(data, entry.size)?;
    }

    Ok(())
}

fn entry_size(table_format: LzaTableFormat) -> usize {
    match table_format {
        LzaTableFormat::Long => LONG_ENTRY_SIZE,
        LzaTableFormat::Short => SHORT_ENTRY_SIZE,
    }
}

fn entry_data<'a>(bytes: &'a [u8], entry: &LzaEntry) -> Result<&'a [u8]> {
    let start = usize::try_from(entry.data_offset).map_err(|_| VfsError::InvalidLza("entry offset is too large"))?;
    if start >= bytes.len() {
        return Err(VfsError::InvalidLza("entry offset exceeds archive size"));
    }

    Ok(&bytes[start..])
}

fn entry_sized_data(bytes: &[u8], size: u32) -> Result<&[u8]> {
    let size = usize::try_from(size).map_err(|_| VfsError::InvalidLza("entry size is too large"))?;
    bytes.get(..size).ok_or(VfsError::InvalidLza("entry data exceeds archive size"))
}

fn decode_lzs_block(bytes: &[u8]) -> Result<Vec<u8>> {
    let output_len = read_u32(bytes, 0)? as usize;
    let mut output = Vec::with_capacity(output_len);
    if output_len == 0 {
        return Ok(output);
    }

    let mut window = [0u8; 0x1000];
    let mut window_pos = 0x0feeusize;
    let mut input_pos = 4usize;
    let mut flags = 0u32;

    while output.len() < output_len {
        if flags & 0x200 == 0 {
            let Some(&flag_byte) = bytes.get(input_pos) else {
                return Err(VfsError::LzaDecode("lzs flag byte is truncated"));
            };
            input_pos += 1;
            flags = u32::from(flag_byte) | 0xff00;
        } else {
            flags >>= 1;
        }

        if flags & 1 != 0 {
            let Some(&value) = bytes.get(input_pos) else {
                return Err(VfsError::LzaDecode("lzs literal is truncated"));
            };
            input_pos += 1;
            output.push(value);
            window[window_pos] = value;
            window_pos = (window_pos + 1) & 0x0fff;
        } else {
            let Some(&lo) = bytes.get(input_pos) else {
                return Err(VfsError::LzaDecode("lzs copy offset is truncated"));
            };
            let Some(&hi_len) = bytes.get(input_pos + 1) else {
                return Err(VfsError::LzaDecode("lzs copy length is truncated"));
            };
            input_pos += 2;

            let mut source = usize::from(lo) | (usize::from(hi_len >> 4) << 8);
            let count = usize::from(hi_len & 0x0f) + 3;
            for _ in 0..count {
                let value = window[source & 0x0fff];
                output.push(value);
                window[window_pos] = value;
                window_pos = (window_pos + 1) & 0x0fff;
                source += 1;
                if output.len() == output_len {
                    break;
                }
            }
        }
    }

    Ok(output)
}

fn decode_lz4_block(bytes: &[u8], expected_size: u32) -> Result<Vec<u8>> {
    if bytes.len() < 4 {
        return Err(VfsError::LzaDecode("lz4 block header is truncated"));
    }

    let output_len = expected_size as usize;
    let input = &bytes[4..];
    let mut output = Vec::with_capacity(output_len);
    let mut input_pos = 0usize;

    while output.len() < output_len {
        let Some(&token) = input.get(input_pos) else {
            return Err(VfsError::LzaDecode("lz4 token is truncated"));
        };
        input_pos += 1;

        let literal_len = read_lz4_len(input, &mut input_pos, usize::from(token >> 4))?;
        let literal_end = input_pos.checked_add(literal_len).ok_or(VfsError::LzaDecode("lz4 literal length overflows"))?;
        if literal_end > input.len() {
            return Err(VfsError::LzaDecode("lz4 literal data is truncated"));
        }
        output.extend_from_slice(&input[input_pos..literal_end]);
        input_pos = literal_end;
        if output.len() > output_len {
            return Err(VfsError::LzaDecode("lz4 output exceeds expected size"));
        }
        if output.len() == output_len {
            break;
        }

        if input_pos + 2 > input.len() {
            return Err(VfsError::LzaDecode("lz4 match offset is truncated"));
        }
        let offset = usize::from(input[input_pos]) | (usize::from(input[input_pos + 1]) << 8);
        input_pos += 2;
        if offset == 0 || offset > output.len() {
            return Err(VfsError::LzaDecode("lz4 match offset is invalid"));
        }

        let match_len = read_lz4_len(input, &mut input_pos, usize::from(token & 0x0f))?
            .checked_add(4)
            .ok_or(VfsError::LzaDecode("lz4 match length overflows"))?;
        for _ in 0..match_len {
            let source = output.len() - offset;
            let value = output[source];
            output.push(value);
            if output.len() > output_len {
                return Err(VfsError::LzaDecode("lz4 output exceeds expected size"));
            }
        }
    }

    Ok(output)
}

fn read_lz4_len(input: &[u8], input_pos: &mut usize, base: usize) -> Result<usize> {
    let mut len = base;
    if base != 15 {
        return Ok(len);
    }

    loop {
        let Some(&value) = input.get(*input_pos) else {
            return Err(VfsError::LzaDecode("lz4 extended length is truncated"));
        };
        *input_pos += 1;
        len = len.checked_add(usize::from(value)).ok_or(VfsError::LzaDecode("lz4 extended length overflows"))?;
        if value != 255 {
            return Ok(len);
        }
    }
}

fn joined_entry_path(prefix: &str, entry: &LzaEntry) -> String {
    let name = if entry.name.is_empty() {
        format!("entry_{:04}_type_{:02x}", entry.index, entry.file_type)
    } else {
        entry.name.replace('\\', "/")
    };

    if prefix.is_empty() { name } else { format!("{prefix}/{name}") }
}

fn read_inline_name(bytes: &[u8], offset: usize, max_len: usize) -> Result<String> {
    let end = offset.checked_add(max_len).ok_or(VfsError::InvalidLza("inline name range overflows"))?;
    if end > bytes.len() {
        return Err(VfsError::InvalidLza("inline name exceeds archive size"));
    }

    let Some(relative_end) = bytes[offset..end].iter().position(|&byte| byte == 0) else {
        return Err(VfsError::InvalidLza("inline name is not null terminated"));
    };
    string_from_bytes(&bytes[offset..offset + relative_end])
}

fn read_c_string(bytes: &[u8], offset: usize) -> Result<String> {
    if offset >= bytes.len() {
        return Err(VfsError::InvalidLza("name offset exceeds archive size"));
    }

    let Some(relative_end) = bytes[offset..].iter().position(|&byte| byte == 0) else {
        return Err(VfsError::InvalidLza("name is not null terminated"));
    };
    string_from_bytes(&bytes[offset..offset + relative_end])
}

fn string_from_bytes(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| VfsError::InvalidLza("name is not valid utf-8"))
}

fn read_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let end = offset.checked_add(2).ok_or(VfsError::InvalidLza("u16 read offset overflows"))?;
    let slice = bytes.get(offset..end).ok_or(VfsError::InvalidLza("u16 read exceeds archive size"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let end = offset.checked_add(4).ok_or(VfsError::InvalidLza("u32 read offset overflows"))?;
    let slice = bytes.get(offset..end).ok_or(VfsError::InvalidLza("u32 read exceeds archive size"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
