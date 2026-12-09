// Copyright (C) 2026 Manuel Meitinger
// SPDX-License-Identifier: GPL-3.0-or-later

//! Convert the JSON registry tree to a standalone REGF 1.5 primary hive.
//! Usage: json2hive [INPUT.json|-] [OUTPUT.dat|-] (defaults: stdin/stdout).
//! The JSON ROOT object becomes the actual hive root key; other top-level properties are ignored.
//! The generated hive does not modify a live Windows registry.
use base64::Engine;
use serde_json::{Map, Value};
use std::{
    cmp::Ordering,
    collections::HashSet,
    env,
    fs::File,
    io::{self, Read, Write},
    process,
};

const MAX_HIVE_SIZE: usize = i32::MAX as usize;
const MAX_KEY_DEPTH: usize = 512; // Maximum key nesting level. (Windows)
const MAX_KEY_NAME_LENGTH: usize = 255; // Maximum key name that is compatible with NUL terminated API calls.
const MAX_VALUE_NAME_LENGTH: usize = 16383; // Maximum value name length. (Windows)
const MAX_CELL_SIZE: usize = 1024 * 1024; // Maximum size of a cell. (Windows)
const BLOCK_SIZE: usize = 4096; // REGF size and HBIN alignment.
const HBIN_HEADER_SIZE: usize = 32; // HBIN header size.
const LI_HEADER_SIZE: usize = 4; // LI cell header size.
const VK_HEADER_SIZE: usize = 20; // VK cell header size (excluding name).
const DB_HEADER_SIZE: usize = 8; // DB cell header size.
const DB_CHUNK_SIZE: usize = 16344; // Maximum data bytes per DB segment.
const NK_HEADER_SIZE: usize = 76; // NK cell header size (excluding name).
const SK_HEADER_SIZE: usize = 20; // SK cell header size.
const KEY_HIVE_ENTRY: u16 = 0x0004; // Flag indicating the root of a hive.
const KEY_NO_DELETE: u16 = 0x0008; // Flag indicating that the key cannot be deleted.
const REG_SZ: u32 = 1; // String format.
const REG_EXPAND_SZ: u32 = 2; // Expandable string format.
const REG_BINARY: u32 = 3; // Binary format.
const REG_DWORD: u32 = 4; // 32 bit integer format.
const REG_MULTI_SZ: u32 = 7; // Multiple strings format.
const REG_QWORD: u32 = 11; // 64 bit integer format.
const HCELL_NIL: u32 = 0xffff_ffff; // Absent cell reference.
const HCELL_SK: u32 = HBIN_HEADER_SIZE as u32; // The security cell is always the first in our implementation.

const SD: [u8; 144] = [
    // SD Header
    0x01, // Revision
    0x00, // Sbz1
    0x04, 0x80, // Control (Self-Relative, DACL Present)
    0x70, 0x00, 0x00, 0x00, // OffsetOwner (112)
    0x80, 0x00, 0x00, 0x00, // OffsetGroup (128)
    0x00, 0x00, 0x00, 0x00, // OffsetSacl
    0x14, 0x00, 0x00, 0x00, // OffsetDacl (20)
    // DACL Header
    0x02, // AclRevision
    0x00, // Sbz1
    0x5c, 0x00, // AclSize (92)
    0x04, 0x00, // AceCount (4)
    0x00, 0x00, // Sbz2
    // ACE 1 (System: Full)
    0x00, // AceType (ACCESS_ALLOWED_ACE_TYPE)
    0x02, // AceFlags (CONTAINER_INHERIT_ACE)
    0x14, 0x00, // AceSize (20)
    0x3f, 0x00, 0x0f, 0x00, // Mask (KEY_ALL_ACCESS)
    0x01, // Sid.Revision
    0x01, // Sid.SubAuthorityCount (1)
    0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // Sid.IdentifierAuthority (SECURITY_NT_AUTHORITY)
    0x12, 0x00, 0x00, 0x00, // Sid.SubAuthority[0] (SECURITY_LOCAL_SYSTEM_RID)
    // ACE 2 (Administrators: Full)
    0x00, // AceType (ACCESS_ALLOWED_ACE_TYPE)
    0x02, // AceFlags (CONTAINER_INHERIT_ACE)
    0x18, 0x00, // AceSize (24)
    0x3f, 0x00, 0x0f, 0x00, // Mask (KEY_ALL_ACCESS)
    0x01, // Sid.Revision
    0x02, // Sid.SubAuthorityCount (2)
    0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // Sid.IdentifierAuthority (SECURITY_NT_AUTHORITY)
    0x20, 0x00, 0x00, 0x00, // Sid.SubAuthority[0] (SECURITY_BUILTIN_DOMAIN_RID)
    0x20, 0x02, 0x00, 0x00, // Sid.SubAuthority[1] (DOMAIN_ALIAS_RID_ADMINS)
    // ACE 3 (Everyone: Read)
    0x00, // AceType (ACCESS_ALLOWED_ACE_TYPE)
    0x02, // AceFlags (CONTAINER_INHERIT_ACE)
    0x14, 0x00, // AceSize (20)
    0x19, 0x00, 0x02, 0x00, // Mask (KEY_READ)
    0x01, // Sid.Revision
    0x01, // Sid.SubAuthorityCount (1)
    0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, // Sid.IdentifierAuthority (SECURITY_WORLD_SID_AUTHORITY)
    0x00, 0x00, 0x00, 0x00, // Sid.SubAuthority[0] (SECURITY_WORLD_RID)
    // ACE 4 (Restricted Code: Read)
    0x00, // AceType (ACCESS_ALLOWED_ACE_TYPE)
    0x02, // AceFlags (CONTAINER_INHERIT_ACE)
    0x14, 0x00, // AceSize (20)
    0x19, 0x00, 0x02, 0x00, // Mask (KEY_READ)
    0x01, // Sid.Revision
    0x01, // Sid.SubAuthorityCount (1)
    0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // Sid.IdentifierAuthority (SECURITY_NT_AUTHORITY)
    0x0c, 0x00, 0x00, 0x00, // Sid.SubAuthority[0] (SECURITY_RESTRICTED_CODE_RID)
    // Owner (Administrators)
    0x01, // Revision
    0x02, // SubAuthorityCount (2)
    0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // IdentifierAuthority (SECURITY_NT_AUTHORITY)
    0x20, 0x00, 0x00, 0x00, // Sid.SubAuthority[0] (SECURITY_BUILTIN_DOMAIN_RID)
    0x20, 0x02, 0x00, 0x00, // Sid.SubAuthority[1] (DOMAIN_ALIAS_RID_ADMINS)
    // Group (Administrators)
    0x01, // Revision
    0x02, // SubAuthorityCount (2)
    0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // IdentifierAuthority (SECURITY_NT_AUTHORITY)
    0x20, 0x00, 0x00, 0x00, // Sid.SubAuthority[0] (SECURITY_BUILTIN_DOMAIN_RID)
    0x20, 0x02, 0x00, 0x00, // Sid.SubAuthority[1] (DOMAIN_ALIAS_RID_ADMINS)
];

fn checked_offset(n: usize) -> Result<u32, String> {
    // ensure the offset fits within the maximum hive file size
    if (MAX_HIVE_SIZE - BLOCK_SIZE) < n {
        return Err("hive too large".into());
    }
    u32::try_from(n).map_err(|_| "hive offset overflow".into())
}

fn add(a: usize, b: usize) -> Result<usize, String> {
    a.checked_add(b).ok_or_else(|| "size overflow".into())
}

fn sub(a: usize, b: usize) -> Result<usize, String> {
    a.checked_sub(b).ok_or_else(|| "size underflow".into())
}

fn mul(a: usize, b: usize) -> Result<usize, String> {
    a.checked_mul(b).ok_or_else(|| "size overflow".into())
}

fn align(n: usize, a: usize) -> Result<usize, String> {
    if !a.is_power_of_two() {
        return Err("alignment must be a power of two".into());
    }
    Ok(add(n, a - 1)? & !(a - 1))
}

fn to_usize(offset: u32) -> Result<usize, String> {
    usize::try_from(offset).map_err(|_| "offset exceeds platform size".into())
}

fn cell_size(n: usize) -> Result<usize, String> {
    align(add(4, n)?, 8)
}

fn utf16_value(s: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::with_capacity(mul(add(s.len(), 1)?, size_of::<u16>())?);
    for ch in s.encode_utf16() {
        bytes.extend(ch.to_le_bytes());
    }
    bytes.extend([0, 0]);
    Ok(bytes)
}

fn utf16_name(s: &str, max_length: usize) -> Result<(Vec<u8>, u16), String> {
    let count = s.encode_utf16().count();
    if max_length < count {
        return Err("registry name too long".into());
    }
    let mut bytes = Vec::with_capacity(mul(count, size_of::<u16>())?);
    for ch in s.encode_utf16() {
        bytes.extend(ch.to_le_bytes());
    }
    let length = u16::try_from(bytes.len()).map_err(|_| "registry name overflow")?;
    Ok((bytes, length))
}

fn registry_fold(s: &str) -> Vec<u16> {
    // this is an approximation
    s.chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect::<String>()
        .encode_utf16()
        .collect()
}

fn registry_cmp(a: &str, b: &str) -> Ordering {
    registry_fold(a).cmp(&registry_fold(b))
}

fn extend_with_zeros(vec: &mut Vec<u8>, size: usize) -> Result<(), String> {
    Ok(vec.resize(add(vec.len(), size)?, 0))
}

struct Hive {
    cells: Vec<Vec<u8>>,
    keys: u32,
    next_offset: u32,
}
impl Hive {
    fn new() -> Result<Self, String> {
        Ok(Self {
            cells: Vec::new(),
            keys: 0,
            next_offset: checked_offset(add(
                HBIN_HEADER_SIZE,
                cell_size(add(SK_HEADER_SIZE, SD.len())?)?,
            )?)?,
        })
    }

    fn cell(&mut self, data: Vec<u8>) -> Result<u32, String> {
        let size = cell_size(data.len())?;
        if MAX_CELL_SIZE < size {
            return Err("maximum cell size exceeded".into());
        }
        let offset = self.next_offset;
        let end = checked_offset(add(to_usize(offset)?, size)?)?;
        self.cells.push(data);
        self.next_offset = end;
        Ok(offset)
    }

    fn data_cell(&mut self, data: Vec<u8>) -> Result<u32, String> {
        // use a simple cell if no chunking is necessary
        if data.len() <= DB_CHUNK_SIZE {
            return self.cell(data);
        }
        let chunks = data.chunks(DB_CHUNK_SIZE);
        let count = u16::try_from(chunks.len()).map_err(|_| "too many big-data segments")?;

        // write the indices cell, containing chunk offsets
        let mut offsets = Vec::with_capacity(mul(usize::from(count), 4)?);
        for chunk in chunks {
            offsets.extend(self.cell(chunk.to_vec())?.to_le_bytes());
        }
        let list = self.cell(offsets)?;

        // write the DB cell
        let mut db: Vec<u8> = Vec::with_capacity(DB_HEADER_SIZE);
        db.extend(b"db"); // Signature
        db.extend(count.to_le_bytes()); // Count
        db.extend(list.to_le_bytes()); // List
        debug_assert_eq!(db.len(), DB_HEADER_SIZE);
        self.cell(db)
    }

    fn value(&mut self, name: &str, obj: &Map<String, Value>) -> Result<(u32, u16, u32), String> {
        if name.contains('\0') {
            return Err("NUL in registry value name".into());
        }
        let (name_utf16, name_length) = utf16_name(name, MAX_VALUE_NAME_LENGTH)?;

        // ensure the necessary properties are set
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .ok_or("value missing kind")?;
        let value = obj.get("value").ok_or("value missing value")?;
        if (kind == "BINARY") != obj.contains_key("format") {
            return Err("format is required only for BINARY".into());
        }

        // get the type and data by kind
        let (reg_type, raw_data) = match kind {
            "SZ" | "EXPAND_SZ" => {
                let s = value.as_str().ok_or("string expected")?;
                if s.contains('\0') {
                    return Err("strings cannot contain NUL".into());
                }
                (
                    if kind == "SZ" { REG_SZ } else { REG_EXPAND_SZ },
                    utf16_value(s)?,
                )
            }
            "MULTI_SZ" => {
                let lines = value.as_array().ok_or("array expected")?;
                let mut data = Vec::new();
                for line in lines {
                    let s = line.as_str().ok_or("string items expected")?;
                    if s.is_empty() {
                        return Err("empty string not allowed".into());
                    }
                    if s.contains('\0') {
                        return Err("strings cannot contain NUL".into());
                    }
                    data.extend(utf16_value(s)?);
                }
                data.extend([0, 0]);
                if lines.is_empty() {
                    data.extend([0, 0]);
                }
                (REG_MULTI_SZ, data)
            }
            "DWORD" => {
                let n = value.as_u64().ok_or("unsigned DWORD expected")?;
                let d = u32::try_from(n).map_err(|_| "DWORD overflow")?;
                (REG_DWORD, d.to_le_bytes().to_vec())
            }
            "QWORD" => {
                let n = value.as_u64().ok_or("unsigned QWORD expected")?;
                (REG_QWORD, n.to_le_bytes().to_vec())
            }
            "BINARY" => {
                let format = obj
                    .get("format")
                    .and_then(Value::as_str)
                    .ok_or("binary format missing")?;
                let bytes = match format {
                    "bytearray" => value
                        .as_array()
                        .ok_or("byte array expected")?
                        .iter()
                        .map(|x| {
                            x.as_u64()
                                .and_then(|n| u8::try_from(n).ok())
                                .ok_or("invalid byte")
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    "hex" => hex::decode(value.as_str().ok_or("hex string expected")?)
                        .map_err(|e| e.to_string())?,
                    "base64" => base64::engine::general_purpose::STANDARD
                        .decode(value.as_str().ok_or("base64 string expected")?)
                        .map_err(|e| e.to_string())?,
                    _ => return Err("unknown binary format".into()),
                };
                (REG_BINARY, bytes)
            }
            _ => return Err(format!("unknown registry kind: {kind}")),
        };

        // prepare the data to be included in the cell
        let data_length = u32::try_from(raw_data.len()).map_err(|_| "value data too large")?;
        let (encoded_length, encoded_data) = if raw_data.len() <= 4 {
            // DataLength high bit means bytes are stored directly in Data field.
            let mut inline = [0u8; 4];
            inline[..raw_data.len()].copy_from_slice(&raw_data);
            (data_length | 0x8000_0000, u32::from_le_bytes(inline))
        } else {
            (data_length, self.data_cell(raw_data)?)
        };

        // write VK cell
        let mut vk = Vec::with_capacity(add(VK_HEADER_SIZE, name_utf16.len())?);
        vk.extend(b"vk"); // Signature
        vk.extend(name_length.to_le_bytes()); // NameLength
        vk.extend(encoded_length.to_le_bytes()); // DataLength (high bit = inline)
        vk.extend(encoded_data.to_le_bytes()); // Data (inline or offset)
        vk.extend(reg_type.to_le_bytes()); // Type (REG_* code)
        vk.extend(0u16.to_le_bytes()); // Flags
        vk.extend(0u16.to_le_bytes()); // Spare
        debug_assert_eq!(vk.len(), VK_HEADER_SIZE);
        vk.extend(name_utf16); // Name
        Ok((self.cell(vk)?, name_length, data_length))
    }

    fn key(
        &mut self,
        name: &str,
        map: &Map<String, Value>,
        parent: u32, // HCELL_NIL for ROOT
        depth: usize,
    ) -> Result<(u32, u16), String> {
        if MAX_KEY_DEPTH < depth {
            return Err("registry key nesting exceeds 512 levels".into());
        }
        if name.is_empty() {
            return Err("empty registry key name".into());
        }
        if name.contains(['\\', '\0']) {
            return Err("backslash or NUL in registry key name".into());
        }
        let (name_utf16, name_length) = utf16_name(name, MAX_KEY_NAME_LENGTH)?;

        // Allocate a fixed-size placeholder first, so children can refer to this NK.
        let slot = self.cells.len();
        let me = self.cell(vec![0; add(NK_HEADER_SIZE, name_utf16.len())?])?;
        self.keys = self.keys.checked_add(1).ok_or("too many keys")?;

        let mut sub_keys = Vec::new();
        let mut values = Vec::new();
        let mut seen_sub_keys = HashSet::new();
        let mut seen_values = HashSet::new();
        let mut max_sub_key_name = 0u16;
        let mut max_value_name = 0u16;
        let mut max_value_data = 0u32;
        for (k, v) in map {
            let obj = v
                .as_object()
                .ok_or_else(|| format!("{k}: expected object"))?;
            if obj.get("kind").and_then(Value::as_str).is_some() {
                // Only values have a string 'kind' and limited other properties.
                if obj
                    .keys()
                    .any(|p| p != "kind" && p != "value" && p != "format")
                {
                    return Err(format!("{k}: unknown value property"));
                }
                if !seen_values.insert(registry_fold(k)) {
                    return Err(format!("duplicate value name: {k}"));
                }
                let (value, name_len, data_len) = self.value(k, obj)?;
                max_value_name = max_value_name.max(name_len);
                max_value_data = max_value_data.max(data_len);
                values.push(value);
            } else {
                if !seen_sub_keys.insert(registry_fold(k)) {
                    return Err(format!("duplicate subkey name: {k}"));
                }
                let (sub_key, name_len) = self.key(k, obj, me, add(depth, 1)?)?;
                max_sub_key_name = max_sub_key_name.max(name_len);
                sub_keys.push((k, sub_key));
            }
        }
        sub_keys.sort_by(|(a, _), (b, _)| registry_cmp(a, b));
        let (sub_key_list, sub_key_count) = if sub_keys.is_empty() {
            (HCELL_NIL, 0u32)
        } else {
            // write LI cell
            let count = u16::try_from(sub_keys.len()).map_err(|_| "too many subkeys")?;
            let mut li = Vec::with_capacity(add(LI_HEADER_SIZE, mul(4, sub_keys.len())?)?);
            li.extend(b"li"); // Signature
            li.extend(count.to_le_bytes()); // Count
            debug_assert_eq!(li.len(), LI_HEADER_SIZE);
            for (_, offset) in sub_keys.iter() {
                li.extend(offset.to_le_bytes()); // List
            }
            (self.cell(li)?, u32::from(count))
        };

        let (value_list, value_count) = if values.is_empty() {
            (HCELL_NIL, 0u32)
        } else {
            // write value list cell (has no header)
            let mut list = Vec::with_capacity(mul(4, values.len())?);
            for offset in values.iter() {
                list.extend(offset.to_le_bytes());
            }
            (
                self.cell(list)?,
                u32::try_from(values.len()).map_err(|_| "too many values")?,
            )
        };

        // write NK cell
        let flags = if parent == HCELL_NIL {
            KEY_HIVE_ENTRY | KEY_NO_DELETE
        } else {
            0u16
        };
        let mut nk = Vec::with_capacity(add(NK_HEADER_SIZE, name_utf16.len())?);
        nk.extend(b"nk"); // Signature
        nk.extend(flags.to_le_bytes()); // Flags
        nk.extend(0u64.to_le_bytes()); // LastWriteTime
        nk.extend([0]); // AccessBits
        nk.extend([0]); // Spare1
        nk.extend(0u16.to_le_bytes()); // Spare2
        nk.extend(parent.to_le_bytes()); // Parent
        nk.extend(sub_key_count.to_le_bytes()); // SubKeyCounts[0]
        nk.extend(0u32.to_le_bytes()); // SubKeyCounts[1] (volatile)
        nk.extend(sub_key_list.to_le_bytes()); // SubKeyLists[0]
        nk.extend(HCELL_NIL.to_le_bytes()); // SubKeyLists[1] (volatile)
        nk.extend(value_count.to_le_bytes()); // ValueList.Count
        nk.extend(value_list.to_le_bytes()); // Value-list offset.
        nk.extend(HCELL_SK.to_le_bytes()); // Security
        nk.extend(HCELL_NIL.to_le_bytes()); // Class
        nk.extend(max_sub_key_name.to_le_bytes()); // MaxNameLen
        nk.extend(0u16.to_le_bytes()); // UserFlags, VirtControlFlags, Debug
        nk.extend(0u32.to_le_bytes()); // MaxClassLen
        nk.extend(max_value_name.to_le_bytes()); // MaxValueNameLen (low 16 bits)
        nk.extend(0u16.to_le_bytes()); // MaxValueNameLen (high 16 bits)
        nk.extend(max_value_data.to_le_bytes()); // MaxValueDataLen
        nk.extend(0u32.to_le_bytes()); // WorkVar
        nk.extend(name_length.to_le_bytes()); // NameLength
        nk.extend(0u16.to_le_bytes()); // ClassLength
        debug_assert_eq!(nk.len(), NK_HEADER_SIZE);
        nk.extend(name_utf16);
        debug_assert_eq!(self.cells[slot].len(), nk.len());
        self.cells[slot] = nk;
        Ok((me, name_length))
    }

    fn serialize(&self, root: u32) -> Result<Vec<u8>, String> {
        let allocated_size = to_usize(self.next_offset)?;
        let total_size = align(add(allocated_size, cell_size(0)?)?, BLOCK_SIZE)?;
        let hbin_size = checked_offset(total_size)?;
        let free_size = sub(total_size, allocated_size)?;
        debug_assert!(8 <= free_size && free_size % 8 == 0);

        let mut hive = Vec::with_capacity(add(BLOCK_SIZE, total_size)?);

        // write the base block
        hive.extend(b"regf"); // Signature
        hive.extend(1u32.to_le_bytes()); // Sequence1
        hive.extend(1u32.to_le_bytes()); // Sequence2
        hive.extend(0u64.to_le_bytes()); // TimeStamp
        hive.extend(1u32.to_le_bytes()); // Major
        hive.extend(5u32.to_le_bytes()); // Minor
        hive.extend(0u32.to_le_bytes()); // Type (primary)
        hive.extend(1u32.to_le_bytes()); // Format (direct memory load)
        hive.extend(root.to_le_bytes()); // RootCell
        hive.extend(hbin_size.to_le_bytes()); // Length (total hbin bytes)
        hive.extend(1u32.to_le_bytes()); // Cluster (512b sector)
        extend_with_zeros(&mut hive, 64)?; // FileName
        extend_with_zeros(&mut hive, 396)?; // Reserved1
        let checksum = hive[0..508]
            .chunks_exact(4)
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
            .fold(0, |a, b| a ^ b)
            .clamp(1, u32::MAX - 1);
        hive.extend(checksum.to_le_bytes()); // CheckSum (XOR over header)
        extend_with_zeros(&mut hive, 3584)?; // Reserved2
        debug_assert_eq!(hive.len(), BLOCK_SIZE);

        // write HBIN
        hive.extend(b"hbin"); // Signature
        hive.extend(0u32.to_le_bytes()); // FileOffset (relative)
        hive.extend(hbin_size.to_le_bytes()); // Size (hbin bytes)
        hive.extend(0u64.to_le_bytes()); // Reserved1
        hive.extend(0u64.to_le_bytes()); // TimeStamp
        hive.extend(0u32.to_le_bytes()); // Spare
        debug_assert_eq!(hive.len(), BLOCK_SIZE + HBIN_HEADER_SIZE);

        // build SK cell
        let mut sk = Vec::with_capacity(add(SK_HEADER_SIZE, SD.len())?);
        sk.extend(b"sk"); // Signature
        sk.extend(0u16.to_le_bytes()); // Reserved
        sk.extend(HCELL_SK.to_le_bytes()); // Flink
        sk.extend(HCELL_SK.to_le_bytes()); // Blink
        sk.extend(self.keys.to_le_bytes()); // ReferenceCount
        sk.extend(u32::try_from(SD.len()).unwrap().to_le_bytes()); // DescriptorLength
        sk.extend(SD); // Descriptor

        // write all allocated cells
        for cell in std::iter::once(&sk).chain(self.cells.iter()) {
            let size = cell_size(cell.len())?;
            let negative_size = -i32::try_from(size).map_err(|_| "allocated cell too large")?;
            hive.extend(negative_size.to_le_bytes());
            hive.extend(cell);
            extend_with_zeros(&mut hive, sub(sub(size, cell.len())?, 4)?)?;
        }

        // write the final free cell
        hive.extend(
            i32::try_from(free_size)
                .map_err(|_| "free cell too large")?
                .to_le_bytes(),
        );
        extend_with_zeros(&mut hive, sub(free_size, 4)?)?;
        debug_assert_eq!(hive.len(), BLOCK_SIZE + total_size);

        Ok(hive)
    }
}

fn run() -> Result<(), String> {
    // parse the command line
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() > 2 {
        return Err("usage: json2hive [INPUT.json|-] [OUTPUT.dat|-]".into());
    }

    // read the JSON input
    let mut input = String::new();
    match args.first().map(String::as_str).unwrap_or("-") {
        "-" => {
            io::stdin()
                .read_to_string(&mut input)
                .map_err(|e| e.to_string())?;
        }
        path => {
            File::open(path)
                .map_err(|e| e.to_string())?
                .read_to_string(&mut input)
                .map_err(|e| e.to_string())?;
        }
    }

    // convert the data
    let json: Value = serde_json::from_str(&input).map_err(|e| e.to_string())?;
    let tree = json
        .as_object()
        .ok_or("JSON input must be an object")?
        .get("ROOT")
        .and_then(Value::as_object)
        .ok_or("JSON input must have one ROOT object")?;
    let mut hive = Hive::new()?;
    let (root, _) = hive.key("ROOT", tree, HCELL_NIL, 1)?;
    let output = hive.serialize(root)?;

    // write the hive output
    match args.get(1).map(String::as_str).unwrap_or("-") {
        "-" => io::stdout()
            .lock()
            .write_all(&output)
            .map_err(|e| e.to_string())?,
        path => File::create(path)
            .map_err(|e| e.to_string())?
            .write_all(&output)
            .map_err(|e| e.to_string())?,
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("json2hive: {e}");
        process::exit(1)
    }
}
