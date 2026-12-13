// Copyright (C) 2026 Manuel Meitinger
// SPDX-License-Identifier: GPL-3.0-or-later

//! Convert a standalone REGF 1.3-1.5 primary hive to a JSON registry tree.
//! Usage: hive2json [INPUT.dat|-] [OUTPUT.json|-] (defaults: stdin/stdout).
//! The actual hive root key becomes the JSON ROOT object; hive metadata is ignored.
//! Security descriptors are not read or exported.
use serde_json::{Map, Value};
use std::{
    collections::{HashMap, HashSet},
    env,
    fs::File,
    io::{self, Read, Write},
    process,
};

const MAX_HIVE_SIZE: usize = i32::MAX as usize;
const MAX_KEY_DEPTH: usize = 512; // Maximum key nesting level. (Windows)
const MAX_KEY_NAME_LENGTH: usize = 255; // Maximum key name that is compatible with NUL terminated API calls.
const MAX_VALUE_NAME_LENGTH: usize = 16383; // Maximum value name length. (Windows)
const BLOCK_SIZE: usize = 4096; // REGF size and HBIN alignment.
const HBIN_HEADER_SIZE: usize = 32; // HBIN header size.
const INDEX_HEADER_SIZE: usize = 4; // LI/LF/LH/RI cell header size.
const VK_HEADER_SIZE: usize = 20; // VK cell header size (excluding name).
const DB_HEADER_SIZE: usize = 8; // DB cell header size.
const DB_CHUNK_SIZE: usize = 16344; // Maximum data bytes per DB segment.
const NK_HEADER_SIZE: usize = 76; // NK cell header size (excluding name).
const KEY_COMP_NAME: u16 = 0x0020; // Flag indicating a compressed NK name.
const VALUE_COMP_NAME: u16 = 0x0001; // Flag indicating a compressed VK name.
const REG_SZ: u32 = 1; // String format.
const REG_EXPAND_SZ: u32 = 2; // Expandable string format.
const REG_BINARY: u32 = 3; // Binary format.
const REG_DWORD: u32 = 4; // 32 bit integer format.
const REG_MULTI_SZ: u32 = 7; // Multiple strings format.
const REG_QWORD: u32 = 11; // 64 bit integer format.
const HCELL_NIL: u32 = 0xffff_ffff; // Absent cell reference.

fn add(a: usize, b: usize) -> Result<usize, String> {
    a.checked_add(b).ok_or_else(|| "size overflow".into())
}

fn mul(a: usize, b: usize) -> Result<usize, String> {
    a.checked_mul(b).ok_or_else(|| "size overflow".into())
}

fn to_usize(offset: u32) -> Result<usize, String> {
    usize::try_from(offset).map_err(|_| "offset exceeds platform size".into())
}

fn bytes(data: &[u8], offset: usize, length: usize) -> Result<&[u8], String> {
    let end = add(offset, length)?;
    data.get(offset..end).ok_or_else(|| "truncated hive".into())
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    Ok(u16::from_le_bytes(
        bytes(data, offset, size_of::<u16>())?.try_into().unwrap(),
    ))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        bytes(data, offset, size_of::<u32>())?.try_into().unwrap(),
    ))
}

fn read_i32(data: &[u8], offset: usize) -> Result<i32, String> {
    Ok(i32::from_le_bytes(
        bytes(data, offset, size_of::<i32>())?.try_into().unwrap(),
    ))
}

fn decode_utf16(data: &[u8]) -> Result<Vec<u16>, String> {
    if data.len() % size_of::<u16>() != 0 {
        return Err("odd UTF-16 byte length".into());
    }
    Ok(data
        .chunks_exact(size_of::<u16>())
        .map(|u| u16::from_le_bytes(u.try_into().unwrap()))
        .collect())
}

fn decode_name(data: &[u8], compressed: bool, max_length: usize) -> Result<String, String> {
    let name = if compressed {
        if max_length < data.len() {
            return Err("registry name too long".into());
        }
        data.iter().map(|&b| char::from(b)).collect()
    } else {
        let utf16 = decode_utf16(data)?;
        if max_length < utf16.len() {
            return Err("registry name too long".into());
        }
        String::from_utf16(&utf16).map_err(|_| "invalid UTF-16 registry name")?
    };
    if name.contains('\0') {
        return Err("NUL in registry name".into());
    }
    Ok(name)
}

fn registry_fold(s: &str) -> Vec<u16> {
    // this is the same portable approximation used by json2hive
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

#[derive(Clone, Copy)]
struct Cell {
    start: usize,
    end: usize,
}

struct Hive<'a> {
    data: &'a [u8],
    cells: HashMap<u32, Cell>,
    root: u32,
    version: u32,
}
impl<'a> Hive<'a> {
    fn new(data: &'a [u8]) -> Result<Self, String> {
        if MAX_HIVE_SIZE < data.len() {
            return Err("hive too large".into());
        }
        if data.len() < BLOCK_SIZE {
            return Err("truncated REGF block".into());
        }
        if bytes(data, 0, 4)? != b"regf" {
            return Err("invalid REGF signature".into());
        }
        if read_u32(data, 4)? != read_u32(data, 8)? {
            return Err("dirty hive sequence numbers".into());
        }
        if read_u32(data, 20)? != 1 {
            return Err("unsupported REGF major version".into());
        }
        let version = read_u32(data, 24)?;
        if !(3..=5).contains(&version) {
            return Err("only REGF versions 1.3 through 1.5 are supported".into());
        }
        if read_u32(data, 28)? != 0 {
            return Err("only primary hives are supported".into());
        }
        if read_u32(data, 32)? != 1 {
            return Err("unsupported REGF memory format".into());
        }
        if read_u32(data, 44)? != 1 {
            return Err("unsupported REGF cluster size".into());
        }

        // validate the base-block checksum
        let checksum = data[0..508]
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
            .fold(0, |a, b| a ^ b)
            .clamp(1, u32::MAX - 1);
        if checksum != read_u32(data, 508)? {
            return Err("invalid REGF checksum".into());
        }

        let root = read_u32(data, 36)?;
        if root == HCELL_NIL {
            return Err("hive has no root cell".into());
        }
        let hbins_length = to_usize(read_u32(data, 40)?)?;
        if hbins_length == 0 || hbins_length % BLOCK_SIZE != 0 {
            return Err("invalid HBIN length".into());
        }
        let file_length = add(BLOCK_SIZE, hbins_length)?;
        if data.len() < file_length {
            return Err("file is truncated".into());
        }

        // scan every HBIN and record the exact starts of allocated cells
        let mut cells = HashMap::new();
        let mut relative = 0usize;
        while relative < hbins_length {
            let hbin = add(BLOCK_SIZE, relative)?;
            if bytes(data, hbin, 4)? != b"hbin" {
                return Err(format!("invalid HBIN signature at {relative:#x}"));
            }
            if to_usize(read_u32(data, add(hbin, 4)?)?)? != relative {
                return Err(format!("invalid HBIN file offset at {relative:#x}"));
            }
            let hbin_size = to_usize(read_u32(data, add(hbin, 8)?)?)?;
            if hbin_size < BLOCK_SIZE || hbin_size % BLOCK_SIZE != 0 {
                return Err(format!("invalid HBIN size at {relative:#x}"));
            }
            let relative_end = add(relative, hbin_size)?;
            if hbins_length < relative_end {
                return Err("HBIN extends beyond the REGF length".into());
            }
            let hbin_end = add(BLOCK_SIZE, relative_end)?;
            let mut cursor = add(hbin, HBIN_HEADER_SIZE)?;
            while cursor < hbin_end {
                let signed_size = read_i32(data, cursor)?;
                if signed_size == 0 || signed_size == i32::MIN {
                    return Err(format!("invalid cell size at {:#x}", cursor - BLOCK_SIZE));
                }
                let cell_size = usize::try_from(i64::from(signed_size).abs())
                    .map_err(|_| "cell size exceeds platform size")?;
                if cell_size < 8 || cell_size % 8 != 0 {
                    return Err(format!("unaligned cell at {:#x}", cursor - BLOCK_SIZE));
                }
                let cell_end = add(cursor, cell_size)?;
                if hbin_end < cell_end {
                    return Err(format!("cell crosses HBIN at {:#x}", cursor - BLOCK_SIZE));
                }
                if signed_size < 0 {
                    let offset =
                        u32::try_from(cursor - BLOCK_SIZE).map_err(|_| "cell offset overflow")?;
                    let old = cells.insert(
                        offset,
                        Cell {
                            start: add(cursor, 4)?,
                            end: cell_end,
                        },
                    );
                    if old.is_some() {
                        return Err("duplicate cell offset".into());
                    }
                }
                cursor = cell_end;
            }
            if cursor != hbin_end {
                return Err("cells do not fill HBIN".into());
            }
            relative = relative_end;
        }

        let hive = Self {
            data,
            cells,
            root,
            version,
        };
        hive.cell(root, NK_HEADER_SIZE)?;
        Ok(hive)
    }

    fn cell(&self, offset: u32, minimum: usize) -> Result<&'a [u8], String> {
        if offset == HCELL_NIL {
            return Err("absent cell reference".into());
        }
        let cell = self
            .cells
            .get(&offset)
            .ok_or_else(|| format!("invalid or free cell reference: {offset:#x}"))?;
        let data = &self.data[cell.start..cell.end];
        if data.len() < minimum {
            return Err(format!("cell {offset:#x} is too small"));
        }
        Ok(data)
    }

    fn data(&self, offset: u32, length: usize) -> Result<Vec<u8>, String> {
        if length == 0 {
            return Ok(Vec::new());
        }

        // REGF 1.5 uses DB cells for data larger than a single segment
        if 5 <= self.version && DB_CHUNK_SIZE < length {
            let db = self.cell(offset, DB_HEADER_SIZE)?;
            if &db[0..2] != b"db" {
                return Err("large value does not reference a DB cell".into());
            }
            let count = usize::from(read_u16(db, 2)?);
            let expected = add(length, DB_CHUNK_SIZE - 1)? / DB_CHUNK_SIZE;
            if count != expected {
                return Err("incorrect DB segment count".into());
            }
            let list_offset = read_u32(db, 4)?;
            let list = self.cell(list_offset, mul(count, 4)?)?;
            let mut result = Vec::with_capacity(length);
            for i in 0..count {
                let segment_offset = read_u32(list, mul(i, 4)?)?;
                let remaining = length - result.len();
                let segment_length = remaining.min(DB_CHUNK_SIZE);
                let segment = self.cell(segment_offset, segment_length)?;
                result.extend(&segment[..segment_length]);
            }
            debug_assert_eq!(result.len(), length);
            return Ok(result);
        }

        let cell = self.cell(offset, length)?;
        Ok(cell[..length].to_vec())
    }

    fn value_data(&self, vk: &[u8]) -> Result<Vec<u8>, String> {
        let encoded_length = read_u32(vk, 4)?;
        let length = to_usize(encoded_length & 0x7fff_ffff)?;
        if encoded_length & 0x8000_0000 != 0 {
            if 4 < length {
                return Err("inline value data is longer than four bytes".into());
            }
            return Ok(vk[8..add(8, length)?].to_vec());
        }
        self.data(read_u32(vk, 8)?, length)
    }

    fn string_value(&self, kind: &str, data: &[u8]) -> Result<Value, String> {
        let mut utf16 = decode_utf16(data)?;
        if utf16.last() == Some(&0) {
            utf16.pop();
        }
        if utf16.contains(&0) {
            return Err("NUL in registry string".into());
        }
        let string = String::from_utf16(&utf16).map_err(|_| "invalid UTF-16 registry string")?;
        let mut value = Map::new();
        value.insert("kind".into(), Value::from(kind));
        value.insert("value".into(), Value::from(string));
        Ok(Value::Object(value))
    }

    fn multi_string_value(&self, data: &[u8]) -> Result<Value, String> {
        let utf16 = decode_utf16(data)?;
        if utf16.len() < 2 || utf16[utf16.len() - 2..] != [0, 0] {
            return Err("MULTI_SZ is not double-NUL terminated".into());
        }
        let content = &utf16[..utf16.len() - 2];
        let mut strings = Vec::new();
        if !content.is_empty() {
            for item in content.split(|&u| u == 0) {
                if item.is_empty() {
                    return Err("empty MULTI_SZ item".into());
                }
                strings.push(Value::from(
                    String::from_utf16(item).map_err(|_| "invalid UTF-16 MULTI_SZ item")?,
                ));
            }
        }
        let mut value = Map::new();
        value.insert("kind".into(), Value::from("MULTI_SZ"));
        value.insert("value".into(), Value::Array(strings));
        Ok(Value::Object(value))
    }

    fn word_value<T, const N: usize>(
        &self,
        kind: &str,
        decode: fn([u8; N]) -> T,
        data: &[u8],
    ) -> Result<Value, String>
    where
        T: Into<Value>,
    {
        let bytes: [u8; N] = data
            .try_into()
            .map_err(|_| format!("{kind} requires {N} bytes"))?;

        let mut value = Map::new();
        value.insert("kind".into(), Value::from(kind));
        value.insert("value".into(), decode(bytes).into());
        Ok(Value::Object(value))
    }

    fn binary_value(&self, data: &[u8]) -> Result<Value, String> {
        let mut value = Map::new();
        value.insert("kind".into(), Value::from("BINARY"));
        value.insert("format".into(), Value::from("hex"));
        value.insert("value".into(), Value::from(hex::encode(data)));
        Ok(Value::Object(value))
    }

    fn json_value(&self, reg_type: u32, data: &[u8]) -> Result<Value, String> {
        match reg_type {
            REG_SZ => self.string_value("SZ", data),
            REG_EXPAND_SZ => self.string_value("EXPAND_SZ", data),
            REG_MULTI_SZ => self.multi_string_value(data),
            REG_DWORD => self.word_value("DWORD", u32::from_le_bytes, data),
            REG_QWORD => self.word_value("QWORD", u64::from_le_bytes, data),
            REG_BINARY => self.binary_value(data),
            _ => Err(format!("unsupported registry type: {reg_type}")),
        }
    }

    fn value(&self, offset: u32) -> Result<(String, Value), String> {
        let vk = self.cell(offset, VK_HEADER_SIZE)?;
        if &vk[0..2] != b"vk" {
            return Err(format!("cell {offset:#x} is not a VK cell"));
        }
        let name_length = usize::from(read_u16(vk, 2)?);
        let name_end = add(VK_HEADER_SIZE, name_length)?;
        if vk.len() < name_end {
            return Err("VK name extends beyond its cell".into());
        }
        let flags = read_u16(vk, 16)?;
        let name = decode_name(
            &vk[VK_HEADER_SIZE..name_end],
            flags & VALUE_COMP_NAME != 0,
            MAX_VALUE_NAME_LENGTH,
        )?;
        let data = self.value_data(vk)?;
        let value = self.json_value(read_u32(vk, 12)?, &data)?;
        Ok((name, value))
    }

    fn index(
        &self,
        offset: u32,
        result: &mut Vec<u32>,
        seen: &mut HashSet<u32>,
        maximum: usize,
        depth: usize,
    ) -> Result<(), String> {
        if MAX_KEY_DEPTH < depth {
            return Err("subkey index nesting exceeds 512 levels".into());
        }
        if !seen.insert(offset) {
            return Err("cyclic or duplicate subkey index".into());
        }
        let index = self.cell(offset, INDEX_HEADER_SIZE)?;
        let count = usize::from(read_u16(index, 2)?);
        match &index[0..2] {
            b"li" => {
                let required = add(INDEX_HEADER_SIZE, mul(count, 4)?)?;
                if index.len() < required {
                    return Err("truncated LI index".into());
                }
                for i in 0..count {
                    result.push(read_u32(index, add(INDEX_HEADER_SIZE, mul(i, 4)?)?)?);
                    if maximum < result.len() {
                        return Err("subkey index contains too many entries".into());
                    }
                }
            }
            b"lf" | b"lh" => {
                let required = add(INDEX_HEADER_SIZE, mul(count, 8)?)?;
                if index.len() < required {
                    return Err("truncated LF/LH index".into());
                }
                for i in 0..count {
                    result.push(read_u32(index, add(INDEX_HEADER_SIZE, mul(i, 8)?)?)?);
                    if maximum < result.len() {
                        return Err("subkey index contains too many entries".into());
                    }
                }
            }
            b"ri" => {
                let required = add(INDEX_HEADER_SIZE, mul(count, 4)?)?;
                if index.len() < required {
                    return Err("truncated RI index".into());
                }
                for i in 0..count {
                    let child = read_u32(index, add(INDEX_HEADER_SIZE, mul(i, 4)?)?)?;
                    self.index(child, result, seen, maximum, add(depth, 1)?)?;
                }
            }
            _ => return Err(format!("unknown subkey index at {offset:#x}")),
        }
        Ok(())
    }

    fn subkeys(&self, count: u32, list: u32) -> Result<Vec<u32>, String> {
        if count == 0 {
            if list != HCELL_NIL {
                return Err("empty subkey list has a cell reference".into());
            }
            return Ok(Vec::new());
        }
        if list == HCELL_NIL {
            return Err("nonempty subkey list has no cell reference".into());
        }
        let count = to_usize(count)?;
        let mut result = Vec::new();
        self.index(list, &mut result, &mut HashSet::new(), count, 1)?;
        if result.len() != count {
            return Err("subkey count does not match its index".into());
        }
        Ok(result)
    }

    fn key(
        &self,
        offset: u32,
        parent: u32,
        depth: usize,
        seen_keys: &mut HashSet<u32>,
    ) -> Result<(String, Map<String, Value>), String> {
        if MAX_KEY_DEPTH < depth {
            return Err("registry key nesting exceeds 512 levels".into());
        }
        if !seen_keys.insert(offset) {
            return Err("cyclic or duplicate NK reference".into());
        }
        let nk = self.cell(offset, NK_HEADER_SIZE)?;
        if &nk[0..2] != b"nk" {
            return Err(format!("cell {offset:#x} is not an NK cell"));
        }
        let flags = read_u16(nk, 2)?;
        if parent != HCELL_NIL && read_u32(nk, 16)? != parent {
            return Err("NK cell parent reference is inconsistent".into());
        }
        let name_length = usize::from(read_u16(nk, 72)?);
        let name_end = add(NK_HEADER_SIZE, name_length)?;
        if nk.len() < name_end {
            return Err("NK name extends beyond its cell".into());
        }
        let name = decode_name(
            &nk[NK_HEADER_SIZE..name_end],
            flags & KEY_COMP_NAME != 0,
            MAX_KEY_NAME_LENGTH,
        )?;
        if parent != HCELL_NIL && name.is_empty() {
            return Err("empty registry key name".into());
        }
        if name.contains('\\') {
            return Err("backslash in registry key name".into());
        }

        let mut map = Map::new();
        let mut value_names = HashSet::new();
        let value_count = to_usize(read_u32(nk, 36)?)?;
        let value_list = read_u32(nk, 40)?;
        if value_count == 0 {
            if value_list != HCELL_NIL {
                return Err("empty value list has a cell reference".into());
            }
        } else {
            if value_list == HCELL_NIL {
                return Err("nonempty value list has no cell reference".into());
            }
            let list = self.cell(value_list, mul(value_count, 4)?)?;
            let mut seen_values = HashSet::new();
            for i in 0..value_count {
                let value_offset = read_u32(list, mul(i, 4)?)?;
                if !seen_values.insert(value_offset) {
                    return Err("duplicate VK cell reference".into());
                }
                let (value_name, value) = self
                    .value(value_offset)
                    .map_err(|e| format!("value {value_offset:#x}: {e}"))?;
                if !value_names.insert(registry_fold(&value_name)) {
                    return Err(format!("duplicate value name: {value_name}"));
                }
                if map.insert(value_name.clone(), value).is_some() {
                    return Err(format!("duplicate JSON property: {value_name}"));
                }
            }
        }

        // Stable and volatile lists use the same index formats. Volatile lists are
        // normally absent from an on-disk primary hive, but are accepted if present.
        let mut subkeys = self.subkeys(read_u32(nk, 20)?, read_u32(nk, 28)?)?;
        subkeys.extend(self.subkeys(read_u32(nk, 24)?, read_u32(nk, 32)?)?);
        let mut subkey_names = HashSet::new();
        let mut seen_subkey_offsets = HashSet::new();
        for subkey_offset in subkeys {
            if !seen_subkey_offsets.insert(subkey_offset) {
                return Err("duplicate subkey cell reference".into());
            }
            let (subkey_name, subkey) = self
                .key(subkey_offset, offset, add(depth, 1)?, seen_keys)
                .map_err(|e| format!("subkey {subkey_offset:#x}: {e}"))?;
            if !subkey_names.insert(registry_fold(&subkey_name)) {
                return Err(format!("duplicate subkey name: {subkey_name}"));
            }
            if map
                .insert(subkey_name.clone(), Value::Object(subkey))
                .is_some()
            {
                return Err(format!(
                    "subkey and value share the JSON property: {subkey_name}"
                ));
            }
        }

        // Security and class references are intentionally not dereferenced.
        Ok((name, map))
    }

    fn json(&self) -> Result<Value, String> {
        let (_, root) = self.key(self.root, HCELL_NIL, 1, &mut HashSet::new())?;
        let mut json = Map::new();
        json.insert("ROOT".into(), Value::Object(root));
        Ok(Value::Object(json))
    }
}

fn write_json<W: Write>(mut writer: W, json: &Value) -> Result<(), String> {
    serde_json::to_writer_pretty(&mut writer, json).map_err(|e| e.to_string())?;
    writer.write_all(b"\n").map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    // parse the command line
    let args: Vec<String> = env::args().skip(1).collect();
    if args.len() > 2 {
        return Err("usage: hive2json [INPUT.dat|-] [OUTPUT.json|-]".into());
    }

    // read the hive input
    let mut input = Vec::new();
    match args.first().map(String::as_str).unwrap_or("-") {
        "-" => {
            io::stdin()
                .read_to_end(&mut input)
                .map_err(|e| e.to_string())?;
        }
        path => {
            File::open(path)
                .map_err(|e| e.to_string())?
                .read_to_end(&mut input)
                .map_err(|e| e.to_string())?;
        }
    }

    // convert the data
    let hive = Hive::new(&input)?;
    let json = hive.json()?;

    // write the JSON output
    match args.get(1).map(String::as_str).unwrap_or("-") {
        "-" => write_json(io::stdout().lock(), &json)?,
        path => write_json(File::create(path).map_err(|e| e.to_string())?, &json)?,
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("hive2json: {e}");
        process::exit(1)
    }
}
