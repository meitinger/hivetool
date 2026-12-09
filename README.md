# json2hive / hive2json

Small Rust command-line tools for converting between Windows registry hive files (REGF) and JSON.

Primarily intended for **MSIX registry files** (`Registry.dat`, `User.dat`, `User.Classes.dat`): package editors can describe registry keys and values in JSON, then use `json2hive` to generate a hive for inclusion in an MSIX package. `hive2json` converts an existing hive back to editable JSON.

## Usage

```sh
json2hive [INPUT.json|-] [OUTPUT.dat|-]
hive2json [INPUT.dat|-] [OUTPUT.json|-]
```

Use `-` (or omit a path) for standard input or standard output, respectively.

## JSON format

The top-level `ROOT` object represents the hive root. Nested objects represent subkeys; values use a `kind` and `value` field.

```json
{
  "ROOT": {
    "Software": {
      "Example": {
        "Enabled": { "kind": "DWORD", "value": 1 },
        "Name": { "kind": "SZ", "value": "Example" }
      }
    }
  }
}
```

Supported value kinds include `SZ`, `EXPAND_SZ`, `MULTI_SZ`, `DWORD`, `QWORD`, and `BINARY` (with `hex`, `base64`, or `bytearray` format).

For the complete JSON schema, see [`schema.json`](schema.json).

The tools work on hive files, not the live Windows registry. Security descriptors are not preserved by the JSON representation.
