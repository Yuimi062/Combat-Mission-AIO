# AIO Public Prototype (CMBS → CMSF2)

An experimental **proof-of-concept and research prototype** exploring cross-title interoperability in the CMx2 engine—specifically translating **Combat Mission Black Sea (CMBS)** data and scenarios to run on **Combat Mission Shock Force 2 (CMSF2)**.

This project is intended for technical research into binary-level game compatibility, data schema mapping, and runtime memory patching. Extensions and experiments building on this proof-of-concept for additional Combat Mission (CM) titles are welcome. It combines three parts:

- **Offline data pipeline (`aio/tools/`, `aio/db/`)**: Extracts game records from a local CMBS installation, maps identities and fields using CMSF2 compatibility rules, and packs `.brz` archives alongside binary runtime tables.
- **Offline map converter (`aio/tools/map_importer/`)**: Converts CMBS `.btt` terrain, buildings, and non-unit scenario layers into CMSF2 `v0x9B` format.
- **Runtime middleware (`aio/middleware/`)**: A 32-bit Windows DLL injected into CMSF2 that loads the generated packs and patches native table lookups, entity loading, and asset routing in memory.

## Current Status

### Implemented
- **CMBS → CMSF2 offline pipeline (`aio/tools/`, `aio/db/`)**: CLI workflow for source export, schema/ID mapping, binary runtime table generation, and `.brz` asset packing.
- **CMSF2 runtime middleware (`aio/middleware/`)**: Win32 DLL (`v2.13`) and injector supporting `BlackSea` pack loading, shadow table routing (formations, vehicles, weapons, ammo, personnel), editor/Quick Battle purchase hooks, and terrain/foliage/building/weather unlocks.
- **Offline map converter (`aio/tools/map_importer/`)**: Standalone `.btt` translator for CMBS terrain, buildings, and non-unit scenario layers into CMSF2 `v0x9B` format (see [map_importer/README.md](aio/tools/map_importer/README.md)).

### Not Implemented
- **Other CMx2 titles & editor multi-title support**: Only CMBS → CMSF2 is implemented; the editor/middleware does not yet support other titles (e.g., Cold War or WWII).
- **Direct in-game CMBS map loading**: Cross-title map import exists only in the offline `map_importer` converter; CMSF2 cannot load raw CMBS `.btt` files directly at runtime.
- **Target stability & bundled assets**: Built against hardcoded CMSF2 `v2.13` offsets; no game executables, archives, strings, or captures are included.

## Repository Layout

| Path | Purpose |
| :--- | :--- |
| `aio/tools/` | Offline Python tools for source extraction, conversion, packing, map import (`map_importer/`), plus the Win32 injector (`injector.cpp`, `build_injector.bat`) |
| `aio/middleware/` | CMSF2 native runtime middleware (`aio_middleware.dll` C++ source and CMake build) |
| `aio/db/` | Conversion rules, schemas, field maps, and crosswalk bindings (no game data) |
| `aio/docs/hook_manifest.md` | Generated hook registry verified during CMake builds |

## Prerequisites

- Windows (32-bit target environment for CMSF2)
- Python 3 (with `pefile` for reading PE executables)
- Visual Studio 2022 Build Tools + CMake (to build the Win32 middleware DLL and injector)
- Local installations of CMBS and CMSF2 (plus your own extracted strings and capture files)

---

## Workflow

### 1. Export CMBS Source Data

```text
python -B aio/tools/source_generator_cmbs.py --manifest <gen_manifest.json> --output-dir <SOURCE_EXPORT>
```

`--manifest` points to an `aio.cmx2.source-generator-inputs/v1` JSON file describing your local input files:

```json
{
  "schema": "aio.cmx2.source-generator-inputs/v1",
  "title": "CMBS",
  "root": ".",
  "inputs": {
    "executable": {"path": "cmbs_unpacked.exe", "provenance": "local install"},
    "strings":    {"path": "cmbs_strings.txt",  "provenance": "local extract"},
    "capture":    {"path": "capture.json", "provenance": "local capture", "optional": true}
  }
}
```

This runs offline on the local files you specify and writes `run_index.json` and `source_fields/` into `<SOURCE_EXPORT>`. An optional `source_version` field can be included for your own notes; extraction checks `title` (`CMBS`), manifest schema, and PE table structure rather than version strings.

### 2. Populate an Intermediate Database

Copy the bundled rule folders under `aio/db/` (`schema/`, `compat/`, `nations/`, `reference/`, `identity/`) into a separate working directory excluded by `.gitignore` (for example `user-data/db/`), then import the export:

```text
python -B aio/tools/db_import_cmbs.py --export-dir <SOURCE_EXPORT> --db-dir user-data/db
```

Using a separate directory keeps your working database isolated so importing does not overwrite the tracked `aio/db/nations/cmbs.json` in place.

### 3. Convert and Pack Content

```text
python -B aio/tools/import_title_content.py --title cmbs ^
  --source-export-dir <SOURCE_EXPORT> --db-dir user-data/db ^
  --host-exe "<CM Shock Force 2.exe>" --source-exe "<cmbs_unpacked.exe>" ^
  --single-vehicle-membership-capture <capture.json> ^
  --specialist-teams-capture <capture.json> ^
  --work-root aio/.tmp/<run> --publish-root outputs/<publish>
```

- Pass either `--work-root` or `--out-root` (not both) to stage intermediate files under `aio/.tmp/`.
- Always pass `--publish-root` explicitly (for example `outputs/<publish>`); omitting it writes into `mods/` and `Data/` at the repository root.
- `--single-vehicle-membership-capture` is required; additional `--*-capture` options are required for their corresponding conversion stages. Run `python -B aio/tools/import_title_content.py --help` for the full option list.

### 4. Convert Maps / Scenarios (Optional)

```text
python -B -m map_importer.cli convert-cmbs <cmbs.btt> -o <out.btt> -t <compare_SF2.btt> --aio-profile cmbs --pack-dir <PACK_DIR>
```

Set `PYTHONPATH=<repo>/aio/tools` before running.

- `-t/--template` must point to a clean CMSF2 `v0x9B` `.btt` file from your local installation (defaults to `./compare_SF2.btt`).
- `--pack-dir` must point to a **single pack directory containing `manifest.json`** and `data/runtime_tables.aio.bin` (for example `outputs/<publish>/mods/cmbs_runtime`), not the top-level `--publish-root` directory.
- Other subcommands (`inspect`, `roundtrip`, `verify-corpus`, `verify-cmbs-corpus`) and format details are documented in [aio/tools/map_importer/README.md](aio/tools/map_importer/README.md).

### 5. Build the Runtime Middleware (Win32 DLL)

```text
cmake -S aio/middleware -B aio/middleware/build-win32 -A Win32
cmake --build aio/middleware/build-win32 --config Release --target aio_middleware -- /m:2
```

This builds `aio/middleware/aio_middleware.dll`. As part of the build, CMake runs `check_hook_manifest` to verify that [aio/docs/hook_manifest.md](aio/docs/hook_manifest.md) matches `Hooks::Init`.

### 6. Build the Injector and Attach to CMSF2

1. Run `aio/tools/build_injector.bat` to compile `aio/tools/injector.exe`.
2. Launch CMSF2 (`CM Shock Force 2.exe`), then inject the middleware:

```text
aio\tools\injector.exe "CM Shock Force 2.exe" "<path-to-repo>\aio\middleware\aio_middleware.dll"
```

The injector maps the DLL into the game process and invokes its exported `AIO_Initialize` entry point via a remote thread.

### 7. Install Generated Packs for Runtime

The middleware looks for content relative to the directory containing `CM Shock Force 2.exe` (regardless of where `aio_middleware.dll` resides):

1. Copy `outputs/<publish>/mods` and `outputs/<publish>/Data` into your CMSF2 game directory, keeping the directory structure intact:
   - `<exe_dir>/mods/aio_packs.json`
   - Each pack directory referenced by `install_path` (for example `<exe_dir>/mods/cmbs_runtime/` containing `manifest.json` and `data/runtime_tables.aio.bin`)
   - Generated `.brz` archives in `<exe_dir>/Data/`
2. Launch CMSF2 and run `injector.exe` as shown above.
3. Check `<exe_dir>/aio_middleware.log` to confirm pack loading and hook initialization.

---

## Related Projects

- [CMx2-legacy-unpacker](https://github.com/Yuimi062/CMx2-legacy-unpacker) — A utility for working with legacy CMx2 titles.

## Research & Asset Notice

This repository publishes original research tools, mapping definitions, and middleware source code solely for **proof-of-concept demonstration and interoperability study**. Contributions and experiments extending this PoC to support additional Combat Mission titles are welcome. Game executables, archives, strings, and other game assets are not included; you must provide those from your own installations.

## License

This project is licensed under the **PolyForm Noncommercial License 1.0.0** — see [PolyForm NonCommercial 1.0.0.txt](PolyForm%20NonCommercial%201.0.0.txt) for the full terms.
