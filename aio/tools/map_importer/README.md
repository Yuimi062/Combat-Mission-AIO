# AIO offline cross-title map import module (`map_importer`)

Offline `.btt` converter for this research prototype: translates the static terrain, building, and non-unit scenario layers of CMBS (`v0x8B..v0x9B`) maps into CMSF2 `v0x9B` format, and emits an asset gap report (`.aio_manifest.json`).

## Usage

Every command requires `PYTHONPATH=<repo>/aio/tools`.

```powershell
# Show a summary of a CMSF2 v0x9B map structure
python -m map_importer.cli inspect <map.btt> [--json]

# Verify byte-lossless round-trip of CMSF2 v0x9B (includes RLE+LZSS recompression)
python -m map_importer.cli roundtrip <map.btt> [-o repacked.btt]

# Batch-verify a CMSF2 v0x9B corpus
python -m map_importer.cli verify-corpus "<CMSF2>\Game Files" [--repack]

# Batch-verify a CMBS (v0x8B..v0x9B) corpus
python -m map_importer.cli verify-cmbs-corpus "<CMBS>\Game Files"

# Convert a CMBS .btt to CMSF2 v0x9B .btt + .aio_manifest.json
python -m map_importer.cli convert-cmbs <cmbs.btt> -o <out.btt> -t <template.btt> --aio-profile cmbs --pack-dir <PACK_DIR>
```

- `-t/--template` must point to a clean CMSF2 `v0x9B` `.btt` template from your local installation (defaults to `./compare_SF2.btt`).
- `--pack-dir` must point to a **single pack directory containing `manifest.json`** (for example `outputs/<publish>/mods/cmbs_runtime`), not the top-level publish root. When `manifest.json` declares `runtime_tables`, `data/runtime_tables.aio.bin` is required.
- `--aio-profile` defaults to `native` (legacy normalization); `cmbs` enables Wave1/2/3 asset mapping: it preserves btype `0..3`, maps wall `[style,door,signed]` through `cmbs_to_cmsf2_facade_style_v1`, and requires `--lossy-wall-bool` if a wall has nonzero legacy boolean flags that cannot be represented directly in CMSF2.

Other switches: `--map-only`, `--keep-inactive-flavors`, `--drop-independent-buildings`, `--preserve-wall-damage`, `--preserve-units`, `--lossy-wall-bool`, `--manifest <path>`.

## Format differences (`CMBS v0x8B..v0x9B` → `CMSF2 v0x9B`)

1. **Outer header**: for `ver > 0x94`, CMSF2 has an extra 2-byte `compat_version` after `meta2`; CMBS (`title_id=0x0A`) lacks this field.
2. **Building records**: CMBS stores four walls (16 bytes total) per floor (`[facade,b,c,d]` per wall); CMSF2 uses 12 bytes. `native` takes `[0,1,2]` and normalizes by the legacy rule; `cmbs` takes `[0,1,3]`, keeps btype 0..3 verbatim, and rejects or explicitly drops >3.
3. **Grid cells**: on load, `effective_ver <= 0x8D` automatically applies `+9` to `field_8bit >= 0x40`; conversion to `v0x9B` normalizes this ahead of time.
4. **Post-Grid cells**: CMBS is a fixed 4 bytes/cell (`<HBB`); CMSF2 `v0x9B` prefixes `u8 plen + bit_payload`, so it converts to 6 bytes/cell.
5. **Non-unit scenario layers**: by default the source `meta1`/`meta2`, AI plans, target areas, deployment zones and weather are preserved and the incompatible CMBS `TOENode` units are zeroed. `meta1`/`meta2` are copied byte for byte; AI-plan records from `v0x8B..v0x8D` are upgraded to the `v0x9B` wire layout (two absent optional-presence bytes per record), while `v0x94`/`v0x9B` records are already byte-identical. `--map-only` instead uses the clean template header and tail. `--preserve-units` still requires a `v0x9B` source.

## Semantic mapping rules (`terrain_mapper.py`)

- **Ground (`code_6bit`)**: `9->7`, `10->11`, `14->13`, `29->19`, `46->12`.
- **Vegetation (`field_7bit`)**: CMBS `37..44` maps to CMSF2 `17..20, 33..36` (`37->35,38->34,39->33,40->36,41->20,42->18,43->19,44->17`).
- **Flavor objects (`compact_objects.category_i8`)**: 21 CMBS-only categories `34..55` map to CMSF2 `1..24`.
- **Building facades (`facade_u8`)**: `native` folds numbers above 31 modulo; `cmbs` uses the fixed crosswalk `cmbs_to_cmsf2_facade_style_v1` (0 stays 0, 1..27 verbatim, 28..33→32..37, 34..36→28..30, 37→38, 38..69→39..70), and an unmapped value errors directly.

## `.aio_manifest.json` fields

- `schema_version` (currently `1`), `pipeline` (`"aio_offline_map_importer"`).
- `source_file`/`output_file`/`source_title_id`/`source_version`/`target_version`/`grid_cells`/`grid_meters`/`scenario_layers_preserved`.
- `scenario_source_version`: the effective version of the scenario stream, `min(outer_version, inner_version)` (the same value the grid-cell rule uses; an outer `0x8B` container is read as `0x8B` even if its inner marker says `0x9B`).
- `scenario_layers`: present only when the layers were actually preserved — byte counts in/out, `identity`, records upgraded/verbatim, terrain-objective and objective counts.
- A preserve request whose source has no extractable post-map tail (missing AI/world-state block or unparseable) is a format error, not a silent template fallback; only `--map-only` selects the template header and tail.
- `toe_bridge`: `status` records whether forces were stripped or translated, `source_toe_counts`, `requires`.

Unit migration: by default CMBS `TOENode` forces are stripped (converted output is an empty order of battle; `source_toe_counts` is recorded in the manifest). On a `v0x9B` source you can pass `--preserve-units` with a `--pack-dir` to translate forces and nation identity; older source versions refuse that option. Raw metadata preservation is not legacy force migration.
