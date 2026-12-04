"""
Combat Mission Shock Force 2 / CMX2 All-in-One Mod - BRZ Archive Tool
Location: aio/tools/brz_tool.py

Inspects, lists, extracts, and creates .brz files based on CMX2 specifications.

Format Specification (empirically verified on CMSF2 v2.13 archives):
  1. Archive Header:
     - u32 version (little-endian uint32)
       Note: All CMSF2 v2.13 archives (v200a through v211) use version = 0.
     - u32 count   (little-endian uint32, number of files)
  2. Table of Contents (TOC):
     Consists of exactly (count + 1) entries.
     For entries 0 .. count - 1 (the files):
       - u32 offset       (little-endian uint32, byte offset in archive where blob starts)
       - u16 name_length  (little-endian uint16, byte length of filename)
       - name_bytes       (latin1 encoded string)
       - u16 dir_length   (little-endian uint16, byte length of relative directory)
       - rel_dir_bytes    (latin1 encoded string, Windows '\\' separator, no leading/trailing slashes)
     For entry count (the sentinel record):
       - u32 offset       (little-endian uint32, points to end of archive / total file size)
       - u16 name_length  (0x0000)
       - u16 dir_length   (0x0000)
  3. Data Payload:
     Raw, uncompressed file blobs placed back-to-back starting immediately at TOC end
     (offset = toc_size). The size of entry i is (entry[i+1].offset - entry[i].offset).
"""

import sys
import os
import struct
import argparse
import fnmatch
import hashlib

def parse_brz_toc(f):
    """
    Parse the BRZ header and TOC from an open binary file.
    Returns: (version, count, toc_size, entries)
    entries does not include the sentinel entry; each entry has 'size' computed.
    """
    head = f.read(8)
    if len(head) < 8:
        raise ValueError("Invalid file: Header shorter than 8 bytes")
    version, count = struct.unpack('<II', head)
    
    entries = []
    for i in range(count + 1):
        off_bytes = f.read(4)
        if len(off_bytes) < 4:
            raise ValueError(f"Corrupted TOC at entry {i}: unexpected EOF while reading offset")
        offset = struct.unpack('<I', off_bytes)[0]
        
        l1_bytes = f.read(2)
        if len(l1_bytes) < 2:
            raise ValueError(f"Corrupted TOC at entry {i}: unexpected EOF while reading name length")
        l1 = struct.unpack('<H', l1_bytes)[0]
        name = f.read(l1).decode('latin1')
        
        l2_bytes = f.read(2)
        if len(l2_bytes) < 2:
            raise ValueError(f"Corrupted TOC at entry {i}: unexpected EOF while reading dir length")
        l2 = struct.unpack('<H', l2_bytes)[0]
        rel_dir = f.read(l2).decode('latin1')
        
        entries.append({
            'offset': offset,
            'name': name,
            'dir': rel_dir
        })
        
    toc_size = f.tell()
    # Calculate sizes using next entry offset (sentinel provides offset for last file)
    for i in range(count):
        entries[i]['size'] = entries[i+1]['offset'] - entries[i]['offset']
        
    return version, count, toc_size, entries[:-1]  # drop sentinel from returned file list


def _resolve_archive_path(path):
    """
    Helper to resolve archive paths. If the user passed 'Game Files/...' but
    the actual game folder is 'Data/...', automatically fallback and notify.
    """
    if os.path.exists(path):
        return path
    
    # Try replacing 'Game Files' with 'Data'
    normalized = path.replace('/', '\\')
    if "Game Files\\" in normalized or "game files\\" in normalized:
        alt_path = normalized.replace("Game Files\\", "Data\\").replace("game files\\", "Data\\")
        if os.path.exists(alt_path):
            print(f"[Notice] '{path}' not found, redirected to '{alt_path}'", file=sys.stderr)
            return alt_path
            
    return path


def cmd_info(args):
    path = _resolve_archive_path(args.archive)
    if not os.path.exists(path):
        sys.exit(f"Error: Archive not found: {path}")

    total_size = os.path.getsize(path)
    with open(path, 'rb') as f:
        version, count, toc_size, entries = parse_brz_toc(f)
    print(f"Archive: {path}")
    print(f"  Format version: {version}")
    print(f"  Total files:    {count}")
    print(f"  TOC header size:{toc_size:,} bytes")
    print(f"  Archive size:   {total_size:,} bytes")
    
    exts = {}
    for e in entries:
        ext = os.path.splitext(e['name'])[1].lower() or '[no ext]'
        exts[ext] = exts.get(ext, 0) + 1
    print("  File types:")
    for ext, cnt in sorted(exts.items(), key=lambda x: x[1], reverse=True):
        print(f"    {ext:10s}: {cnt}")


def cmd_list(args):
    path = _resolve_archive_path(args.archive)
    if not os.path.exists(path):
        sys.exit(f"Error: Archive not found: {path}")

    with open(path, 'rb') as f:
        version, count, toc_size, entries = parse_brz_toc(f)
    pattern = args.pattern.lower() if args.pattern else None
    matches = 0
    for idx, e in enumerate(entries):
        full = (os.path.join(e['dir'], e['name']) if e['dir'] else e['name']).replace('/', '\\')
        if pattern and not fnmatch.fnmatch(full.lower(), f"*{pattern}*"):
            continue
        matches += 1
        print(f"[{idx:5d}] {e['offset']:010x} | {e['size']:8d} B | {full}")
    print(f"\nDisplayed {matches} / {count} files.")


def cmd_extract(args):
    path = _resolve_archive_path(args.archive)
    if not os.path.exists(path):
        sys.exit(f"Error: Archive not found: {path}")

    out_dir = args.output
    os.makedirs(out_dir, exist_ok=True)
    pattern = args.pattern.lower() if args.pattern else None
    extracted = 0
    
    with open(path, 'rb') as f:
        version, count, toc_size, entries = parse_brz_toc(f)
        for idx, e in enumerate(entries):
            full = (os.path.join(e['dir'], e['name']) if e['dir'] else e['name']).replace('/', '\\')
            if pattern and not fnmatch.fnmatch(full.lower(), f"*{pattern}*"):
                continue
            
            if args.flat:
                dest_path = os.path.join(out_dir, e['name'])
            else:
                dest_path = os.path.join(out_dir, full)
                os.makedirs(os.path.dirname(dest_path), exist_ok=True)
                
            f.seek(e['offset'])
            data = f.read(e['size'])
            with open(dest_path, 'wb') as out_f:
                out_f.write(data)
            extracted += 1
            if args.verbose:
                print(f"Extracted: {full} ({e['size']:,} bytes)")
            
    print(f"Successfully extracted {extracted} files to: {out_dir}")


def _write_brz(file_list, archive_path, version=0, verbose=False, digests=False):
    """Write already-discovered file records as one .brz archive.

    Records carry ``disk_path``, ``name``, ``dir`` and ``size``; each blob is
    streamed once, so a caller that already holds the exact payload set never
    needs a staging copy on disk.  With ``digests`` every record gains the
    streaming ``sha256`` of the bytes that were actually written, which is the
    value a pack can declare instead of re-reading the archive.
    """
    # Sort stably ascending by rel_dir + name
    file_list.sort(key=lambda x: (x['dir'], x['name']))

    # Encode strings to latin1 bytes
    for item in file_list:
        try:
            item['name_bytes'] = item['name'].encode('latin1')
        except UnicodeEncodeError as e:
            raise ValueError(f"Filename '{item['name']}' cannot be encoded in latin1: {e}")
        try:
            item['dir_bytes'] = item['dir'].encode('latin1')
        except UnicodeEncodeError as e:
            raise ValueError(f"Directory path '{item['dir']}' cannot be encoded in latin1: {e}")

    # Calculate TOC size:
    # Header: 8 bytes (version, count)
    # File entries: for each file: 4 (off) + 2 (len name) + name_bytes + 2 (len dir) + dir_bytes
    # Sentinel: 4 (off) + 2 (0) + 2 (0) = 8 bytes
    count = len(file_list)
    toc_size = 8 + sum(8 + len(e['name_bytes']) + len(e['dir_bytes']) for e in file_list) + 8

    # Assign offsets
    current_offset = toc_size
    for item in file_list:
        item['offset'] = current_offset
        current_offset += item['size']
    sentinel_offset = current_offset

    # Ensure output destination folder exists
    out_dir = os.path.dirname(os.path.abspath(archive_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    # Write output .brz
    with open(archive_path, 'wb') as f:
        # 1. Header
        f.write(struct.pack('<II', version, count))

        # 2. File TOC entries
        for item in file_list:
            f.write(struct.pack('<I', item['offset']))
            f.write(struct.pack('<H', len(item['name_bytes'])))
            f.write(item['name_bytes'])
            f.write(struct.pack('<H', len(item['dir_bytes'])))
            f.write(item['dir_bytes'])

        # 3. Sentinel TOC entry
        f.write(struct.pack('<I', sentinel_offset))
        f.write(struct.pack('<H', 0))
        f.write(struct.pack('<H', 0))

        if f.tell() != toc_size:
            raise RuntimeError(f"TOC size mismatch: expected {toc_size}, wrote {f.tell()}")

        # 4. Raw file blobs
        for item in file_list:
            if f.tell() != item['offset']:
                raise RuntimeError(f"Blob offset mismatch for '{item['name']}': expected {item['offset']}, at {f.tell()}")
            written = 0
            digest = hashlib.sha256() if digests else None
            with open(item['disk_path'], 'rb') as in_f:
                while True:
                    chunk = in_f.read(1024 * 1024)
                    if not chunk:
                        break
                    f.write(chunk)
                    written += len(chunk)
                    if digest is not None:
                        digest.update(chunk)
            if written != item['size']:
                raise RuntimeError(
                    f"Payload size changed while packing '{item['name']}': "
                    f"expected {item['size']}, read {written}")
            if digest is not None:
                item['sha256'] = digest.hexdigest()
            if verbose:
                full_display = (os.path.join(item['dir'], item['name']) if item['dir'] else item['name']).replace('/', '\\')
                print(f"Packed: {full_display} ({item['size']:,} bytes)")

        if f.tell() != sentinel_offset:
            raise RuntimeError(f"Archive final size mismatch: expected {sentinel_offset}, got {f.tell()}")

    return count, toc_size, sentinel_offset


def create_brz_from_files(files, archive_path, version=0, verbose=False):
    """Pack an explicit ``(disk_path, archive_name)`` list into one .brz.

    This is the placement-free form of :func:`create_brz`: the caller names the
    payload set itself, so files that a pack already consumes from a producer's
    directory never need a staging copy under ``assets/`` (or a temporary
    directory) just to be archived.  Entry names are the supplied basenames and
    live at the archive root, exactly like :func:`create_brz` over a flat
    directory.

    Returns ``(count, toc_size, sentinel_offset, entries)`` where each entry is
    ``{'name', 'size', 'offset', 'sha256'}`` for the bytes that were written.
    """
    file_list = []
    seen = {}
    for disk_path, archive_name in files:
        if not isinstance(archive_name, str) or not archive_name:
            raise ValueError("archive entry name must be a non-empty string")
        if '/' in archive_name or '\\' in archive_name:
            raise ValueError(f"archive entry name must be a basename: {archive_name!r}")
        key = archive_name.casefold()
        if key in seen:
            raise ValueError(
                f"two payload files would share the archive entry name {archive_name!r}: "
                f"{seen[key]} and {disk_path}")
        seen[key] = disk_path
        if not os.path.isfile(disk_path):
            raise ValueError(f"payload file does not exist: {disk_path}")
        file_list.append({
            'disk_path': os.path.abspath(disk_path),
            'name': archive_name,
            'dir': '',
            'size': os.path.getsize(disk_path),
        })

    count, toc_size, sentinel_offset = _write_brz(
        file_list, archive_path, version=version, verbose=verbose, digests=True)
    entries = [{
        'name': item['name'],
        'size': item['size'],
        'offset': item['offset'],
        'sha256': item['sha256'],
    } for item in file_list]
    return count, toc_size, sentinel_offset, entries


def create_brz(source_dir, archive_path, root=None, version=0, verbose=False):
    """
    Programmatic API to pack a directory tree into a .brz archive.
    """
    source_dir = os.path.abspath(source_dir)
    if not os.path.isdir(source_dir):
        raise ValueError(f"Source directory does not exist or is not a directory: {source_dir}")

    # Determine base directory and virtual prefix
    if root and os.path.isdir(root):
        base_dir = os.path.abspath(root)
        virtual_prefix = ""
    elif root:
        base_dir = source_dir
        virtual_prefix = root.replace('/', '\\').strip('\\')
    else:
        base_dir = source_dir
        virtual_prefix = ""

    # Discover all files recursively
    file_list = []
    for dirpath, _, filenames in os.walk(source_dir):
        for fname in filenames:
            full_disk_path = os.path.join(dirpath, fname)
            rel_to_base = os.path.relpath(full_disk_path, base_dir)
            rel_dir = os.path.dirname(rel_to_base).replace('/', '\\')
            if rel_dir == '.':
                rel_dir = ''
            if virtual_prefix:
                rel_dir = (os.path.join(virtual_prefix, rel_dir) if rel_dir else virtual_prefix).replace('/', '\\')

            file_list.append({
                'disk_path': full_disk_path,
                'name': fname,
                'dir': rel_dir,
                'size': os.path.getsize(full_disk_path)
            })

    return _write_brz(file_list, archive_path, version=version, verbose=verbose)



def cmd_create(args):
    source_dir = args.source
    archive_path = args.archive
    root_arg = args.root
    version = args.version

    # Flexible argument parsing
    if source_dir is None and root_arg is not None:
        source_dir = root_arg
        root_arg = None
    elif archive_path is None and source_dir is not None and root_arg is not None:
        archive_path = source_dir
        source_dir = root_arg
        root_arg = None

    if not source_dir or not archive_path:
        sys.exit("Error: Both source directory and archive output path must be specified.\nUsage: brz_tool.py create <src_dir> <out.brz> [--root ROOT] [--version VERSION]")

    try:
        count, toc_size, total_size = create_brz(
            source_dir=source_dir,
            archive_path=archive_path,
            root=root_arg,
            version=version,
            verbose=args.verbose
        )
    except Exception as e:
        sys.exit(f"Error creating BRZ: {e}")

    print(f"Successfully created BRZ archive: {archive_path}")
    print(f"  Format version: {version}")
    print(f"  Total files:    {count}")
    print(f"  TOC size:       {toc_size:,} bytes")
    print(f"  Archive size:   {total_size:,} bytes")


def main():
    parser = argparse.ArgumentParser(description="CMX2 BRZ Archive Tool (AIO Mod)")
    sub = parser.add_subparsers(dest="cmd")
    
    # info
    p_info = sub.add_parser("info", help="Display archive metadata and file types")
    p_info.add_argument("archive", help="Path to .brz archive")
    
    # list
    p_list = sub.add_parser("list", help="List files contained in archive")
    p_list.add_argument("archive", help="Path to .brz archive")
    p_list.add_argument("-p", "--pattern", help="Filter substring or glob pattern")
    
    # extract
    p_ext = sub.add_parser("extract", help="Extract files from archive")
    p_ext.add_argument("archive", help="Path to .brz archive")
    p_ext.add_argument("-p", "--pattern", help="Filter substring or glob pattern")
    p_ext.add_argument("-o", "--output", default="extracted", help="Destination folder (default: extracted)")
    p_ext.add_argument("--flat", action="store_true", help="Don't preserve folder tree")
    p_ext.add_argument("-v", "--verbose", action="store_true", help="Print each extracted file")

    # create
    p_create = sub.add_parser("create", help="Create a .brz archive from a directory")
    p_create.add_argument("source", nargs="?", default=None, help="Source directory to pack")
    p_create.add_argument("archive", nargs="?", default=None, help="Output .brz archive path")
    p_create.add_argument("--root", default=None, help="Packaging root on disk (relative base) or internal archive root prefix")
    p_create.add_argument("--version", type=int, default=0, help="Format version header (default: 0, matching CMSF2 v2.13)")
    p_create.add_argument("-v", "--verbose", action="store_true", help="Print each packed file")

    args = parser.parse_args()
    if args.cmd == "info":
        cmd_info(args)
    elif args.cmd == "list":
        cmd_list(args)
    elif args.cmd == "extract":
        cmd_extract(args)
    elif args.cmd == "create":
        cmd_create(args)
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
