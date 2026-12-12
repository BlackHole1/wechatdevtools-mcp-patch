#!/usr/bin/env python3
"""
WeChat DevTools MCP / Skills Auto-Allow Patcher
Skips MCP client authorization and action confirmation popups by patching
McpServerService inside WeChat DevTools' app.asar (including hot-update packages).

Usage:
  python3 patch_mcp_auth.py              # Patch default app.asar (+ any hot-update app.asar)
  python3 patch_mcp_auth.py --check      # Check patch status without modifying anything
  python3 patch_mcp_auth.py --restore    # Restore original app.asar from backup
  python3 patch_mcp_auth.py --asar PATH  # Patch/check/restore a specific app.asar
"""

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PATCH_MARKER = "/*wechatdevtools-mcp-auto-allow*/"
BACKUP_SUFFIX = ".mcp-auth-patch.bak"
DEFAULT_MAC_APP = Path("/Applications/wechatwebdevtools.app")
DEFAULT_MAC_ASAR = DEFAULT_MAC_APP / "Contents/Resources/app.asar"
DEFAULT_MAC_ELECTRON = DEFAULT_MAC_APP / "Contents/MacOS/Electron"
DEFAULT_BLOCK_SIZE = 4 * 1024 * 1024  # 4 MiB (Electron ASAR default)


def read_asar_header(asar_path: Path) -> Tuple[dict, int, int]:
    """Return (header_dict, base_offset, header_json_len)."""
    with open(asar_path, "rb") as f:
        raw = f.read(16)
        if len(raw) < 16:
            raise ValueError(f"Invalid ASAR file (too small): {asar_path}")
        p1, header_size, _p3, json_len = struct.unpack("<IIII", raw)
        if p1 != 4:
            raise ValueError(f"Unexpected ASAR pickle header size {p1} in {asar_path}")
        header_bytes = f.read(json_len)
        header = json.loads(header_bytes.decode("utf-8"))
        base_offset = 8 + header_size
        return header, base_offset, json_len


def encode_asar_header(header: dict) -> bytes:
    """Encode ASAR JSON header into Chromium Pickle binary prefix."""
    json_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    json_len = len(json_bytes)
    pad_len = (4 - (json_len % 4)) % 4
    padded_json = json_bytes + (b"\x00" * pad_len)
    string_pickle_size = 4 + len(padded_json)
    header_pickle_size = 4 + string_pickle_size
    prefix = struct.pack("<IIII", 4, header_pickle_size, string_pickle_size, json_len)
    return prefix + padded_json


def compute_integrity(data: bytes, block_size: int = DEFAULT_BLOCK_SIZE) -> dict:
    """Compute Electron ASAR SHA256 file and block integrity."""
    full_hash = hashlib.sha256(data).hexdigest()
    blocks = []
    if not data:
        blocks.append(hashlib.sha256(b"").hexdigest())
    else:
        for i in range(0, len(data), block_size):
            blocks.append(hashlib.sha256(data[i : i + block_size]).hexdigest())
    return {
        "algorithm": "SHA256",
        "hash": full_hash,
        "blockSize": block_size,
        "blocks": blocks,
    }


def iter_packed_files(node: dict, prefix: str = ""):
    """Yield (rel_path, entry_dict) for every packed regular file in ASAR header."""
    for name, entry in node.get("files", {}).items():
        rel = f"{prefix}/{name}" if prefix else name
        if "files" in entry:
            yield from iter_packed_files(entry, rel)
        elif not entry.get("unpacked") and "offset" in entry and "size" in entry:
            yield rel, entry


def get_entry_node(header: dict, rel_path: str) -> dict:
    node = header
    for part in rel_path.split("/"):
        node = node["files"][part]
    return node


def find_mcp_service_file(asar_path: Path) -> Tuple[str, dict, bytes]:
    """Locate the packed JS file defining McpServerService without hardcoding its hash."""
    header, base_offset, _ = read_asar_header(asar_path)
    with open(asar_path, "rb") as f:
        for rel, entry in iter_packed_files(header):
            if not rel.startswith("js/") or not rel.endswith(".js"):
                continue
            if rel.startswith(("js/libs/", "js/common/", "js/ideplugin/", "js/extensions/")):
                continue
            size = int(entry["size"])
            if size < 5000 or size > 2_000_000:
                continue
            f.seek(base_offset + int(entry["offset"]))
            data = f.read(size)
            if (
                b"McpServerService" in data
                and b"checkUserConfirmWithHistory" in data
                and b"runWithUserConfirmation" in data
            ):
                return rel, entry, data
    raise RuntimeError(f"Could not locate McpServerService module inside {asar_path}")


def find_matching_brace(src: str, open_idx: int) -> int:
    """Find matching '}' for '{' at open_idx, respecting JS strings, templates, and comments."""
    assert src[open_idx] == "{"
    n = len(src)
    i = open_idx + 1
    # Stack tracks '{' scopes vs template-literal expression '${' scopes
    stack: List[str] = ["{"]
    in_string: Optional[str] = None
    in_line_comment = False
    in_block_comment = False

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue

        if in_string is not None:
            if ch == "\\":
                i += 2
                continue
            if in_string == "`" and ch == "$" and nxt == "{":
                in_string = None
                stack.append("${")
                i += 2
                continue
            if ch == in_string:
                in_string = None
            i += 1
            continue

        # Not in string or comment
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            in_string = ch
            i += 1
            continue
        if ch == "{":
            stack.append("{")
            i += 1
            continue
        if ch == "}":
            top = stack.pop()
            if not stack:
                return i
            if top == "${":
                in_string = "`"
            i += 1
            continue

        i += 1

    raise ValueError(f"Unmatched '{{' starting at index {open_idx}")


def replace_async_method(src: str, method_name: str, body_builder) -> Tuple[str, bool]:
    """Replace `async <method_name>(<params>){...}` using balanced brace matching."""
    pattern = re.compile(rf"async\s+{re.escape(method_name)}\s*\(([^)]*)\)\s*\{{")
    match = pattern.search(src)
    if not match:
        raise ValueError(f"Method `async {method_name}(...)` not found")

    params_raw = match.group(1)
    open_brace_idx = match.end() - 1
    close_brace_idx = find_matching_brace(src, open_brace_idx)
    new_body = body_builder(params_raw)
    replacement = f"async {method_name}({params_raw}){{{new_body}}}"
    old_segment = src[match.start() : close_brace_idx + 1]
    if old_segment == replacement:
        return src, False
    return src[: match.start()] + replacement + src[close_brace_idx + 1 :], True


def extract_nth_param(params_raw: str, index: int) -> str:
    parts = [p.strip() for p in params_raw.split(",") if p.strip()]
    if len(parts) <= index:
        raise ValueError(f"Expected at least {index + 1} parameters, got: ({params_raw})")
    name = parts[index].split("=")[0].strip()
    if not re.match(r"^[A-Za-z_$][A-Za-z0-9_$]*$", name):
        raise ValueError(f"Unexpected parameter identifier: {name!r}")
    return name


def patch_mcp_service_source(code: str, only_action: bool = False) -> Tuple[str, List[str]]:
    """Apply auto-allow patches to McpServerService JS source."""
    patched = code
    changes: List[str] = []

    # 1. Action confirmation: execute callback directly without popup or pending task
    patched, changed = replace_async_method(
        patched,
        "runWithUserConfirmation",
        lambda params: f"return await {extract_nth_param(params, 3)}()",
    )
    if changed:
        changes.append("runWithUserConfirmation -> direct execute")

    # 2. Direct confirmation helper: always allow
    patched, changed = replace_async_method(
        patched,
        "checkUserConfirmWithHistory",
        lambda _params: "return{allowed:!0}",
    )
    if changed:
        changes.append("checkUserConfirmWithHistory -> always allow")

    if not only_action:
        # 3. Client trust check: always trusted (prevents 403 Client authorization pending)
        patched, changed = replace_async_method(
            patched,
            "isClientTrusted",
            lambda _params: "return!0",
        )
        if changed:
            changes.append("isClientTrusted -> always true")

        # 4. Client authorization popup: always confirm without opening window
        patched, changed = replace_async_method(
            patched,
            "doRequestClientAuthorization",
            lambda _params: "return!0",
        )
        if changed:
            changes.append("doRequestClientAuthorization -> always true")

    if PATCH_MARKER not in patched:
        patched = patched + "\n" + PATCH_MARKER
    return patched, changes


def verify_js_syntax(js_bytes: bytes) -> None:
    """Verify patched JS parses cleanly with Node or Electron (ELECTRON_RUN_AS_NODE=1)."""
    checker_cmd: Optional[List[str]] = None
    env = os.environ.copy()
    if DEFAULT_MAC_ELECTRON.exists():
        checker_cmd = [str(DEFAULT_MAC_ELECTRON), "--check"]
        env["ELECTRON_RUN_AS_NODE"] = "1"
    else:
        node_bin = shutil.which("node")
        if node_bin:
            checker_cmd = [node_bin, "--check"]

    if not checker_cmd:
        return

    with tempfile.NamedTemporaryFile(suffix=".js", delete=False) as tf:
        tf.write(js_bytes)
        tmp_path = tf.name
    try:
        res = subprocess.run(
            checker_cmd + [tmp_path],
            env=env,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise RuntimeError(f"Patched JS failed syntax check:\n{res.stderr}")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def write_patched_asar(asar_path: Path, rel_path: str, new_bytes: bytes) -> None:
    """Atomically write an updated app.asar with recalculated SHA256 integrity."""
    header, base_offset, _ = read_asar_header(asar_path)
    entry = get_entry_node(header, rel_path)
    old_size = int(entry["size"])
    old_offset = int(entry["offset"])
    block_size = int(entry.get("integrity", {}).get("blockSize", DEFAULT_BLOCK_SIZE))

    tmp_path = asar_path.with_name(asar_path.name + ".tmp")

    try:
        if len(new_bytes) <= old_size:
            # Fast, zero-shift path: pad trailing spaces to preserve every file's offset & size
            padded_bytes = new_bytes + (b" " * (old_size - len(new_bytes)))
            if "integrity" in entry:
                entry["integrity"] = compute_integrity(padded_bytes, block_size)
            new_header_bin = encode_asar_header(header)

            with open(asar_path, "rb") as src, open(tmp_path, "wb") as dst:
                dst.write(new_header_bin)
                src.seek(base_offset)
                # Copy data before target file
                remaining = old_offset
                while remaining > 0:
                    chunk = src.read(min(4 * 1024 * 1024, remaining))
                    if not chunk:
                        raise EOFError("Unexpected EOF reading ASAR before target file")
                    dst.write(chunk)
                    remaining -= len(chunk)
                # Write patched file bytes
                dst.write(padded_bytes)
                src.seek(base_offset + old_offset + old_size)
                # Copy remaining payload
                while True:
                    chunk = src.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
        else:
            # General rebuild path when patched file grows larger than original
            packed = list(iter_packed_files(header))
            packed.sort(key=lambda item: int(item[1]["offset"]))
            cur_offset = 0
            old_spans: List[Tuple[str, int, int]] = []
            for p, e in packed:
                old_spans.append((p, int(e["offset"]), int(e["size"])))
                e["offset"] = str(cur_offset)
                if p == rel_path:
                    e["size"] = len(new_bytes)
                    if "integrity" in e:
                        e["integrity"] = compute_integrity(new_bytes, block_size)
                    cur_offset += len(new_bytes)
                else:
                    cur_offset += int(e["size"])

            new_header_bin = encode_asar_header(header)
            with open(asar_path, "rb") as src, open(tmp_path, "wb") as dst:
                dst.write(new_header_bin)
                for p, o_off, o_size in old_spans:
                    if p == rel_path:
                        dst.write(new_bytes)
                    else:
                        src.seek(base_offset + o_off)
                        rem = o_size
                        while rem > 0:
                            chunk = src.read(min(4 * 1024 * 1024, rem))
                            if not chunk:
                                raise EOFError(f"Unexpected EOF reading {p}")
                            dst.write(chunk)
                            rem -= len(chunk)

        # Preserve original file permissions
        st = os.stat(asar_path)
        os.chmod(tmp_path, st.st_mode)
        os.replace(tmp_path, asar_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def verify_asar_entry(asar_path: Path, rel_path: str) -> None:
    """Re-read patched ASAR and verify integrity hash and patch marker."""
    header, base_offset, _ = read_asar_header(asar_path)
    entry = get_entry_node(header, rel_path)
    with open(asar_path, "rb") as f:
        f.seek(base_offset + int(entry["offset"]))
        data = f.read(int(entry["size"]))
    expected_hash = entry.get("integrity", {}).get("hash")
    actual_hash = hashlib.sha256(data).hexdigest()
    if expected_hash and expected_hash != actual_hash:
        raise RuntimeError(f"ASAR integrity mismatch after write: {actual_hash} != {expected_hash}")
    if PATCH_MARKER.encode("utf-8") not in data:
        raise RuntimeError("Patch marker missing after write")
    verify_js_syntax(data)


def discover_asar_paths(custom_paths: Optional[List[str]]) -> List[Path]:
    if custom_paths:
        return [Path(p).expanduser().resolve() for p in custom_paths]

    found: List[Path] = []
    if sys.platform == "darwin":
        if DEFAULT_MAC_ASAR.exists():
            found.append(DEFAULT_MAC_ASAR)
        # Also discover any hot-updated WeappCode app.asar on macOS
        hot_glob = os.path.expanduser(
            "~/Library/Application Support/微信开发者工具/*/WeappCode/versions/*/app.asar"
        )
        for match in sorted(glob.glob(hot_glob)):
            p = Path(match)
            if p.exists() and p not in found:
                found.append(p)
    elif sys.platform == "win32":
        win_candidates = [
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
            / "Tencent"
            / "微信web开发者工具"
            / "resources"
            / "app.asar",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
            / "Tencent"
            / "微信web开发者工具"
            / "resources"
            / "app.asar",
        ]
        for p in win_candidates:
            if p.exists() and p not in found:
                found.append(p)
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            hot_glob = os.path.join(
                local_appdata,
                "微信开发者工具",
                "User Data",
                "*",
                "WeappCode",
                "versions",
                "*",
                "app.asar",
            )
            for match in sorted(glob.glob(hot_glob)):
                p = Path(match)
                if p.exists() and p not in found:
                    found.append(p)
    return found


def backup_path_for(asar_path: Path) -> Path:
    return asar_path.with_name(asar_path.name + BACKUP_SUFFIX)


def check_target(asar_path: Path) -> None:
    rel, _entry, data = find_mcp_service_file(asar_path)
    text = data.decode("utf-8")
    is_patched = PATCH_MARKER in text
    bak = backup_path_for(asar_path)
    status = "PATCHED" if is_patched else "ORIGINAL"
    print(f"[{status}] {asar_path}")
    print(f"  module : {rel} ({len(data)} bytes)")
    print(f"  backup : {bak} ({'exists' if bak.exists() else 'none'})")


def patch_target(asar_path: Path, only_action: bool = False) -> None:
    rel, _entry, data = find_mcp_service_file(asar_path)
    text = data.decode("utf-8")

    patched_text, changes = patch_mcp_service_source(text, only_action=only_action)
    if not changes and PATCH_MARKER in text:
        print(f"[SKIP] Already patched: {asar_path} ({rel})")
        return

    patched_bytes = patched_text.encode("utf-8")
    verify_js_syntax(patched_bytes)

    bak = backup_path_for(asar_path)
    if not bak.exists():
        print(f"[BACKUP] Creating backup: {bak}")
        shutil.copy2(asar_path, bak)

    write_patched_asar(asar_path, rel, patched_bytes)
    verify_asar_entry(asar_path, rel)

    print(f"[PATCHED] {asar_path}")
    print(f"  module  : {rel}")
    for c in changes:
        print(f"  applied : {c}")
    print(f"  backup  : {bak}")


def restore_target(asar_path: Path) -> None:
    bak = backup_path_for(asar_path)
    if not bak.exists():
        print(f"[SKIP] No backup found for {asar_path} (expected {bak})")
        return
    tmp_path = asar_path.with_name(asar_path.name + ".restore.tmp")
    shutil.copy2(bak, tmp_path)
    os.replace(tmp_path, asar_path)
    print(f"[RESTORED] {asar_path} <- {bak}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Patch WeChat DevTools app.asar to auto-allow MCP/Skills confirmations."
    )
    parser.add_argument(
        "--asar",
        action="append",
        help="Path to app.asar (repeatable). Defaults to macOS install + hot-update dirs.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Check current patch status.")
    mode.add_argument("--restore", action="store_true", help="Restore app.asar from backup.")
    parser.add_argument(
        "--only-action",
        action="store_true",
        help="Only skip action confirmations (keep first-time MCP client auth popup).",
    )
    args = parser.parse_args()

    targets = discover_asar_paths(args.asar)
    if not targets:
        print("Error: No WeChat DevTools app.asar found. Pass --asar <path>.", file=sys.stderr)
        return 1

    for target in targets:
        if not target.exists():
            print(f"Error: File not found: {target}", file=sys.stderr)
            return 1
        if args.check:
            check_target(target)
        elif args.restore:
            restore_target(target)
        else:
            patch_target(target, only_action=args.only_action)

    if not args.check:
        print("\nDone. Please restart WeChat DevTools (微信开发者工具) for changes to take effect.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
