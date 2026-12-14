#!/usr/bin/env python3
"""Zero-dependency CLI inspector for standard 3GPP Wireshark .pcapng captures (DLT 252).

Parses standard IETF PCAPNG Section Header, Interface Description, and Enhanced
Packet Blocks carrying Wireshark EXPORTED_PDU (LINKTYPE_WIRESHARK_UPPER_PDU = 252)
headers (`nr-rrc.*`, `lte-rrc.*`, `nas-5gs`, `nas-eps`, `sip`, `gsm_a.dtap`).
If `tshark` (Wireshark 4.x+) is installed on PATH, automatically enriches the
report with decoded 3GPP message names and handover / SCG failure indicators.

Usage:
    python tools/inspect_3gpp_pcapng.py traces/01_5g_nr_sa_rrc_setup_registration_reconfig.pcapng
    python tools/inspect_3gpp_pcapng.py traces/ --json
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
from typing import Any

PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_IDB = 0x00000001
PCAPNG_EPB = 0x00000006
DLT_WIRESHARK_UPPER_PDU = 252

# Standard Wireshark epan/exported_pdu.h TLV tag numbers (public IETF/Wireshark spec)
EXP_PDU_TAG_END_OF_OPT = 0
EXP_PDU_TAG_PROTO_NAME = 12
EXP_PDU_TAG_IPV4_SRC = 20
EXP_PDU_TAG_IPV4_DST = 21
EXP_PDU_TAG_DISSECTOR_DATA = 14


def parse_exported_pdu(packet_bytes: bytes) -> dict[str, Any]:
    """Extract standard Wireshark EXPORTED_PDU TLV tags and raw 3GPP PDU hex."""
    offset = 0
    proto = "unknown"
    src_ip = None
    dst_ip = None
    n = len(packet_bytes)

    while offset + 4 <= n:
        tag_type, tag_len = struct.unpack_from(">HH", packet_bytes, offset)
        offset += 4
        if tag_type == EXP_PDU_TAG_END_OF_OPT:
            break
        val = packet_bytes[offset : offset + tag_len]
        padded_len = (tag_len + 3) & ~3
        offset += padded_len

        if tag_type == EXP_PDU_TAG_PROTO_NAME:
            proto = val.rstrip(b"\x00").decode("ascii", errors="replace")
        elif tag_type == EXP_PDU_TAG_IPV4_SRC and len(val) == 4:
            src_ip = socket.inet_ntoa(val)
        elif tag_type == EXP_PDU_TAG_IPV4_DST and len(val) == 4:
            dst_ip = socket.inet_ntoa(val)

    pdu = packet_bytes[offset:]
    direction = "TR"
    if ".ul." in proto or src_ip == "10.0.0.1":
        direction = "UL (UE -> Network)"
    elif ".dl." in proto or ".bcch" in proto or ".pcch" in proto or src_ip == "10.0.0.2":
        direction = "DL (Network -> UE)"

    return {
        "dissector": proto,
        "direction": direction,
        "pdu_bytes": len(pdu),
        "pdu_hex": pdu.hex(),
    }


def parse_pcapng_file(path: Path) -> dict[str, Any]:
    """Read a standard PCAPNG file and summarize 3GPP frames."""
    raw = path.read_bytes()
    pos = 0
    total_len = len(raw)
    link_types: list[int] = []
    frames: list[dict[str, Any]] = []
    interface_info: dict[int, dict[str, Any]] = {}
    endian = "<"

    while pos + 12 <= total_len:
        block_type = struct.unpack_from("<I", raw, pos)[0]

        if block_type == PCAPNG_SHB:
            if pos + 28 > total_len:
                break
            byte_order_magic = raw[pos + 8 : pos + 12]
            if byte_order_magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif byte_order_magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                break

        block_len = struct.unpack_from(endian + "I", raw, pos + 4)[0]
        if block_len < 12 or pos + block_len > total_len:
            break

        trailing_len = struct.unpack_from(endian + "I", raw, pos + block_len - 4)[0]
        if trailing_len != block_len:
            break

        body = raw[pos + 8 : pos + block_len - 4]
        block_type = struct.unpack_from(endian + "I", raw, pos)[0]

        if block_type == PCAPNG_IDB and len(body) >= 8:
            link_type, _reserved, _snap_len = struct.unpack_from(endian + "HHI", body, 0)
            link_types.append(link_type)
            interface_id = len(interface_info)
            interface_info[interface_id] = {
                "link_type": link_type,
                "timestamp_units_per_second": 1_000_000.0,
            }

            option_offset = 8
            while option_offset + 4 <= len(body):
                option_code, option_len = struct.unpack_from(endian + "HH", body, option_offset)
                option_offset += 4
                if option_code == 0:
                    break
                if option_offset + option_len > len(body):
                    break
                option_value = body[option_offset : option_offset + option_len]
                option_offset += (option_len + 3) & ~3
                if option_code == 9 and option_value:
                    resolution = option_value[0]
                    if resolution & 0x80:
                        interface_info[interface_id]["timestamp_units_per_second"] = (
                            2.0 ** (resolution & 0x7F)
                        )
                    else:
                        interface_info[interface_id]["timestamp_units_per_second"] = (
                            10.0 ** resolution
                        )
        elif block_type == PCAPNG_EPB and len(body) >= 20:
            iface_id, ts_high, ts_low, cap_len, _orig_len = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if 20 + cap_len > len(body):
                break
            pkt = body[20 : 20 + cap_len]
            ts_ticks = (ts_high << 32) | ts_low
            timestamp_units = interface_info.get(iface_id, {}).get(
                "timestamp_units_per_second", 1_000_000.0
            )
            meta = parse_exported_pdu(pkt)
            frames.append(
                {
                    "index": len(frames) + 1,
                    "interface_id": iface_id,
                    "timestamp_s": round(ts_ticks / timestamp_units, 6),
                    **meta,
                }
            )

        pos += block_len

    tshark_summary = run_optional_tshark(path)
    counts = Counter(f["dissector"] for f in frames)
    return {
        "file": str(path),
        "bytes": total_len,
        "link_types": link_types,
        "is_upper_pdu_252": DLT_WIRESHARK_UPPER_PDU in link_types,
        "frame_count": len(frames),
        "dissector_counts": dict(counts),
        "frames": frames,
        "tshark_decoded": tshark_summary,
    }


def run_optional_tshark(path: Path) -> list[str] | None:
    """If Wireshark's `tshark` CLI is available, extract one-line 3GPP packet summaries."""
    tshark_bin = shutil.which("tshark")
    if not tshark_bin:
        return None
    try:
        proc = subprocess.run(
            [tshark_bin, "-r", str(path), "-T", "fields", "-e", "frame.number", "-e", "_ws.col.Protocol", "-e", "_ws.col.Info"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except OSError:
        return None
    return None


def collect_targets(target: Path) -> list[Path]:
    if target.is_dir():
        return sorted(target.rglob("*.pcapng"))
    return [target]


def print_human_report(report: dict[str, Any]) -> None:
    print(f"=== {Path(report['file']).name} ({report['bytes']} bytes, {report['frame_count']} frames, DLT={report['link_types']}) ===")
    for frame in report["frames"]:
        hex_preview = frame["pdu_hex"][:40] + ("..." if len(frame["pdu_hex"]) > 40 else "")
        print(
            f"  #{frame['index']:02d} | t={frame['timestamp_s']:>10.3f}s | {frame['dissector']:<24} | "
            f"{frame['direction']:<18} | {frame['pdu_bytes']:>3d} B | hex={hex_preview}"
        )
    if report["tshark_decoded"]:
        print("  --- tshark 3GPP decode ---")
        for line in report["tshark_decoded"]:
            print(f"  {line}")
    print()


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect 3GPP Wireshark .pcapng captures (LINKTYPE_WIRESHARK_UPPER_PDU = 252).")
    parser.add_argument("target", type=Path, help="Path to a .pcapng file or directory of .pcapng files.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary.")
    args = parser.parse_args()

    if not args.target.exists():
        print(f"Error: {args.target} does not exist.", file=sys.stderr)
        return 1

    files = collect_targets(args.target)
    reports = [parse_pcapng_file(f) for f in files]
    if args.json:
        print(json.dumps(reports, indent=2))
    else:
        for rep in reports:
            print_human_report(rep)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
