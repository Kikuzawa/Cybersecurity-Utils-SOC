#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import struct
import base64
import binascii
import argparse
import datetime

NTLM_SIGNATURE = b"NTLMSSP\x00"
FILETIME_EPOCH = datetime.datetime(1601, 1, 1)

# Table output

def render_table(headers, rows):
    """Simple text-based table (no external libraries) aligned by the longest 
    value in each column."""
    rows = [[str(c) for c in row] for row in rows]
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))

    def fmt_row(cells):
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells))

    lines = [fmt_row(headers), "  ".join("-" * w for w in widths)]
    for row in rows:
        lines.append(fmt_row(row))
    return "\n".join(lines)


def spaced_hex(b: bytes) -> str:
    """Bytes to space-separated hex: b'\\x4e\\x54' -> '4e 54'."""
    return " ".join(f"{x:02x}" for x in b)


# Helper functions

def load_input(raw: str) -> bytes:
    """Accepts a string (base64 or hex, spaces/newlines are ignored)
    and returns raw bytes."""
    cleaned = "".join(raw.split())  # remove spaces/newlines

    # Try parsing as hex
    hex_candidate = cleaned.replace("0x", "").replace(",", "")
    if all(c in "0123456789abcdefABCDEF" for c in hex_candidate) and len(hex_candidate) % 2 == 0:
        try:
            return binascii.unhexlify(hex_candidate)
        except binascii.Error:
            pass

    # Try parsing as base64
    try:
        padded = cleaned + "=" * (-len(cleaned) % 4)
        return base64.b64decode(padded)
    except (binascii.Error, ValueError):
        pass

    raise ValueError("Failed to recognize input data as either HEX or Base64")


def le16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def le32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def le64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def read_field(data: bytes, offset: int):
    """Reads the *_FIELDS structure (Len:2, MaxLen:2, Offset:4) — total of 8 bytes."""
    length = le16(data, offset)
    max_len = le16(data, offset + 2)
    buf_offset = le32(data, offset + 4)
    return length, max_len, buf_offset


def extract_payload(data: bytes, field) -> bytes:
    length, _max_len, offset = field
    return data[offset:offset + length]


def utf16(b: bytes) -> str:
    try:
        return b.decode("utf-16-le")
    except UnicodeDecodeError:
        return b.hex()


def filetime_to_str(ft: int) -> str:
    """FILETIME (100-ns intervals since 1601-01-01) -> human-readable UTC date."""
    microseconds, _rem = divmod(ft, 10)
    dt = FILETIME_EPOCH + datetime.timedelta(microseconds=microseconds)
    return dt.strftime("%Y-%m-%d %H:%M:%S.%f") + " UTC"


def format_version(version: bytes) -> str:
    if len(version) < 8:
        return "(no data)"
    major, minor, build = version[0], version[1], struct.unpack_from("<H", version, 2)[0]
    ntlm_rev = version[7]
    return f"Windows {major}.{minor} build {build}, NTLMRevisionCurrent={ntlm_rev}"


# NegotiateFlags — known bits table (MS-NLMP)

NEGOTIATE_FLAGS = [
    (0x00000001, "NTLMSSP_NEGOTIATE_UNICODE"),
    (0x00000002, "NTLMSSP_NEGOTIATE_OEM"),
    (0x00000004, "NTLMSSP_REQUEST_TARGET"),
    (0x00000010, "NTLMSSP_NEGOTIATE_SIGN"),
    (0x00000020, "NTLMSSP_NEGOTIATE_SEAL"),
    (0x00000040, "NTLMSSP_NEGOTIATE_DATAGRAM"),
    (0x00000080, "NTLMSSP_NEGOTIATE_LM_KEY"),
    (0x00000200, "NTLMSSP_NEGOTIATE_NTLM"),
    (0x00001000, "NTLMSSP_NEGOTIATE_OEM_DOMAIN_SUPPLIED"),
    (0x00002000, "NTLMSSP_NEGOTIATE_OEM_WORKSTATION_SUPPLIED"),
    (0x00008000, "NTLMSSP_NEGOTIATE_ALWAYS_SIGN"),
    (0x00010000, "NTLMSSP_TARGET_TYPE_DOMAIN"),
    (0x00020000, "NTLMSSP_TARGET_TYPE_SERVER"),
    (0x00080000, "NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY"),
    (0x00100000, "NTLMSSP_NEGOTIATE_IDENTIFY"),
    (0x00400000, "NTLMSSP_REQUEST_NON_NT_SESSION_KEY"),
    (0x00800000, "NTLMSSP_NEGOTIATE_TARGET_INFO"),
    (0x02000000, "NTLMSSP_NEGOTIATE_VERSION"),
    (0x20000000, "NTLMSSP_NEGOTIATE_128"),
    (0x40000000, "NTLMSSP_NEGOTIATE_KEY_EXCH"),
    (0x80000000, "NTLMSSP_NEGOTIATE_56"),
]


def decode_flags(flags: int):
    return [name for bit, name in NEGOTIATE_FLAGS if flags & bit]


# AV_PAIR / TargetInfo

AVID_NAMES = {
    0x0000: "MsvAvEOL",
    0x0001: "MsvAvNbComputerName",
    0x0002: "MsvAvNbDomainName",
    0x0003: "MsvAvDnsComputerName",
    0x0004: "MsvAvDnsDomainName",
    0x0005: "MsvAvDnsTreeName",
    0x0006: "MsvAvFlags",
    0x0007: "MsvAvTimestamp",
    0x0008: "MsvAvSingleHost",
    0x0009: "MsvAvTargetName",
    0x000A: "MsvAvChannelBindings",
}

AVID_DESCRIPTIONS = {
    0x0000: "End of list",
    0x0001: "NetBIOS computer name",
    0x0002: "NetBIOS domain name",
    0x0003: "Full DNS server name",
    0x0004: "DNS domain name",
    0x0005: "DNS tree name (forest)",
    0x0006: "Flags (e.g. MIC flag)",
    0x0007: "Timestamp (FILETIME, little-endian)",
    0x0008: "Single host data (SingleHost)",
    0x0009: "Target service SPN",
    0x000A: "Channel Bindings (hash)",
}

AVID_TEXT_FIELDS = {0x0001, 0x0002, 0x0003, 0x0004, 0x0005, 0x0009}


def parse_av_pairs(blob: bytes):
    """Parses a chain of AV_PAIR structures (Id:2, Len:2, Value:Len)."""
    pairs = []
    offset = 0
    while offset + 4 <= len(blob):
        av_id = le16(blob, offset)
        av_len = le16(blob, offset + 2)
        value = blob[offset + 4: offset + 4 + av_len]
        pairs.append((av_id, av_len, value))
        offset += 4 + av_len
        if av_id == 0x0000:  # MsvAvEOL — end of list
            break
    return pairs, blob[offset:]  # (list, tail after EOL if any)


def av_pairs_table(blob: bytes) -> str:
    """TargetInfo/AV_PAIR table: AvId | Value (hex) | Length | Description"""
    pairs, trailing = parse_av_pairs(blob)
    rows = []
    for av_id, av_len, value in pairs:
        name = AVID_NAMES.get(av_id, f"Unknown(0x{av_id:04X})")
        if av_id in AVID_TEXT_FIELDS and av_len > 0:
            decoded = f"{utf16(value)}  ({name})"
        elif av_id == 0x0007 and av_len == 8:
            decoded = f"{filetime_to_str(le64(value, 0))}  ({name})"
        elif av_id == 0x0006 and av_len == 4:
            decoded = f"0x{le32(value, 0):08X}  ({name})"
        elif av_id == 0x0000:
            decoded = f"{name} — {AVID_DESCRIPTIONS.get(av_id, '')}"
        else:
            decoded = f"{value.hex() if value else '(empty)'}  ({name})"
        rows.append([
            f"{av_id} ({name})",
            spaced_hex(value) if value else "-",
            str(av_len),
            decoded,
        ])
    table = render_table(["AvId", "Value (hex)", "Length", "Description"], rows)
    if trailing:
        table += (f"\n\nAdditional data after TargetInfo/EOL ({len(trailing)} bytes): "
                  f"{spaced_hex(trailing)}\n  In ASCII (where possible): "
                  f"{trailing.decode('latin-1', errors='replace')}")
    return table, pairs


def av_pairs_dict(pairs):
    """Convenient dictionary AvId -> decoded value for building the summary block."""
    result = {}
    for av_id, av_len, value in pairs:
        if av_id in AVID_TEXT_FIELDS and av_len > 0:
            result[av_id] = utf16(value)
        elif av_id == 0x0007 and av_len == 8:
            result[av_id] = filetime_to_str(le64(value, 0))
        elif value:
            result[av_id] = value.hex()
    return result


# Type 1 (Negotiate)

def parse_type1(data: bytes) -> str:
    out = []
    out.append("=== NTLMSSP Type 1 (NEGOTIATE_MESSAGE) ===\n")

    rows = [
        ["Signature", spaced_hex(data[0:8]), "NTLMSSP\\0 — protocol signature"],
        ["MessageType", spaced_hex(data[8:12]), "Type 1 (Negotiate)"],
    ]

    flags = le32(data, 12)
    rows.append(["NegotiateFlags", spaced_hex(data[12:16]), f"0x{flags:08X}"])

    offset = 16
    dom_field = ws_field = None
    domain = workstation = b""
    if len(data) >= offset + 8:
        dom_field = read_field(data, offset)
        rows.append(["DomainNameFields", spaced_hex(data[offset:offset+8]),
                     f"Len={dom_field[0]} MaxLen={dom_field[1]} Offset={dom_field[2]}"])
        domain = extract_payload(data, dom_field)
        offset += 8

        ws_field = read_field(data, offset)
        rows.append(["WorkstationFields", spaced_hex(data[offset:offset+8]),
                     f"Len={ws_field[0]} MaxLen={ws_field[1]} Offset={ws_field[2]}"])
        workstation = extract_payload(data, ws_field)
        offset += 8

    version_str = None
    if len(data) >= offset + 8 and (flags & 0x02000000):
        version = data[offset:offset + 8]
        version_str = format_version(version)
        rows.append(["Version", spaced_hex(version), version_str])

    out.append(render_table(["Field", "Value (hex)", "Description"], rows))

    out.append("\nNegotiateFlags bits:")
    for name in decode_flags(flags):
        out.append(f"  - {name}")

    if dom_field and dom_field[0]:
        out.append(f"\nDomain (OEM)      : {domain!r}")
    if ws_field and ws_field[0]:
        out.append(f"Workstation (OEM) : {workstation!r}")

    out.append("\n=== SUMMARY (Type 1 — Negotiate) ===")
    out.append(f"Client Domain       : {domain.decode('latin-1', 'replace') if dom_field and dom_field[0] else '(not specified)'}")
    out.append(f"Workstation         : {workstation.decode('latin-1', 'replace') if ws_field and ws_field[0] else '(not specified)'}")
    if version_str:
        out.append(f"Client OS Version   : {version_str}")
    out.append(f"Requested features  : {', '.join(decode_flags(flags)[:6])}{' ...' if len(decode_flags(flags)) > 6 else ''}")

    return "\n".join(out)


# Type 2 (Challenge from Server)

def parse_type2(data: bytes) -> str:
    out = []
    out.append("=== NTLMSSP Type 2 (CHALLENGE_MESSAGE) ===\n")

    rows = [
        ["Signature", spaced_hex(data[0:8]), "NTLMSSP\\0 — protocol signature"],
        ["MessageType", spaced_hex(data[8:12]), "Type 2 (Challenge)"],
    ]

    target_name_field = read_field(data, 12)
    rows.append(["TargetNameFields", spaced_hex(data[12:20]),
                 f"Len={target_name_field[0]} MaxLen={target_name_field[1]} Offset={target_name_field[2]}"])

    flags = le32(data, 20)
    rows.append(["NegotiateFlags", spaced_hex(data[20:24]), f"0x{flags:08X}"])

    server_challenge = data[24:32]
    rows.append(["ServerChallenge", spaced_hex(server_challenge), "8-byte server challenge"])

    reserved = data[32:40]
    rows.append(["Reserved", spaced_hex(reserved), "Reserved"])

    target_info_field = read_field(data, 40)
    rows.append(["TargetInfoFields", spaced_hex(data[40:48]),
                 f"Len={target_info_field[0]} MaxLen={target_info_field[1]} Offset={target_info_field[2]}"])

    offset = 48
    version_str = None
    if flags & 0x02000000 and len(data) >= offset + 8:
        version = data[offset:offset + 8]
        version_str = format_version(version)
        rows.append(["Version", spaced_hex(version), version_str])
        offset += 8

    out.append(render_table(["Field", "Value (hex)", "Description"], rows))

    out.append("\nNegotiateFlags bits:")
    for name in decode_flags(flags):
        out.append(f"  - {name}")

    target_name = extract_payload(data, target_name_field)
    out.append(f"\nTargetName (UTF-16LE, {target_name_field[0]} bytes): {utf16(target_name)!r}")

    pairs = []
    if target_info_field[0]:
        target_info = extract_payload(data, target_info_field)
        table, pairs = av_pairs_table(target_info)
        out.append("\nTargetInfo Structure:")
        out.append(table)

    av = av_pairs_dict(pairs)
    out.append("\n=== SUMMARY (Type 2 — Challenge) ===")
    out.append(f"Target Name (TargetName)  : {utf16(target_name)}")
    out.append(f"NetBIOS Computer (DC)     : {av.get(0x0001, '-')}")
    out.append(f"NetBIOS Domain            : {av.get(0x0002, '-')}")
    out.append(f"DNS Computer Name (DC)    : {av.get(0x0003, '-')}")
    out.append(f"DNS Domain Name           : {av.get(0x0004, '-')}")
    out.append(f"DNS Forest Name           : {av.get(0x0005, '-')}")
    out.append(f"Server Timestamp          : {av.get(0x0007, '-')}")
    out.append(f"ServerChallenge (hex)     : {server_challenge.hex()}")
    if version_str:
        out.append(f"Server OS Version         : {version_str}")

    return "\n".join(out)


# Type 3 (Authenticate from Client)

def parse_ntlmv2_response(nt_response: bytes):
    """Parses NTLMv2_RESPONSE: NTProofStr(16) + NTLMv2_CLIENT_CHALLENGE.
    Returns (text, dict with key fields)."""
    out = []
    info = {}
    if len(nt_response) <= 24:
        out.append("(Length <= 24 bytes -> this is a classic NTLMv1 response, "
                   "no NTLMv2_CLIENT_CHALLENGE structure present)")
        out.append(f"NT response (hex): {nt_response.hex()}")
        return "\n".join(out), info

    nt_proof_str = nt_response[0:16]
    cc = nt_response[16:]

    rows = [["NTProofStr", spaced_hex(nt_proof_str), "HMAC-MD5 proof of password knowledge"]]
    info["ntproofstr"] = nt_proof_str.hex()

    if len(cc) < 28:
        out.append(f"(Client challenge structure is too short: {cc.hex()})")
        return "\n".join(out), info

    resp_type = cc[0]
    hi_resp_type = cc[1]
    reserved1 = cc[2:4]
    reserved2 = cc[4:8]
    timestamp = le64(cc, 8)
    client_challenge = cc[16:24]
    reserved3 = cc[24:28]
    av_pairs_blob = cc[28:-4] if len(cc) >= 32 else b""
    reserved4 = cc[-4:] if len(cc) >= 4 else b""

    rows.append(["RespType", spaced_hex(bytes([resp_type])), str(resp_type)])
    rows.append(["HiRespType", spaced_hex(bytes([hi_resp_type])), str(hi_resp_type)])
    rows.append(["Reserved1", spaced_hex(reserved1), "Reserved"])
    rows.append(["Reserved2", spaced_hex(reserved2), "Reserved"])
    rows.append(["Timestamp", spaced_hex(cc[8:16]), filetime_to_str(timestamp)])
    rows.append(["ClientChallenge", spaced_hex(client_challenge), "8-byte client challenge"])
    rows.append(["Reserved3", spaced_hex(reserved3), "Reserved"])
    rows.append(["Reserved (end)", spaced_hex(reserved4), "Reserved"])

    out.append(render_table(["Field", "Value (hex)", "Description"], rows))

    info["timestamp"] = filetime_to_str(timestamp)
    info["client_challenge"] = client_challenge.hex()

    table, pairs = av_pairs_table(av_pairs_blob)
    out.append("\nTargetInfo Structure (inside NTLMv2 response):")
    out.append(table)

    info["av"] = av_pairs_dict(pairs)

    return "\n".join(out), info


def parse_type3(data: bytes) -> str:
    out = []
    out.append("=== NTLMSSP Type 3 (AUTHENTICATE_MESSAGE) ===\n")

    rows = [
        ["Signature", spaced_hex(data[0:8]), "NTLMSSP\\0 — protocol signature"],
        ["MessageType", spaced_hex(data[8:12]), "Type 3 (Authenticate)"],
    ]

    offset = 12
    field_names = [
        "LmChallengeResponseFields",
        "NtChallengeResponseFields",
        "DomainNameFields",
        "UserNameFields",
        "WorkstationFields",
    ]
    fields = {}
    for name in field_names:
        fields[name] = read_field(data, offset)
        rows.append([name, spaced_hex(data[offset:offset+8]),
                     f"Len={fields[name][0]} MaxLen={fields[name][1]} Offset={fields[name][2]}"])
        offset += 8

    session_key_field = None
    if len(data) >= offset + 8:
        session_key_field = read_field(data, offset)
        rows.append(["EncryptedRandomSessionKeyFields", spaced_hex(data[offset:offset+8]),
                     f"Len={session_key_field[0]} MaxLen={session_key_field[1]} Offset={session_key_field[2]}"])
        offset += 8

    flags = le32(data, offset)
    rows.append(["NegotiateFlags", spaced_hex(data[offset:offset+4]), f"0x{flags:08X}"])
    offset += 4

    version_str = None
    if flags & 0x02000000 and len(data) >= offset + 8:
        version = data[offset:offset + 8]
        version_str = format_version(version)
        rows.append(["Version", spaced_hex(version), version_str])
        offset += 8

    min_payload_offset = min(f[2] for f in fields.values() if f[0] or f[2])
    mic = None
    if offset + 16 <= min_payload_offset:
        mic = data[offset:offset + 16]
        rows.append(["MIC", spaced_hex(mic), "Message Integrity Code (tamper protection)"])
        offset += 16

    out.append(render_table(["Field", "Value (hex)", "Description"], rows))

    out.append("\nNegotiateFlags bits:")
    for name in decode_flags(flags):
        out.append(f"  - {name}")

    domain = extract_payload(data, fields["DomainNameFields"])
    user = extract_payload(data, fields["UserNameFields"])
    workstation = extract_payload(data, fields["WorkstationFields"])
    lm_response = extract_payload(data, fields["LmChallengeResponseFields"])
    nt_response = extract_payload(data, fields["NtChallengeResponseFields"])

    payload_rows = [
        ["DomainName", spaced_hex(domain), utf16(domain)],
        ["UserName", spaced_hex(user), utf16(user)],
        ["Workstation", spaced_hex(workstation), utf16(workstation)],
    ]
    out.append(f"\n-- Payload (offset {offset}..end, total {len(data)} bytes) --")
    out.append(render_table(["Field", "Value (hex)", "Description"], payload_rows))

    if lm_response:
        out.append(f"\nLmChallengeResponse ({len(lm_response)} bytes): {lm_response.hex()}")
    else:
        out.append("\nLmChallengeResponse: (empty)")

    ntlmv2_text = ""
    ntlmv2_info = {}
    out.append(f"\nNtChallengeResponse ({len(nt_response)} bytes):")
    if nt_response:
        ntlmv2_text, ntlmv2_info = parse_ntlmv2_response(nt_response)
        out.append(ntlmv2_text)
    else:
        out.append("(empty)")

    session_key = None
    if session_key_field and session_key_field[0]:
        session_key = extract_payload(data, session_key_field)
        out.append(f"\nEncryptedRandomSessionKey ({len(session_key)} bytes): {session_key.hex()}")

    # --- Summary ---
    av = ntlmv2_info.get("av", {})
    nt_type = "NTLMv2" if len(nt_response) > 24 else ("NTLMv1" if nt_response else "no response")

    out.append("\n=== SUMMARY (Type 3 — Authenticate) ===")
    out.append(f"Domain                 : {utf16(domain)}")
    out.append(f"User                   : {utf16(user)}")
    out.append(f"Workstation            : {utf16(workstation)}")
    out.append(f"NT Response Type       : {nt_type}")
    if av:
        out.append(f"Target Controller      : {av.get(0x0003, '-')}")
        out.append(f"NetBIOS Domain (AV)    : {av.get(0x0002, '-')}")
        out.append(f"DNS Domain (AV)        : {av.get(0x0004, '-')}")
        out.append(f"Client Timestamp       : {av.get(0x0007, '-')}")
    if "ntproofstr" in ntlmv2_info:
        out.append(f"NTProofStr (hex)       : {ntlmv2_info['ntproofstr']}")
    if "client_challenge" in ntlmv2_info:
        out.append(f"ClientChallenge (hex)  : {ntlmv2_info['client_challenge']}")
    out.append(f"MIC present            : {'yes' if mic and any(mic) else ('field exists but zeroed' if mic else 'no')}")
    out.append(f"Key Exchange (KEY_EXCH): {'yes' if flags & 0x40000000 else 'no'}")
    if session_key:
        out.append(f"EncryptedSessionKey    : {session_key.hex()}")
    if version_str:
        out.append(f"Client OS Version      : {version_str}")

    return "\n".join(out)


# Entry point

def find_ntlm_message(data: bytes) -> bytes:
    """Searches for NTLMSSP signature inside the buffer (in case of ASN.1/GSS wrapper)
    and returns data starting from it."""
    idx = data.find(NTLM_SIGNATURE)
    if idx == -1:
        raise ValueError("Signature 'NTLMSSP\\x00' not found in input data")
    if idx > 0:
        wrapper = data[:idx]
        print(f"[i] Found outer wrapper before NTLMSSP ({idx} bytes), "
              f"likely ASN.1/GSS-API/SPNEGO: {wrapper.hex()}", file=sys.stderr)
    return data[idx:]


def parse_ntlm(data: bytes) -> str:
    ntlm_data = find_ntlm_message(data)
    msg_type = le32(ntlm_data, 8)

    if msg_type == 1:
        return parse_type1(ntlm_data)
    elif msg_type == 2:
        return parse_type2(ntlm_data)
    elif msg_type == 3:
        return parse_type3(ntlm_data)
    else:
        raise ValueError(f"Unknown/unsupported MessageType: {msg_type}")


def main():
    parser = argparse.ArgumentParser(
        description="Parse NTLMSSP messages (Type 1/2/3) from base64 or hex into a readable format."
    )
    parser.add_argument("input", nargs="?", help="Base64 or hex string")
    parser.add_argument("--file", "-f", help="File containing base64/hex string")
    args = parser.parse_args()

    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            raw = fh.read()
    elif args.input:
        raw = args.input
    elif not sys.stdin.isatty():
        raw = sys.stdin.read()
    else:
        parser.error("You must provide a string as an argument, a file via --file, or via stdin")
        return

    try:
        data = load_input(raw)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        result = parse_ntlm(data)
    except ValueError as e:
        print(f"Parsing error: {e}", file=sys.stderr)
        sys.exit(1)

    print(result)


if __name__ == "__main__":
    main()