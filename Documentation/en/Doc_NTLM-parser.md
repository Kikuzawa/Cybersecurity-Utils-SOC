# NTLMSSP Message Parser

СкA script for the detailed parsing of NTLM messages (Type 1 / Type 2 / Type 3). It is designed for SOC analysts and Information Security engineers to quickly extract readable data from raw authentication payloads found in traffic dumps (HTTP, SMB, LDAP) or Windows logs.

## Program Description

The script accepts a string in Base64 or HEX format (even with spaces or line breaks) as input. It automatically locates the NTLM message within it and organizes its structure into a convenient tabular format.

**Key Features:**
* **Smart Parsing:** Automatic format detection (Base64/Hex) and ignoring of external containers (ASN.1/GSS-API/SPNEGO), which allows copying the payload directly from Wireshark "as is".
* **Support for all NTLM stages:**:
    - Type 1 (Negotiate) for extracting client info and requested security flags;
    - Type 2 (Challenge) for extracting Server Challenge, target server name, and TargetInfo parsing;
    - Type 3 (Authenticate) for extracting the user, domain, workstation, and detailed NTLMv2_RESPONSE parsing (including NTProofStr, ClientChallenge, and timestamps).
* **Human-readable Summary:** At the end of the output, the script generates a "SUMMARY" block containing the most critical data for the analyst, stripped of overhead information.

## How It Works

1.  **Input Normalization:** The script sanitizes the input data by removing spaces and special characters, attempting to decode it first as HEX and then as Base64.
2.  **Signature Search:** It searches for the magic byte code NTLMSSP\x00. All data prior to this signature (e.g., SPNEGO headers) is discarded, and an informational warning is displayed.
3.  **Message Type Determination:** The MessageType field (bytes 8-11) is read. Based on this value (1, 2, or 3), the appropriate parsing logic is selected.
4.  **Parsing Fields and Structures:** The script reads *_FIELDS structures (length, maximum length, offset) and extracts payloads based on offsets. It also decodes NegotiateFlags bitmasks and parses the AV_PAIR chain (TargetInfo), converting identifiers into readable names and timestamps (FILETIME) into UTC format.
5.  **Output Formatting:** The collected data is printed as an aligned ASCII table along with a brief summary.

## Usage Examples

The script supports several ways to pass data: via command-line arguments, via a file, or via standard input (stdin).

### 1. Direct Data Input (HEX or Base64)

Parsing a Type 1 message (Negotiate) in Base64 format:
```bash
python3 ntlm_parser.py "TlRMTVNTUAABAAAAB4IIAAAAAAAAAAAAAAAAAAAAAAA="
```
Parsing a message in HEX format (spaces or a 0x prefix are allowed):
```bash
python3 ntlm_parser.py "4e 54 4c 4d 53 53 50 00 01 00 00 00 07 82 08 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
```

Parsing a Type 2 message (Challenge) in HEX format:
```bash
python3 ntlm_parser.py "4e544c4d53535000020000000c000c0030000000010281000123456789abcdef0000000000000000620062003c00000044004f004d00410049004e0002000c0044004f004d00410049004e0001000c005300450052005600450052000400140064006f006d00610069006e002e0063006f006d00030022007300650072007600650072002e0064006f006d00610069006e002e0063006f006d0000000000"
```
Parsing a Type 3 message (Authenticate) in HEX format:
```bash
python3 ntlm_parser.py "4e544c4d5353500003000000180018006a00000018001800820000000c000c0040000000080008004c0000001600160054000000000000009a0000000102000044004f004d00410049004e00750073006500720057004f0052004b00530054004100540049004f004e00c337cd5cbd44fc9782a667af6d427c6de67c20c2d3e77c5625a98c1c31e81847466b29b2df4680f39958fb8c213a9cc6"
```

2. Reading from a File
Useful if the payload is very long (for example, a large Type 3 message with a lengthy NTLMv2 response):
```bash
python3 ntlm_parser.py -f payload.txt
```

3. Using a Pipeline
Convenient for scripting and linking with other utilities (for instance, when parsing logs via grep or jq):
```bash
echo "TlRMTVNTUAABAAAAB4IIAAAAAAAAAAAAAAAAAAAAAAA=" | python3 ntlm_parser.py
```

