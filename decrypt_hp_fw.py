#!/usr/bin/env python3
"""
Decrypt HP LaserJet Pro firmware update (.RFU / .FUL) - **explicitly** handling
LBI and rootfs blobs bằng các regex riêng biệt như bạn yêu cầu.

Quy trình per-blob:
    key = SHA-256( seed + project_name + digest_uncompressed )

• <version>0.9  →  AES-128-CBC, IV = 0…0
• <version>2.0  →  AES-256-CBC, IV = 16 byte đứng đầu blob

Script sẽ luôn xuất **hai file** (nếu tồn tại trong manifest):
    <prefix>_LBI.bin
    <prefix>_rootfs.bin
"""

import argparse, base64, re, sys, binascii
from pathlib import Path
from hashlib import sha256
from Crypto.Cipher import AES


# ─── 0. Function support  ───────────────────────────────────────


def _read_until(buf: bytes, pos: int, terminators=b""):
    """Return bytes from *pos* up to (not incl.) first occurrence of byte 0x0A
    **or** 0x0B (default). You may override *terminators* with a different
    single int, single-byte bytes, or bytes sequence.
    """
    if isinstance(terminators, int):
        terminators = bytes([terminators])
    elif not isinstance(terminators, (bytes, bytearray)):
        raise TypeError("terminators must be int or bytes-like")

    end = pos
    buflen = len(buf)
    while end < buflen and buf[end] not in terminators:
        end += 1
    if end == buflen:
        raise ValueError("terminator byte not found")
    return buf[pos:end], end + 1


# ─── 1. XOR seed → b"@* WebFWUpdate" ───────────────────────────────────────
_SEED_TABLE = [
    0x14,
    0x7F,
    0x76,
    0x00,
    0x3D,
    0x3B,
    0x1C,
    0x0C,
    0x09,
    0x2D,
    0x3A,
    0x3E,
    0x14,
    0x04,
]


def _decode_seed() -> bytes:
    return bytes((b ^ (0x54 + i)) for i, b in enumerate(_SEED_TABLE))


# ─── 2. regex ───────────────────────────────────────────────────────────────
PJLCMD_RE = re.compile(rb"@PJL COMMENT VERSION=([^\r\n]+)")
MANIFEST_RE = re.compile(rb"<manifest[^>]*>(.*?)</manifest>", re.S)
VERSION_RE = re.compile(r"<version>([^<]+)")

LBI_DIGEST_RE = re.compile(r"<LBI_blob>.*?<blob_digest_uncompressed>([^<]+)", re.S)
LBI_SIZE_RE = re.compile(r"<LBI_blob>.*?<size_compressed>([^<]+)", re.S)
ROOT_DIGEST_RE = re.compile(r"<rootfs_blob>.*?<blob_digest_uncompressed>([^<]+)", re.S)
ROOT_SIZE_RE = re.compile(r"<rootfs_blob>.*?<size_compressed>([^<]+)", re.S)

# ─── 3. gather info ─────────────────────────────────────────────────────────


def _collect(buf: bytes):
    # project name
    m = PJLCMD_RE.search(buf)
    if not m:
        sys.exit("[!] PJL VERSION not found")
    project = m.group(1).decode()

    # manifest XML
    m = MANIFEST_RE.search(buf)
    if not m:
        sys.exit("[!] manifest XML not found")
    xml = m.group(1).decode()  # nội dung bên trong <manifest>

    # firmware version → AES mode
    ver = VERSION_RE.search(xml).group(1).strip()
    mode = 1 if ver == "0.9" else 2 if ver == "2.0" else 0
    if not mode:
        sys.exit(f"[!] Unsupported firmware version {ver}")

    # pick each blob by regex
    blobs = {}
    try:
        blobs["LBI"] = {
            "size": int(LBI_SIZE_RE.search(xml).group(1)),
            "digest": LBI_DIGEST_RE.search(xml).group(1).encode(),
        }
    except AttributeError:
        pass
    try:
        blobs["rootfs"] = {
            "size": int(ROOT_SIZE_RE.search(xml).group(1)),
            "digest": ROOT_DIGEST_RE.search(xml).group(1).encode(),
        }
    except AttributeError:
        pass

    if not blobs:
        sys.exit("[!] LBI / rootfs blobs not found in manifest")

    # offset ngay sau </manifest>
    payload_pos = buf.find(b"</manifest>") + len(b"</manifest>")
    return project, mode, blobs, payload_pos


# ─── 4. helpers ────────────────────────────────────────────────────────────


def _build_key(project: str, digest: bytes) -> bytes:
    seed = _decode_seed()
    proj = project.encode()

    print("[*] BUILDING KEY:")
    print(f"    ├─ Seed         : {seed!r}")
    print(f"    ├─ Project Name : {proj!r}")
    print(f"    └─ Digest       : {digest!r}")

    print(f"     Lenght Digest: {len(digest)}")

    return sha256(seed + proj + digest).digest()


def _decrypt(ct: bytes, key32: bytes, mode: int) -> bytes:
    if mode == 1:
        iv, data, key = b"\x00" * 16, ct, key32[:16]
    else:
        iv, data, key = ct[:16], ct[16:], key32
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


# ─── 5. CLI ────────────────────────────────────────────────────────────────


def main():
    pa = argparse.ArgumentParser(
        description="Decrypt LBI & rootfs blobs from HP firmware"
    )
    pa.add_argument("-i", "--input", required=True, type=Path)
    pa.add_argument(
        "-o", "--output", type=str, help="Output prefix (default = input stem)"
    )
    args = pa.parse_args()

    buf = args.input.read_bytes()
    project, mode, blobs, pos = _collect(buf)

    print(blobs)
    print(hex(pos))

    tmp_LBI = blobs["LBI"]["digest"]
    tmp_rootfs = blobs["rootfs"]["digest"]

    sha256_LBI = base64.b64decode(tmp_LBI)
    # sha256_LBI = binascii.hexlify(sha256_LBI)

    sha256_rootfs = base64.b64decode(tmp_rootfs)
    # sha256_rootfs = binascii.hexlify(sha256_rootfs)

    print(sha256_LBI)
    print(sha256_rootfs)

    prefix = args.output if args.output else args.input.stem
    Path(prefix).parent.mkdir(parents=True, exist_ok=True)

    print(f"[+] Project Name: {project}   AES MODE: {128 if mode==1 else 256}-CBC\n")

    project = project[:-16]
    pos_size_LBI = pos + 1  # bỏ CR/LF sau manifest
    _, start_LBI_data_encode = _read_until(buf, pos_size_LBI, terminators=b"\x0a")

    size_LBI_compressed = int(_, 16)

    # LBI
    key_LBI = _build_key(project, sha256_LBI)

    ct = buf[start_LBI_data_encode : start_LBI_data_encode + size_LBI_compressed]
    if len(ct) != size_LBI_compressed:
        sys.exit("Blob truncated")

    print(f"    ├─ LBI size: {hex(size_LBI_compressed)} B")
    print(f"Start data encoded LBI: {hex(start_LBI_data_encode)}")
    print(f"End data encoded LBI: {hex(start_LBI_data_encode + size_LBI_compressed)}")
    print(f"Key decrypt LBI: {key_LBI}")
    print(f"Lenght key LBI: {len(key_LBI)}")
    plain_LBI = _decrypt(ct, key_LBI, mode)
    print("[+] Finished LBI Decrypt!\n")

    # out_prefix = args.output if args.output else args.input.stem
    # out_file = Path(f"{out_prefix}_LBI.bin")
    # out_file.write_bytes(plain_LBI)

    # rootfs

    key_rootfs = _build_key(project, sha256_rootfs)

    size_rootfs_compressed = blobs["rootfs"]["size"] + (
        16 - blobs["rootfs"]["size"] % 16
    )

    start_rootfs_data_encode = (
        start_LBI_data_encode
        + size_LBI_compressed
        + len(hex(size_rootfs_compressed)[2:])
        + 1
    )

    ct = buf[
        start_rootfs_data_encode : start_rootfs_data_encode + size_rootfs_compressed
    ]
    if len(ct) != size_rootfs_compressed:
        sys.exit("Blob truncated")

    print(f"    ├─ rootfs size: {hex(size_rootfs_compressed)} B")
    print(f"Start data encoded rootfs: {hex(start_rootfs_data_encode)}")
    print(
        f"End data encoded rootfs: {hex(start_rootfs_data_encode + size_rootfs_compressed)}"
    )
    print(f"Key decrypt rootfs: {key_rootfs}")
    print(f"Lenght key rootfs: {len(key_rootfs)}")
    plain_rootfs = _decrypt(ct, key_rootfs, mode)
    print("[+] Finished rootfs Decrypt!\n")

    # out_prefix = args.output if args.output else args.input.stem
    # out_file = Path(f"{out_prefix}_rootfs.bin")
    # out_file.write_bytes(plain_rootfs)

    out_prefix = args.output if args.output else args.input.stem
    with open(out_prefix, "wb") as f:
        print(f"[+] Writing decrypted blobs to: {out_prefix}")
        # f.write(plain_LBI)
        f.write(plain_rootfs)

    print(f"[+] Finished writing to file {out_prefix} !!!!")


if __name__ == "__main__":
    main()
