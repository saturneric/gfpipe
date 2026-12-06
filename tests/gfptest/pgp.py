# SPDX-License-Identifier: GPL-3.0-or-later
"""Just enough OpenPGP framing to take messages apart and build bad ones.

Packets are kept as (tag, body) with the header rebuilt on output, so a case
can reorder, duplicate, nest or damage them. Nothing here does cryptography:
signatures and ciphertext come from gpg, sq and gfpipe.
"""

from __future__ import annotations

import base64
import bz2
import dataclasses
import re
import struct
import zlib

# Packet tags (RFC 9580 §5).
PKESK, SIG, SKESK, OPS, SECKEY, PUBKEY, SECSUB, COMP, SED, MARKER, LIT, \
    TRUST, UID, PUBSUB, UATTR, SEIPD, MDC, AEAD_OLD, PADDING = \
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 17, 18, 19, 20, 21

NAMES = {PKESK: "PKESK", SIG: "SIG", SKESK: "SKESK", OPS: "OPS", SECKEY: "SECKEY",
         PUBKEY: "PUBKEY", SECSUB: "SECSUB", COMP: "COMP", SED: "SED",
         MARKER: "MARKER", LIT: "LIT", TRUST: "TRUST", UID: "UID",
         PUBSUB: "PUBSUB", UATTR: "UATTR", SEIPD: "SEIPD", MDC: "MDC",
         AEAD_OLD: "AEAD", PADDING: "PADDING"}


@dataclasses.dataclass
class Packet:
    tag: int
    body: bytes
    new_format: bool = True

    def __repr__(self) -> str:
        return f"{NAMES.get(self.tag, self.tag)}({len(self.body)})"


class FramingError(ValueError):
    pass


# --- armor --------------------------------------------------------------------


def crc24(data: bytes) -> int:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def armor(data: bytes, kind: str = "MESSAGE", headers: tuple = (),
          crc: bool = True, width: int = 64) -> bytes:
    b64 = base64.b64encode(data).decode()
    lines = [f"-----BEGIN PGP {kind}-----"]
    lines += [f"{k}: {v}" for k, v in headers]
    lines.append("")
    lines += [b64[i:i + width] for i in range(0, len(b64), width)]
    if crc:
        lines.append("=" + base64.b64encode(crc24(data).to_bytes(3, "big")).decode())
    lines.append(f"-----END PGP {kind}-----")
    return ("\n".join(lines) + "\n").encode()


_BEGIN = re.compile(rb"^-----BEGIN PGP ([A-Z ,0-9/]+)-----\r?$", re.M)


def is_armored(data: bytes) -> bool:
    return _BEGIN.search(data) is not None


def dearmor(data: bytes) -> bytes:
    """The binary of the first armored block (lenient; for our own inputs)."""
    m = _BEGIN.search(data)
    if not m:
        raise FramingError("no armor")
    kind = m.group(1)
    rest = data[m.end():].split(b"\n")
    body = []
    in_headers = True
    for line in rest[1:]:
        s = line.strip()
        if s.startswith(b"-----END PGP"):
            break
        if in_headers:
            if not s:
                in_headers = False
                continue
            if b": " in s:
                continue
            in_headers = False
        if s.startswith(b"=") and len(s) == 5:
            continue
        body.append(s)
    if kind == b"SIGNED MESSAGE":
        raise FramingError("cleartext-signed message; use split_cleartext")
    return base64.b64decode(b"".join(body))


def binary(data: bytes) -> bytes:
    return dearmor(data) if is_armored(data) else data


# --- packets ------------------------------------------------------------------


def _new_len(data: bytes, i: int):
    """(length, header bytes used, partial?) of a new-format length at i."""
    o = data[i]
    if o < 192:
        return o, 1, False
    if o < 224:
        return ((o - 192) << 8) + data[i + 1] + 192, 2, False
    if o == 255:
        return struct.unpack(">I", data[i + 1:i + 5])[0], 5, False
    return 1 << (o & 0x1F), 1, True


def parse(data: bytes) -> list:
    """Split binary OpenPGP data into packets; partial bodies are joined."""
    out = []
    i = 0
    while i < len(data):
        ctb = data[i]
        if not ctb & 0x80:
            raise FramingError(f"bad CTB {ctb:#x} at {i}")
        i += 1
        if ctb & 0x40:
            tag = ctb & 0x3F
            body = b""
            while True:
                if i >= len(data):
                    raise FramingError("truncated length")
                n, used, partial = _new_len(data, i)
                i += used
                if i + n > len(data):
                    raise FramingError("truncated body")
                body += data[i:i + n]
                i += n
                if not partial:
                    break
            out.append(Packet(tag, body, True))
        else:
            tag = (ctb >> 2) & 0x0F
            lt = ctb & 3
            if lt == 3:
                n = len(data) - i
                used = 0
            else:
                used = (1, 2, 4)[lt]
                n = int.from_bytes(data[i:i + used], "big")
            i += used
            if i + n > len(data):
                raise FramingError("truncated body")
            out.append(Packet(tag, data[i:i + n], False))
            i += n
    return out


def new_length(n: int) -> bytes:
    if n < 192:
        return bytes([n])
    if n < 8384:
        n -= 192
        return bytes([(n >> 8) + 192, n & 0xFF])
    return b"\xff" + struct.pack(">I", n)


def encode(tag: int, body: bytes, *, new_format: bool = True,
           partial: int = 0) -> bytes:
    """One packet. partial=2**k splits the body into partial chunks of that size."""
    if not new_format:
        if tag > 15:
            raise ValueError("old format cannot carry this tag")
        if len(body) < 256:
            return bytes([0x80 | (tag << 2), len(body)]) + body
        if len(body) < 65536:
            return bytes([0x81 | (tag << 2)]) + struct.pack(">H", len(body)) + body
        return bytes([0x82 | (tag << 2)]) + struct.pack(">I", len(body)) + body
    out = bytes([0xC0 | tag])
    if partial:
        k = partial.bit_length() - 1
        assert 1 << k == partial and k <= 30
        rest = body
        while len(rest) > partial:
            out += bytes([0xE0 | k]) + rest[:partial]
            rest = rest[partial:]
        return out + new_length(len(rest)) + rest
    return out + new_length(len(body)) + body


def serialize(packets) -> bytes:
    return b"".join(encode(p.tag, p.body, new_format=p.new_format or p.tag > 15)
                    for p in packets)


def literal(data: bytes, fmt: bytes = b"b", name: bytes = b"", date: int = 0) -> bytes:
    """A Literal Data packet body (RFC 9580 §5.9)."""
    return fmt + bytes([len(name)]) + name + struct.pack(">I", date) + data


def literal_data(body: bytes) -> bytes:
    """The data of a Literal Data packet body."""
    n = body[1]
    return body[2 + n + 4:]


def compress(inner: bytes, algo: int = 2) -> bytes:
    """A Compressed Data packet body: 1 ZIP (raw deflate), 2 ZLIB, 3 BZip2."""
    if algo == 0:
        return b"\x00" + inner
    if algo == 1:
        c = zlib.compressobj(9, zlib.DEFLATED, -15)
        return b"\x01" + c.compress(inner) + c.flush()
    if algo == 2:
        return b"\x02" + zlib.compress(inner, 9)
    if algo == 3:
        return b"\x03" + bz2.compress(inner)
    raise ValueError(algo)


def decompress(body: bytes) -> bytes:
    algo, data = body[0], body[1:]
    if algo == 0:
        return data
    if algo == 1:
        return zlib.decompress(data, -15)
    if algo == 2:
        return zlib.decompress(data)
    if algo == 3:
        return bz2.decompress(data)
    raise ValueError(algo)


def flatten(packets) -> list:
    """Packets with every Compressed Data packet replaced by its contents."""
    out = []
    for p in packets:
        if p.tag == COMP:
            out += flatten(parse(decompress(p.body)))
        else:
            out.append(p)
    return out


# Hash algorithm IDs (RFC 9580 §9.5) and the v6 salt size of each (Table 23).
HASHES = {1: "MD5", 2: "SHA1", 3: "RIPEMD160", 8: "SHA256", 9: "SHA384",
          10: "SHA512", 11: "SHA224", 12: "SHA3-256", 14: "SHA3-512"}
WEAK_HASHES = {1, 2, 3}
SALT_SIZE = {8: 16, 9: 24, 10: 32, 11: 16, 12: 16, 14: 32}

# Signature subpacket types (RFC 9580 §5.2.3.7).
SP_CREATION, SP_ISSUER_KEYID, SP_SYM_PREFS, SP_KEY_FLAGS, SP_FEATURES, \
    SP_ISSUER_FPR, SP_AEAD_PREFS = 2, 16, 11, 27, 30, 33, 39


@dataclasses.dataclass
class Subpacket:
    type: int
    critical: bool
    data: bytes


@dataclasses.dataclass
class Signature:
    version: int
    type: int
    pk_algo: int
    hash_algo: int
    hashed: list
    unhashed: list
    prefix: bytes
    salt: bytes

    def sub(self, t: int, hashed_only: bool = True) -> list:
        area = self.hashed if hashed_only else self.hashed + self.unhashed
        return [s for s in area if s.type == t]


def _subpackets(data: bytes) -> list:
    out, i = [], 0
    while i < len(data):
        n, used, partial = _new_len(data, i)
        if partial:
            raise FramingError("partial length in a subpacket")
        i += used
        if n == 0 or i + n > len(data):
            raise FramingError("bad subpacket length")
        t = data[i]
        out.append(Subpacket(t & 0x7F, bool(t & 0x80), data[i + 1:i + n]))
        i += n
    return out


def parse_sig(body: bytes) -> Signature:
    """A v4 or v6 Signature packet body (RFC 9580 §5.2.3)."""
    v = body[0]
    if v not in (4, 6):
        raise FramingError(f"signature version {v}")
    w = 4 if v == 6 else 2
    sigtype, pk, h = body[1], body[2], body[3]
    i = 4
    hl = int.from_bytes(body[i:i + w], "big")
    i += w
    hashed = _subpackets(body[i:i + hl])
    i += hl
    ul = int.from_bytes(body[i:i + w], "big")
    i += w
    unhashed = _subpackets(body[i:i + ul])
    i += ul
    prefix = body[i:i + 2]
    i += 2
    salt = b""
    if v == 6:
        sl = body[i]
        salt = body[i + 1:i + 1 + sl]
    return Signature(v, sigtype, pk, h, hashed, unhashed, prefix, salt)


def sig_salt_offset(body: bytes) -> int:
    """Where a v6 signature's salt length octet is."""
    hl = int.from_bytes(body[4:8], "big")
    ul = int.from_bytes(body[8 + hl:12 + hl], "big")
    return 12 + hl + ul + 2


@dataclasses.dataclass
class OnePass:
    version: int
    type: int
    hash_algo: int
    pk_algo: int
    salt: bytes
    issuer: bytes  # key ID (v3) or fingerprint (v6)
    last: int


def parse_ops(body: bytes) -> OnePass:
    """A One-Pass Signature packet body (RFC 9580 §5.4)."""
    v = body[0]
    if v == 3:
        return OnePass(3, body[1], body[2], body[3], b"", body[4:12], body[12])
    if v == 6:
        sl = body[4]
        salt = body[5:5 + sl]
        fpr = body[5 + sl:5 + sl + 32]
        return OnePass(6, body[1], body[2], body[3], salt, fpr, body[5 + sl + 32])
    raise FramingError(f"one-pass signature version {v}")


def build_ops(v: int, sigtype: int, h: int, pk: int, issuer: bytes, last: int = 1,
              salt: bytes = b"") -> bytes:
    if v == 3:
        return bytes([3, sigtype, h, pk]) + issuer[:8] + bytes([last])
    return bytes([6, sigtype, h, pk, len(salt)]) + salt + issuer + bytes([last])


@dataclasses.dataclass
class Seipd:
    version: int
    cipher: int = 0
    aead: int = 0
    chunk: int = 0
    salt: bytes = b""


def parse_seipd(body: bytes) -> Seipd:
    if body[0] == 1:
        return Seipd(1)
    if body[0] == 2:
        return Seipd(2, body[1], body[2], body[3], body[4:36])
    raise FramingError(f"SEIPD version {body[0]}")


def esk_version(p: Packet) -> int:
    return p.body[0]


def skesk_s2k(body: bytes):
    """(version, cipher, aead or None, s2k type, s2k hash or None) of a SKESK."""
    v = body[0]
    if v == 4:
        return v, body[1], None, body[2], body[3] if body[2] in (0, 1, 3) else None
    if v == 6:
        # version, count, cipher, aead, s2k length, s2k...
        s2k = body[5]
        return v, body[2], body[3], s2k, body[6] if s2k in (0, 1, 3) else None
    raise FramingError(f"SKESK version {v}")


def cert_prefs(cert: bytes) -> dict:
    """Symmetric, AEAD and feature preferences from a certificate's newest
    self-signatures (direct key or user ID bindings)."""
    prefs = {"sym": None, "aead": None, "features": None}
    for p in parse(cert):
        if p.tag != SIG:
            continue
        try:
            s = parse_sig(p.body)
        except FramingError:
            continue
        if s.type not in (0x10, 0x11, 0x12, 0x13, 0x1F):
            continue
        for sp in s.hashed:
            if sp.type == SP_SYM_PREFS:
                prefs["sym"] = list(sp.data)
            elif sp.type == SP_AEAD_PREFS:
                prefs["aead"] = [(sp.data[i], sp.data[i + 1]) for i in range(0, len(sp.data) - 1, 2)]
            elif sp.type == SP_FEATURES:
                prefs["features"] = sp.data[0] if sp.data else 0
    return prefs


def shape(packets) -> str:
    return " ".join(repr(p) for p in packets)


# --- cleartext signatures -----------------------------------------------------


def split_cleartext(data: bytes):
    """(headers, text lines as written, armored signature block) of a
    cleartext-signed message."""
    text = data.decode("utf-8", "surrogateescape")
    head, _, rest = text.partition("-----BEGIN PGP SIGNED MESSAGE-----")
    lines = rest.split("\n")[1:]
    headers = []
    while lines and lines[0].strip():
        headers.append(lines.pop(0))
    lines.pop(0)
    body, _, sig = "\n".join(lines).partition("\n-----BEGIN PGP SIGNATURE-----")
    return headers, body, "-----BEGIN PGP SIGNATURE-----" + sig


def join_cleartext(headers, body: str, sig: str) -> bytes:
    lines = ["-----BEGIN PGP SIGNED MESSAGE-----"] + list(headers) + [""]
    return ("\n".join(lines) + "\n" + body + "\n" + sig).encode("utf-8", "surrogateescape")
