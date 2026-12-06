# SPDX-License-Identifier: GPL-3.0-or-later
"""Crafting OpenPGP packets that no well-behaved tool would make.

gpg and sq refuse to write most of what the attack cases need: signatures of
the wrong type, bindings without a back-signature, user IDs with control
characters, session keys with broken padding, integrity tags that lie. This
module makes them with the standard library and integer arithmetic, from
the fixtures' unprotected RSA keys; the openssl command line does the only
block cipher (AES in CFB mode) Python lacks.

Every helper here has a positive control in cases/craft_selftest.py: a
signature it makes must verify and a message it encrypts must decrypt, in
gfpipe and gpg alike, so that a case expecting rejection cannot pass because
the helper is broken.
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import shutil
import struct
import subprocess
from typing import Optional

from . import pgp

# --- integers -----------------------------------------------------------------


def mpi(n: int) -> bytes:
    """An MPI (RFC 9580 §3.2)."""
    bits = n.bit_length()
    return struct.pack(">H", bits) + n.to_bytes((bits + 7) // 8, "big")


def read_mpi(b: bytes, i: int):
    bits = struct.unpack(">H", b[i:i + 2])[0]
    n = (bits + 7) // 8
    return int.from_bytes(b[i + 2:i + 2 + n], "big"), i + 2 + n


def i2b(n: int, size: int) -> bytes:
    return n.to_bytes(size, "big")


# --- keys -----------------------------------------------------------------------

# Public key algorithms (RFC 9580 §9.1).
RSA, ELGAMAL, DSA, ECDH, ECDSA, EDDSA_LEGACY, X25519, X448, ED25519, ED448 = \
    1, 16, 17, 18, 19, 22, 25, 26, 27, 28

_NATIVE = {X25519: 32, X448: 56, ED25519: 32, ED448: 57}


@dataclasses.dataclass
class PubKey:
    version: int
    created: int
    algo: int
    body: bytes  # the public key packet body, exactly
    n: int = 0
    e: int = 0
    oid: bytes = b""
    point: bytes = b""

    @property
    def fingerprint(self) -> bytes:
        return fingerprint(self.body)

    @property
    def keyid(self) -> bytes:
        f = self.fingerprint
        return f[-8:] if self.version == 4 else f[:8]

    def prefix(self) -> bytes:
        """What a certification hashes for this key (RFC 9580 §5.2.4)."""
        if self.version == 4:
            return b"\x99" + struct.pack(">H", len(self.body)) + self.body
        return b"\x9b" + struct.pack(">I", len(self.body)) + self.body


def _material_end(body: bytes, i: int, algo: int) -> int:
    """Where the public key material that starts at i ends."""
    if algo in (RSA,):
        _, i = read_mpi(body, i)
        _, i = read_mpi(body, i)
        return i
    if algo in (DSA,):
        for _ in range(4):
            _, i = read_mpi(body, i)
        return i
    if algo in (ELGAMAL,):
        for _ in range(3):
            _, i = read_mpi(body, i)
        return i
    if algo in (ECDSA, EDDSA_LEGACY, ECDH):
        n = body[i]
        i += 1 + n
        _, i = read_mpi(body, i)
        if algo == ECDH:
            i += 1 + body[i]
        return i
    if algo in _NATIVE:
        return i + _NATIVE[algo]
    raise ValueError(f"public key algorithm {algo}")


def public_part(body: bytes) -> bytes:
    """The public key packet body inside a public or secret key body."""
    v = body[0]
    if v == 4:
        return body[:_material_end(body, 6, body[5])]
    if v == 6:
        n = struct.unpack(">I", body[6:10])[0]
        return body[:10 + n]
    raise ValueError(f"key version {v}")


def parse_pubkey(body: bytes) -> PubKey:
    body = public_part(body)
    v, created, algo = body[0], struct.unpack(">I", body[1:5])[0], body[5]
    k = PubKey(v, created, algo, body)
    i = 6 if v == 4 else 10
    if algo == RSA:
        k.n, j = read_mpi(body, i)
        k.e, _ = read_mpi(body, j)
    elif algo in (ECDSA, EDDSA_LEGACY, ECDH):
        n = body[i]
        k.oid = body[i + 1:i + 1 + n]
        p, j = read_mpi(body, i + 1 + n)
        bits = struct.unpack(">H", body[i + 1 + n:i + 3 + n])[0]
        k.point = p.to_bytes((bits + 7) // 8, "big")
    elif algo in _NATIVE:
        k.point = body[i:i + _NATIVE[algo]]
    return k


def fingerprint(public_body: bytes) -> bytes:
    if public_body[0] == 4:
        return hashlib.sha1(b"\x99" + struct.pack(">H", len(public_body)) + public_body).digest()
    return hashlib.sha256(b"\x9b" + struct.pack(">I", len(public_body)) + public_body).digest()


@dataclasses.dataclass
class RsaKey:
    """An RSA key pair, taken from an unprotected v4 secret key packet."""
    pub: PubKey
    d: int
    p: int
    q: int
    u: int

    @property
    def n(self) -> int:
        return self.pub.n

    @property
    def e(self) -> int:
        return self.pub.e

    @property
    def size(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def raw_sign(self, m: int) -> int:
        return pow(m, self.d, self.n)


class NotUnprotected(ValueError):
    pass


def rsa_secret(sec_body: bytes) -> RsaKey:
    """The RSA key of a v4 secret key or subkey packet whose secret is not
    passphrase protected (S2K usage 0)."""
    pub = parse_pubkey(sec_body)
    if pub.version != 4 or pub.algo != RSA:
        raise ValueError(f"not a v4 RSA key (v{pub.version}, algorithm {pub.algo})")
    i = len(pub.body)
    if sec_body[i] != 0:
        raise NotUnprotected(f"secret key is protected (S2K usage {sec_body[i]})")
    i += 1
    d, i = read_mpi(sec_body, i)
    p, i = read_mpi(sec_body, i)
    q, i = read_mpi(sec_body, i)
    u, i = read_mpi(sec_body, i)
    return RsaKey(pub, d, p, q, u)


def replace_rsa_secret(sec_body: bytes, **mpis) -> bytes:
    """A secret key body with some of d, p, q, u replaced, and the checksum
    over the secret MPIs recomputed (so only the values are wrong)."""
    k = rsa_secret(sec_body)
    vals = {"d": k.d, "p": k.p, "q": k.q, "u": k.u}
    vals.update(mpis)
    secret = b"".join(mpi(vals[x]) for x in ("d", "p", "q", "u"))
    return k.pub.body + b"\x00" + secret + struct.pack(">H", sum(secret) & 0xFFFF)


def split_cert(packets):
    """[(primary, [(uid or subkey packet, [its signatures])...])] for a
    transferable key, with the primary's own direct signatures under None."""
    out = []
    for p in packets:
        if p.tag in (pgp.PUBKEY, pgp.SECKEY):
            out.append([p, [[None, []]]])
        elif p.tag in (pgp.UID, pgp.UATTR, pgp.PUBSUB, pgp.SECSUB):
            out[-1][1].append([p, []])
        elif p.tag == pgp.SIG and out:
            out[-1][1][-1][1].append(p)
    return out


def public_packets(packets):
    """A transferable secret key turned into its certificate."""
    out = []
    for p in packets:
        if p.tag == pgp.SECKEY:
            out.append(pgp.Packet(pgp.PUBKEY, public_part(p.body)))
        elif p.tag == pgp.SECSUB:
            out.append(pgp.Packet(pgp.PUBSUB, public_part(p.body)))
        else:
            out.append(p)
    return out


# --- signatures -----------------------------------------------------------------

HASH = {1: "md5", 2: "sha1", 3: "ripemd160", 8: "sha256", 9: "sha384",
        10: "sha512", 11: "sha224", 12: "sha3_256", 14: "sha3_512"}
HASH_ID = {v: k for k, v in HASH.items()}

# DER DigestInfo prefixes (RFC 9580 §5.2.2).
DIGEST_INFO = {
    "md5": bytes.fromhex("3020300c06082a864886f70d020505000410"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "ripemd160": bytes.fromhex("3021300906052b2403020105000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
    "sha3_256": bytes.fromhex("3031300d060960864801650304020805000420"),
    "sha3_512": bytes.fromhex("3051300d060960864801650304020a05000440"),
}


def new_hash(name: str):
    if name == "ripemd160":
        return hashlib.new("ripemd160")
    return hashlib.new(name)


def emsa_pkcs1_v15(name: str, digest: bytes, k: int) -> int:
    t = DIGEST_INFO[name] + digest
    if k < len(t) + 11:
        raise ValueError("key too short for this hash")
    return int.from_bytes(b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t, "big")


def subpacket(t: int, data: bytes, critical: bool = False) -> bytes:
    body = bytes([t | (0x80 if critical else 0)]) + data
    return pgp.new_length(len(body)) + body


def creation_sp(t: int) -> bytes:
    return subpacket(pgp.SP_CREATION, struct.pack(">I", t))


def issuer_sps(key: PubKey) -> bytes:
    """Hashed issuer fingerprint (v4 or v6 form)."""
    return subpacket(pgp.SP_ISSUER_FPR, bytes([key.version]) + key.fingerprint)


def issuer_keyid_sp(key: PubKey) -> bytes:
    return subpacket(pgp.SP_ISSUER_KEYID, key.keyid)


def notation_sp(name: bytes, value: bytes, critical: bool = False,
                human: bool = True) -> bytes:
    flags = b"\x80\x00\x00\x00" if human else b"\x00\x00\x00\x00"
    return subpacket(20, flags + struct.pack(">HH", len(name), len(value)) + name + value,
                     critical)


def text_canonical(data: bytes) -> bytes:
    """Data as a text signature (type 0x01) hashes it: CRLF line endings."""
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def sig_v4_hashed_part(sigtype: int, pk_algo: int, hash_algo: int, hashed: bytes) -> bytes:
    return bytes([4, sigtype, pk_algo, hash_algo]) + struct.pack(">H", len(hashed)) + hashed


def v4_digest(hashed_part: bytes, signed: bytes, hash_name: str) -> bytes:
    h = new_hash(hash_name)
    h.update(signed)
    h.update(hashed_part)
    h.update(b"\x04\xff" + struct.pack(">I", len(hashed_part)))
    return h.digest()


def build_sig_v4(key: RsaKey, sigtype: int, signed: bytes, *, hashed: Optional[bytes] = None,
                 unhashed: Optional[bytes] = None, hash_name: str = "sha256",
                 created: Optional[int] = None, issuer: Optional[PubKey] = None) -> bytes:
    """A v4 RSA signature packet body over `signed` (the bytes the signature
    type covers; see doc_signed, cert_signed). By default the hashed area has
    the creation time and the issuer fingerprint, and the unhashed area the
    issuer key ID, as gpg writes them."""
    who = issuer or key.pub
    if hashed is None:
        hashed = creation_sp(created if created is not None else _now()) + issuer_sps(who)
    if unhashed is None:
        unhashed = issuer_keyid_sp(who)
    hp = sig_v4_hashed_part(sigtype, RSA, HASH_ID[hash_name], hashed)
    digest = v4_digest(hp, signed, hash_name)
    s = key.raw_sign(emsa_pkcs1_v15(hash_name, digest, key.size))
    return hp + struct.pack(">H", len(unhashed)) + unhashed + digest[:2] + mpi(s)


def verify_rsa_v4(key: PubKey, body: bytes, signed: bytes) -> bool:
    """Check a v4 RSA signature body over `signed` (helpers' self-check)."""
    hl = struct.unpack(">H", body[4:6])[0]
    hp = body[:6 + hl]
    ul = struct.unpack(">H", body[6 + hl:8 + hl])[0]
    i = 8 + hl + ul + 2
    s, _ = read_mpi(body, i)
    name = HASH[body[3]]
    digest = v4_digest(hp, signed, name)
    k = (key.n.bit_length() + 7) // 8
    return pow(s, key.e, key.n) == emsa_pkcs1_v15(name, digest, k)


def doc_signed(data: bytes, sigtype: int = 0x00) -> bytes:
    return text_canonical(data) if sigtype == 0x01 else data


def uid_prefix(uid: bytes, attr: bool = False) -> bytes:
    return (b"\xd1" if attr else b"\xb4") + struct.pack(">I", len(uid)) + uid


def cert_signed(primary: PubKey, *, uid: Optional[bytes] = None,
                subkey: Optional[PubKey] = None) -> bytes:
    """What a certification, binding or key signature covers: the primary
    key, then the user ID or the subkey (RFC 9580 §5.2.4)."""
    out = primary.prefix()
    if uid is not None:
        out += uid_prefix(uid)
    if subkey is not None:
        out += subkey.prefix()
    return out


def key_flags_sp(flags: int) -> bytes:
    return subpacket(pgp.SP_KEY_FLAGS, bytes([flags]))


def embedded_sp(sig_body: bytes) -> bytes:
    return subpacket(32, sig_body)


def make_uid_cert(primary: RsaKey, uid: bytes, created: Optional[int] = None) -> list:
    """A User ID packet and a positive certification (0x13) for it."""
    hashed = (creation_sp(created if created is not None else _now())
              + issuer_sps(primary.pub) + key_flags_sp(0x03)
              + subpacket(pgp.SP_FEATURES, b"\x01"))
    sig = build_sig_v4(primary, 0x13, cert_signed(primary.pub, uid=uid), hashed=hashed)
    return [pgp.Packet(pgp.UID, uid), pgp.Packet(pgp.SIG, sig)]


def make_subkey_binding(primary: RsaKey, subkey: PubKey, flags: int, *,
                        backsig: Optional[bytes] = b"", created: Optional[int] = None,
                        hash_name: str = "sha256") -> bytes:
    """A subkey binding signature (0x18). backsig: b"" leaves none out, None
    too; any other value is put in the hashed area as the embedded primary
    key binding signature (0x19)."""
    hashed = (creation_sp(created if created is not None else _now())
              + issuer_sps(primary.pub) + key_flags_sp(flags))
    if backsig:
        hashed += embedded_sp(backsig)
    return build_sig_v4(primary, 0x18, cert_signed(primary.pub, subkey=subkey),
                        hashed=hashed, hash_name=hash_name)


def make_backsig(subkey: RsaKey, primary: PubKey, created: Optional[int] = None) -> bytes:
    """A primary key binding signature (0x19), made by the subkey."""
    return build_sig_v4(subkey, 0x19, cert_signed(primary, subkey=subkey.pub),
                        created=created)


def _now() -> int:
    """Now: not earlier, since the fixture keys are only seconds old and a
    signature older than its key is no signature."""
    import time
    return int(time.time())


# --- ed25519 malleability --------------------------------------------------------

ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493


def ed25519_s_plus_l(sig_body: bytes) -> bytes:
    """An Ed25519 signature body (v4 legacy EdDSA or v6 native) whose S is
    replaced by S + L: the same signature to a lax verifier, an invalid one
    under RFC 8032 §5.1.7."""
    v = sig_body[0]
    w = 4 if v == 6 else 2
    hl = int.from_bytes(sig_body[4:4 + w], "big")
    ul = int.from_bytes(sig_body[4 + w + hl:4 + 2 * w + hl], "big")
    i = 4 + 2 * w + hl + ul + 2
    if v == 6:
        i += 1 + sig_body[i]
    algo = sig_body[2]
    if algo == ED25519:
        r, s = sig_body[i:i + 32], sig_body[i + 32:i + 64]
        s2 = (int.from_bytes(s, "little") + ED25519_L).to_bytes(32, "little")
        return sig_body[:i] + r + s2 + sig_body[i + 64:]
    if algo == EDDSA_LEGACY:
        r, j = read_mpi(sig_body, i)
        s, k = read_mpi(sig_body, j)
        # Legacy EdDSA writes S's native little-endian octets as a
        # big-endian MPI.
        native = s.to_bytes(32, "big")
        s2 = (int.from_bytes(native, "little") + ED25519_L).to_bytes(32, "little")
        return sig_body[:j] + mpi(int.from_bytes(s2, "big")) + sig_body[k:]
    raise ValueError(f"not an Ed25519 signature (algorithm {algo})")


# --- nesting and lengths ----------------------------------------------------------


def nest_embedded(depth: int, leaf: Optional[bytes] = None) -> bytes:
    """A v6 signature body whose unhashed area embeds a signature that
    embeds a signature ... depth levels deep (rPGP GHSA-58v8)."""
    salt = b"\x00" * 32
    inner = leaf or (bytes([6, 0x00, ED25519, 10]) + b"\x00" * 8 + b"\x00\x00"
                     + bytes([32]) + salt + b"\x00" * 64)
    for _ in range(depth):
        un = embedded_sp(inner)
        inner = (bytes([6, 0x00, ED25519, 10]) + struct.pack(">I", 0)
                 + struct.pack(">I", len(un)) + un + b"\x00\x00"
                 + bytes([32]) + salt + b"\x00" * 64)
    return inner


def big_length(tag: int, body: bytes, length: int = 0xFFFFFFFF) -> bytes:
    """A packet whose header claims `length` bytes and is followed by just
    `body` (rPGP CVE-2024-53857)."""
    return bytes([0xC0 | tag, 0xFF]) + struct.pack(">I", length) + body


# --- literal data -------------------------------------------------------------------


def set_literal(packets, *, name: Optional[bytes] = None, fmt: Optional[bytes] = None,
                date: Optional[int] = None, data: Optional[bytes] = None) -> list:
    """Packets with the (first) Literal Data packet's metadata changed. v4
    and v6 signatures do not cover the name, format or date, so a signed
    message stays valid."""
    out = []
    done = False
    for p in packets:
        if p.tag == pgp.LIT and not done:
            b = p.body
            n = b[1]
            old_fmt, old_name = b[0:1], b[2:2 + n]
            old_date = struct.unpack(">I", b[2 + n:6 + n])[0]
            old_data = b[6 + n:]
            out.append(pgp.Packet(pgp.LIT, pgp.literal(
                old_data if data is None else data,
                old_fmt if fmt is None else fmt,
                old_name if name is None else name,
                old_date if date is None else date), p.new_format))
            done = True
        else:
            out.append(p)
    if not done:
        raise ValueError("no literal data packet")
    return out


# --- symmetric encryption ------------------------------------------------------------

CIPHER = {7: ("aes-128-cfb", 16), 8: ("aes-192-cfb", 24), 9: ("aes-256-cfb", 32)}


class NoOpenssl(RuntimeError):
    pass


def openssl() -> str:
    exe = shutil.which("openssl")
    if not exe:
        raise NoOpenssl("openssl not found")
    return exe


def cfb_encrypt(algo: int, key: bytes, data: bytes, iv: bytes = b"\x00" * 16) -> bytes:
    """Plain CFB (no OpenPGP resynchronisation), as SEIPD v1 uses it."""
    name, size = CIPHER[algo]
    assert len(key) == size
    p = subprocess.run([openssl(), "enc", "-e", f"-{name}", "-K", key.hex(), "-iv", iv.hex(),
                        "-nosalt"], input=data, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=120)
    if p.returncode != 0:
        raise RuntimeError(f"openssl enc failed: {p.stderr.decode(errors='replace')}")
    return p.stdout


def s2k_count(c: int) -> int:
    return (16 + (c & 15)) << ((c >> 4) + 6)


def s2k_iterated(passphrase: bytes, salt: bytes, count_byte: int, hash_name: str,
                 size: int) -> bytes:
    """Iterated and salted S2K (RFC 9580 §3.7.1.3)."""
    data = salt + passphrase
    count = max(s2k_count(count_byte), len(data))
    out = b""
    preload = 0
    while len(out) < size:
        h = new_hash(hash_name)
        h.update(b"\x00" * preload)
        full, rest = divmod(count, len(data))
        h.update(data * full + data[:rest])
        out += h.digest()
        preload += 1
    return out[:size]


def skesk_v4(cipher: int, salt: bytes, count_byte: int = 0x60,
             hash_name: str = "sha256") -> bytes:
    """A v4 SKESK whose S2K output is the session key itself."""
    return bytes([4, cipher, 3, HASH_ID[hash_name]]) + salt + bytes([count_byte])


def mdc_wrap(inner: bytes, prefix: bytes) -> bytes:
    """prefix || inner || MDC packet, as a SEIPD v1 encrypts it."""
    head = prefix + prefix[-2:] + inner + b"\xd3\x14"
    return head + hashlib.sha1(head).digest()


def seipd_v1(session_key: bytes, inner: bytes, cipher: int = 9, mdc: str = "good",
             prefix: Optional[bytes] = None) -> bytes:
    """A SEIPD v1 packet body. mdc: good, bad (last byte flipped), none (no
    MDC packet at all), truncated (MDC packet cut short), wronghash (MDC over
    other data), badquick (the quick check bytes of the prefix wrong)."""
    prefix = prefix or os.urandom(16)
    if mdc == "none":
        plain = prefix + prefix[-2:] + inner
    else:
        plain = bytearray(mdc_wrap(inner, prefix))
        if mdc == "bad":
            plain[-1] ^= 1
        elif mdc == "truncated":
            plain = plain[:-10]
        elif mdc == "wronghash":
            plain[-20:] = hashlib.sha1(b"other").digest()
        elif mdc == "badquick":
            plain[16] ^= 0xFF
        plain = bytes(plain)
    return b"\x01" + cfb_encrypt(cipher, session_key, plain)


def symmetric_message(passphrase: bytes, inner: bytes, *, cipher: int = 9, mdc: str = "good",
                      salt: Optional[bytes] = None, count_byte: int = 0x60) -> bytes:
    """A whole password-encrypted message (SKESK v4 + SEIPD v1) around the
    already serialized packets `inner`."""
    salt = salt or os.urandom(8)
    size = CIPHER[cipher][1]
    key = s2k_iterated(passphrase, salt, count_byte, "sha256", size)
    return (pgp.encode(pgp.SKESK, skesk_v4(cipher, salt, count_byte))
            + pgp.encode(pgp.SEIPD, seipd_v1(key, inner, cipher, mdc)))


# --- public key encryption ------------------------------------------------------------


def session_block(cipher: int, session_key: bytes) -> bytes:
    """What a v3 PKESK encrypts: algorithm, key, two-octet checksum."""
    return bytes([cipher]) + session_key + struct.pack(">H", sum(session_key) & 0xFFFF)


def eme_pkcs1_v15(m: bytes, k: int, *, first: bytes = b"\x00\x02", ps: Optional[bytes] = None,
                  separator: bytes = b"\x00") -> bytes:
    if ps is None:
        n = k - len(m) - 3
        ps = bytes(b % 255 + 1 for b in os.urandom(max(n, 0)))
    return first + ps + separator + m


def pkesk_v3_rsa(key: PubKey, em: bytes, keyid: Optional[bytes] = None) -> bytes:
    """A v3 PKESK body for an RSA key, with the padded block `em` given in
    full (eme_pkcs1_v15 makes a correct one)."""
    c = pow(int.from_bytes(em, "big"), key.e, key.n)
    return b"\x03" + (key.keyid if keyid is None else keyid) + bytes([RSA]) + mpi(c)


def rsa_message(key: PubKey, inner: bytes, *, cipher: int = 9, mdc: str = "good",
                em: Optional[bytes] = None, session_key: Optional[bytes] = None) -> bytes:
    """A whole message to an RSA key (PKESK v3 + SEIPD v1)."""
    size = CIPHER[cipher][1]
    sk = session_key or os.urandom(size)
    k = (key.n.bit_length() + 7) // 8
    if em is None:
        em = eme_pkcs1_v15(session_block(cipher, sk), k)
    return (pgp.encode(pgp.PKESK, pkesk_v3_rsa(key, em))
            + pgp.encode(pgp.SEIPD, seipd_v1(sk, inner, cipher, mdc)))
