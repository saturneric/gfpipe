# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate this directory from a checkout of openpgp.js.

    git clone https://github.com/openpgpjs/openpgpjs <dir>
    python3 -I extract.py <dir>

Reads the upstream test sources as text only: the small JavaScript tokenizer
below pulls out the armored keys, messages and signatures written in them as
string literals (template literals, '...' + '...', [...].join('\\n') and
hexToUint8Array('...')). Nothing upstream is built or run. Writes the vector
files next to this script and MANIFEST.tsv from ROWS below. Not needed at
test time.
"""

from __future__ import annotations

import base64
import binascii
import pathlib
import re
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent

# --- JavaScript string literals ------------------------------------------------

_ESC = {"n": "\n", "r": "\r", "t": "\t", "v": "\v", "b": "\b", "f": "\f", "0": "\0",
        "\\": "\\", "'": "'", '"': '"', "`": "`"}


def _unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c != "\\":
            out.append(c)
            i += 1
            continue
        n = s[i + 1]
        if n in _ESC:
            out.append(_ESC[n])
            i += 2
        elif n == "x":
            out.append(chr(int(s[i + 2:i + 4], 16)))
            i += 4
        elif n == "u" and s[i + 2] == "{":
            j = s.index("}", i)
            out.append(chr(int(s[i + 3:j], 16)))
            i = j + 1
        elif n == "u":
            out.append(chr(int(s[i + 2:i + 6], 16)))
            i += 6
        elif n == "\n":
            i += 2
        else:
            out.append(n)
            i += 2
    return "".join(out)


def tokenize(src: str) -> list:
    """(kind, value) tokens: str (a literal without substitutions), tpl (a
    template literal with ${...}), re (a regex literal), id, p (punctuation)."""
    toks, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c.isspace():
            i += 1
        elif src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            i = src.index("*/", i) + 2
        elif c in "'\"`":
            j, tpl = i + 1, False
            while src[j] != c:
                if src[j] == "\\":
                    j += 1
                elif c == "`" and src.startswith("${", j):
                    tpl, depth = True, 0
                    while True:
                        if src[j] == "{":
                            depth += 1
                        elif src[j] == "}":
                            depth -= 1
                            if depth == 0:
                                break
                        j += 1
                j += 1
            toks.append(("tpl", None) if tpl else ("str", _unescape(src[i + 1:j])))
            i = j + 1
        elif re.match(r"[A-Za-z_$]", c):
            m = re.match(r"[A-Za-z_$][\w$]*", src[i:])
            toks.append(("id", m.group(0)))
            i += len(m.group(0))
        elif c == "/" and toks and toks[-1][0] == "p" and toks[-1][1] in "(,=:[!&|?{};":
            j = i + 1
            while src[j] != "/":
                if src[j] == "\\":
                    j += 1
                elif src[j] == "[":
                    while src[j] != "]":
                        if src[j] == "\\":
                            j += 1
                        j += 1
                j += 1
            j += 1
            while j < n and src[j].isalpha():
                j += 1
            toks.append(("re", src[i:j]))
            i = j
        else:
            toks.append(("p", c))
            i += 1
    return toks


def _expr(toks: list, k: int):
    """A literal expression at token k: str (+ str)*, or [str, ...].join(str)."""
    if toks[k][0] == "str":
        v = toks[k][1]
        k += 1
        while k + 1 < len(toks) and toks[k] == ("p", "+") and toks[k + 1][0] == "str":
            v += toks[k + 1][1]
            k += 2
        return v, k
    if toks[k] == ("p", "["):
        parts = []
        k += 1
        while toks[k] != ("p", "]"):
            if toks[k][0] == "str":
                v, k = _expr(toks, k)
                parts.append(v)
            elif toks[k] == ("p", ","):
                k += 1
            else:
                return None, k
        k += 1
        if toks[k] == ("p", ".") and toks[k + 1] == ("id", "join") and toks[k + 3][0] == "str":
            return toks[k + 3][1].join(parts), k + 5
        return None, k
    return None, k + 1


def named(toks: list, name: str) -> str:
    """The literal assigned to `name` (name = ..., name: ...), first found."""
    for k, t in enumerate(toks):
        if t == ("id", name) and toks[k + 1][1] in ("=", ":") and toks[k + 2][1] not in ("=", ">"):
            v, _ = _expr(toks, k + 2)
            if v is not None:
                return v
    raise KeyError(name)


def hex_named(toks: list, name: str) -> bytes:
    """name = util.hexToUint8Array('...')"""
    for k, t in enumerate(toks):
        if t == ("id", name) and toks[k + 1] == ("p", "="):
            for j in range(k + 2, k + 12):
                if toks[j][0] == "str":
                    return binascii.unhexlify(toks[j][1])
    raise KeyError(name)


def block(toks: list, title: str) -> list:
    """The tokens of it('title', ...)."""
    for k, t in enumerate(toks):
        if t == ("id", "it") and toks[k + 1] == ("p", "(") and toks[k + 2] == ("str", title):
            depth = 0
            for j in range(k + 1, len(toks)):
                if toks[j][0] == "p" and toks[j][1] in "([{":
                    depth += 1
                elif toks[j][0] == "p" and toks[j][1] in ")]}":
                    depth -= 1
                    if depth == 0:
                        return toks[k + 3:j]
    raise KeyError(title)


def literals(toks: list) -> list:
    out, k = [], 0
    while k < len(toks):
        if toks[k][0] == "str" or toks[k] == ("p", "["):
            v, nk = _expr(toks, k)
            if v is not None:
                out.append(v)
                k = nk
                continue
        k += 1
    return out


def in_block(toks: list, title: str, name: str = "", contains: str = "", index: int = 0) -> str:
    b = block(toks, title)
    if name:
        return named(b, name)
    lits = [v for v in literals(b) if contains in v]
    return lits[index]


# --- OpenPGP framing -------------------------------------------------------------

def dearmor(text: str) -> bytes:
    body = text.split("-----BEGIN PGP ", 1)[1].split("-----END PGP", 1)[0]
    lines = body.splitlines()[1:]
    while lines and lines[0].strip():  # armor headers, up to the blank line
        lines.pop(0)
    data = "".join(l.strip() for l in lines if l.strip() and not l.startswith("="))
    return base64.b64decode(data)


def armor(kind: str, data: bytes) -> str:
    b = base64.b64encode(data).decode()
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    return f"-----BEGIN PGP {kind}-----\n\n" + "\n".join(lines) + f"\n-----END PGP {kind}-----\n"


def new_packet(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 192:
        hdr = bytes([n])
    elif n < 8384:
        hdr = bytes([((n - 192) >> 8) + 192, (n - 192) & 0xFF])
    else:
        hdr = b"\xff" + n.to_bytes(4, "big")
    return bytes([0xC0 | tag]) + hdr + body


def packets(data: bytes) -> list:
    """(tag, body offset, body length) of each packet; definite lengths only."""
    out, i = [], 0
    while i < len(data):
        c = data[i]
        if c & 0x40:
            tag, l = c & 0x3F, data[i + 1]
            if l < 192:
                h = 2
            elif l < 224:
                l, h = ((l - 192) << 8) + data[i + 2] + 192, 3
            elif l == 255:
                l, h = int.from_bytes(data[i + 2:i + 6], "big"), 6
            else:
                raise ValueError("partial length")
        else:
            tag, lt = (c >> 2) & 0xF, c & 3
            h = {0: 2, 1: 3, 2: 5}[lt]
            l = int.from_bytes(data[i + 1:i + h], "big")
        out.append((tag, i + h, l))
        i += h + l
    return out


def flip_seipd(data: bytes) -> bytes:
    """Flip one bit in the middle of the SEIPD packet's ciphertext, as the
    'Detect modification' cases of test/general/streaming.js do to theirs."""
    for tag, off, n in packets(data):
        if tag == 18:
            b = bytearray(data)
            b[off + n // 2] ^= 0x01
            return bytes(b)
    raise ValueError("no SEIPD packet")


# --- what is taken ------------------------------------------------------------------

SIG = "test/general/signature.js"
OPG = "test/general/openpgp.js"
BYP = "test/security/message_signature_bypass.js"
PRF = "test/security/preferred_algo_mismatch.js"
T_SELFSIG = "Verification fails if signing key's self-sig were created after the time of signing, unless config allows it"
T_SPOOF = "Reject cleartext message with arbitrary text added around hash headers (spoofed cleartext message)"
T_LEGACY = ("supports decrypting a legacy AEAD message encrypted by OpenPGP.js v5 with `experimentalGCM` "
            "(AEADEncryptedDataPacket)")

# local path -> (source file, how to find the literal)
LITERALS = {
    "signature/sequoia_bob.pub.asc": (SIG, dict(name="sequoiaBobPublicKey")),
    "signature/marker.sig.asc": (SIG, dict(title="Ignores marker packets when verifying signatures",
                                           name="signatureWithMarkerPacket")),
    "signature/key_expired_binding.asc": (SIG, dict(name="keyExpiredBindingSig")),
    "signature/expired_binding.sig.asc": (SIG, dict(title="Verification fails if primary key binding signature "
                                                          "is expired", name="armoredSignature")),
    "signature/reformatted.key.asc": (SIG, dict(title=T_SELFSIG, name="armoredReformattedKey")),
    "signature/reformatted.msg.asc": (SIG, dict(title=T_SELFSIG, name="armoredMessage")),
    "signature/v6_salt.msg.asc": (SIG, dict(title="Verification fails if v6 signature has unexpected salt length",
                                            name="armoredMessage")),
    "signature/v6_salt.key.asc": (SIG, dict(title="Verification fails if v6 signature has unexpected salt length",
                                            contains="PRIVATE KEY")),
    "signature/spoof_header_text.asc": (SIG, dict(title=T_SPOOF, index=0)),
    "signature/spoof_header_vtab.asc": (SIG, dict(title=T_SPOOF, index=1)),
    "signature/pub_key_arm2.asc": (SIG, dict(name="pub_key_arm2")),
    "signature/sha1_rsa1024.asc": (SIG, dict(title="Verify V4 signature. Hash: SHA1. PK: RSA. Signature Type: "
                                                   "0x00 (binary document)", name="signedArmor")),
    "signature/v6_one_pass.asc": (SIG, dict(title="Verify signed message with a v6 one pass signature",
                                            contains="PGP MESSAGE")),
    "signature/v6_one_pass.key.asc": (SIG, dict(title="Verify signed message with a v6 one pass signature",
                                                contains="PUBLIC KEY")),
    "signature/two_ops.asc": (SIG, dict(title="Verify signed message with two one pass signatures (v3 and v6)",
                                        contains="PGP MESSAGE")),
    "signature/two_ops.v6.asc": (SIG, dict(title="Verify signed message with two one pass signatures (v3 and v6)",
                                           contains="PUBLIC KEY", index=0)),
    "signature/two_ops.v4.asc": (SIG, dict(title="Verify signed message with two one pass signatures (v3 and v6)",
                                           contains="PUBLIC KEY", index=1)),
    "signature/v6_cleartext.asc": (SIG, dict(title="Verify v6 cleartext signed message with openpgp.verify",
                                             name="cleartextMessage")),
    "signature/v6_cleartext.key.asc": (SIG, dict(title="Verify v6 cleartext signed message with openpgp.verify",
                                                 contains="PUBLIC KEY BLOCK-----\n")),
    "signature/latin1.sig.asc": (SIG, dict(title="Verify latin-1 signed message", contains="PGP SIGNATURE")),
    "signature/latin1.key.asc": (SIG, dict(name="pub_latin1_msg")),
    "signature/trailing_spaces_gpg.asc": (SIG, dict(title="Verify cleartext signed message with trailing spaces "
                                                          "from GPG", name="cleartextMessage")),
    "signature/missing_trailing_sig.asc": (SIG, dict(title="Verify signed message with missing signature packet",
                                                     name="armoredMessage")),
    "signature/unknown_version.sig.asc": (SIG, dict(title="Should verify detached signature with some unknown "
                                                          "versions of Signature packets",
                                                    name="signatureUnknownTrailingPacketVersion")),
    "signature/unknown_version.key.asc": (SIG, dict(title="Should verify detached signature with some unknown "
                                                          "versions of Signature packets", name="publicKey")),
    "signature/unknown_version_cleartext.asc": (SIG, dict(title="Should verify cleartext signature with some "
                                                                "unknown versions of Signature packets",
                                                          name="signatureUnknownTrailingPacketVersion")),
    "signature/short_rsa.msg.asc": (SIG, dict(title="should verify a shorter RSA signature", name="encrypted")),
    "signature/short_rsa.key.asc": (SIG, dict(title="should verify a shorter RSA signature", name="armoredKey")),
    "signature/short_eddsa.key.asc": (SIG, dict(title="should verify a shorter EdDSA signature",
                                                contains="PRIVATE KEY")),
    "signature/short_eddsa.msg.asc": (SIG, dict(title="should verify a shorter EdDSA signature",
                                                name="encrypted")),
    "security/other.pub.asc": (BYP, dict(name="OTHERPUBKEY")),
    "security/bypass_original.asc": (BYP, dict(name="ORIGINAL")),
    "security/pref_algo.msg.asc": (PRF, dict(name="armoredMessage")),
    "security/pref_algo.key.asc": (PRF, dict(name="privateKeyArmor")),
    "openpgp/pkcs1.key.asc": (OPG, dict(name="rsaPrivateKeyPKCS1")),
    "openpgp/pkcs1_pad02.asc": (OPG, dict(title="RSA decryption with PKCS1 padding of wrong length should fail",
                                          name="padding02")),
    "openpgp/pkcs1_pad000002.asc": (OPG, dict(title="RSA decryption with PKCS1 padding of wrong length should "
                                                    "fail", name="padding000002")),
    "openpgp/two_password_gpg_fail.asc": (OPG, dict(name="twoPasswordGPGFail")),
    "openpgp/blowfish.asc": (OPG, dict(title="should decrypt Blowfish message", contains="PGP MESSAGE")),
    "openpgp/skesk_literal.asc": (OPG, dict(title="should fail to decrypt a message containing a literal packet "
                                                  "(and a session key)", name="skeskPlusLiteralData")),
    "openpgp/sed.key.asc": (OPG, dict(title="should fail to decrypt non-integrity-protected message by default",
                                      contains="PRIVATE KEY")),
    "openpgp/sed.msg.asc": (OPG, dict(title="should fail to decrypt non-integrity-protected message by default",
                                      contains="PGP MESSAGE")),
    "openpgp/x25519_v4.key.asc": (OPG, dict(title="supports decrypting new x25519 format (v4 key)",
                                            contains="PRIVATE KEY")),
    "openpgp/x25519_v4.msg.asc": (OPG, dict(title="supports decrypting new x25519 format (v4 key)",
                                            name="messageToDecrypt")),
    "openpgp/legacy_aead_gcm.asc": (OPG, dict(title=T_LEGACY, contains="PGP MESSAGE")),
}
TEXT = {
    "data/marker.txt": b"Marker + Detached signature",
    "data/hello_world_smiley.txt": b"Hello World :)",
    "data/hello_world.txt": b"hello world",
    # util.hexToUint8Array('48e46c6cf62057e86c74') in 'Verify latin-1 signed message'
    "data/latin1.bin": binascii.unhexlify("48e46c6cf62057e86c74"),
    "data/korean.txt": "short message\nnext line\n한국어/조선말".encode(),
}

SG = "ref=openpgp.js test/general/signature.js: "
OP = "ref=openpgp.js test/general/openpgp.js: "
SEC = "ref=openpgp.js test/security/"
BOB = "D1A66E1A23B182C9980F788CFBFCC82A015E7330"
V6 = "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9"
ROWS = [
    ("marker-packet", "detached", "signature/marker.sig.asc+data/marker.txt", "signature/sequoia_bob.pub.asc", "-",
     f"good:{BOB}", "-", SG + "Ignores marker packets when verifying signatures"),
    ("expired-backsig", "detached", "signature/expired_binding.sig.asc+data/hello_world_smiley.txt",
     "signature/key_expired_binding.asc", "-", "notgood", "-",
     SG + "Verification fails if primary key binding signature is expired;note=the signing subkey's "
     "back-signature (0x19) had expired, RFC 9580 5.2.3.18"),
    ("selfsig-after-signature", "verify", "signature/reformatted.msg.asc", "signature/reformatted.key.asc", "-",
     "good", "-", SG + "Verification fails if signing key's self-sig were created after the time of signing"
     ";note=openpgp.js rejects it by default, but RFC 9580 requires no self-signature older than "
     "the signature and gpg accepts it: good"),
    ("v6-salt-length", "verify", "signature/v6_salt.msg.asc", "signature/v6_salt.key.asc", "-", "notgood", "-",
     SG + "Verification fails if v6 signature has unexpected salt length;note=RFC 9580 5.2.3: the salt size "
     "MUST match the hash"),
    ("cleartext-spoof-header-text", "verify", "signature/spoof_header_text.asc", "-", "-", "notgood", "-",
     SG + "Reject cleartext message with arbitrary text added around hash headers (CVE-2023-41037)"),
    ("cleartext-spoof-header-vtab", "verify", "signature/spoof_header_vtab.asc", "-", "-", "notgood", "-",
     SG + "Reject cleartext message with arbitrary text added around hash headers (CVE-2023-41037)"),
    ("sha1-rsa1024", "verify", "signature/sha1_rsa1024.asc", "signature/pub_key_arm2.asc", "-", "notgood", "-",
     SG + "Verify V4 signature. Hash: SHA1. PK: RSA;note=upstream accepts it only with SHA-1 and RSA-1024 "
     "allowed, both not good by policy"),
    ("v6-one-pass", "verify", "signature/v6_one_pass.asc", "signature/v6_one_pass.key.asc", "-", f"good:{V6}",
     "-", SG + "Verify signed message with a v6 one pass signature"),
    ("two-one-pass-v3-v6", "verify", "signature/two_ops.asc", "signature/two_ops.v6.asc,signature/two_ops.v4.asc",
     "-", f"good:{V6}+EB85BB5FA33A75E15E944E63F231550C4F47E38E", "text:Hello World :)",
     SG + "Verify signed message with two one pass signatures (v3 and v6)"),
    ("v6-cleartext", "verify", "signature/v6_cleartext.asc", "signature/v6_cleartext.key.asc", "-", f"good:{V6}",
     "-", SG + "Verify v6 cleartext signed message with openpgp.verify"),
    ("latin1-text-signature", "detached", "signature/latin1.sig.asc+data/latin1.bin", "signature/latin1.key.asc",
     "-", "expkeysig", "-",
     SG + "Verify latin-1 signed message;note=made in 2020, the key expired in 2025: EXPKEYSIG by policy"),
    ("trailing-spaces-gpg-sha1", "verify", "signature/trailing_spaces_gpg.asc", "signature/pub_key_arm2.asc", "-",
     "notgood", "-", SG + "Verify cleartext signed message with trailing spaces from GPG;note=SHA-1 and RSA-1024"),
    ("missing-trailing-signature", "verify", "signature/missing_trailing_sig.asc", "signature/pub_key_arm2.asc",
     "-", "notgood", "-", SG + "Verify signed message with missing signature packet;note=one-pass signature "
     "without its signature packet (also RSA-1024)"),
    ("unknown-version-detached", "detached", "signature/unknown_version.sig.asc+data/hello_world.txt",
     "signature/unknown_version.key.asc", "-", "good:D8A8804637A1F9F537772FB97130373C4FB906A3", "-",
     SG + "Should verify detached signature with some unknown versions of Signature packets"),
    ("unknown-version-cleartext", "verify", "signature/unknown_version_cleartext.asc",
     "signature/unknown_version.key.asc", "-", "good:D8A8804637A1F9F537772FB97130373C4FB906A3", "-",
     SG + "Should verify cleartext signature with some unknown versions of Signature packets"),
    ("shorter-eddsa-signature", "decrypt", "signature/short_eddsa.msg.asc", "signature/short_eddsa.key.asc", "-",
     "good:21C838E3532D2A7C899CF0D16E3AE1A576A1DEFB", "-", SG + "should verify a shorter EdDSA signature"),
    ("shorter-rsa-signature-aead", "decrypt", "signature/short_rsa.msg.asc", "signature/short_rsa.key.asc", "-",
     "notdecrypted", "-", SG + "should verify a shorter RSA signature;note=AEAD packet (tag 20): refused by policy"),
    ("standalone-signature-bypass", "verify", "security/bypass_fake.asc", "security/other.pub.asc", "-",
     "notgood", "-", SEC + "message_signature_bypass.js (CVE-2019-9153);note=text replaced and its signature "
     "swapped for a standalone (0x02) one by the same key"),
    ("standalone-signature-bypass-control", "verify", "security/bypass_original.asc", "security/other.pub.asc",
     "-", "good:160A80D72DDC4F714CDCE53855208B2D18ACE3CE", "-",
     SEC + "message_signature_bypass.js;note=the unmodified template, a positive control"),
    ("preferred-algo-mismatch", "decrypt", "security/pref_algo.msg.asc", "security/pref_algo.key.asc", "-",
     "notdecrypted", "-", SEC + "preferred_algo_mismatch.js;note=Blowfish session key, and the integrity check "
     "fails"),
    ("pkcs1-padding-02", "decrypt", "openpgp/pkcs1_pad02.asc", "openpgp/pkcs1.key.asc", "-", "notdecrypted", "-",
     OP + "RSA decryption with PKCS1 padding of wrong length should fail"),
    ("pkcs1-padding-000002", "decrypt", "openpgp/pkcs1_pad000002.asc", "openpgp/pkcs1.key.asc", "-",
     "notdecrypted", "-", OP + "RSA decryption with PKCS1 padding of wrong length should fail"),
    ("two-passwords-gpg-fails", "decrypt", "openpgp/two_password_gpg_fail.asc", "-", "I am another password",
     "decrypt", "file:data/korean.txt", OP + "should decrypt with two passwords message which GPG fails on"),
    ("three-passwords", "decrypt", "openpgp/three_passwords.pgp", "-", "Pinata", "decrypt", "text:Hello world",
     OP + "should decrypt with three passwords"),
    ("blowfish", "decrypt", "openpgp/blowfish.asc", "-", "test", "decrypt", "text:Hello World!",
     OP + "should decrypt Blowfish message"),
    ("skesk-then-literal", "decrypt", "openpgp/skesk_literal.asc", "-", "password", "notdecrypted", "-",
     OP + "should fail to decrypt a message containing a literal packet (and a session key);note=RFC 9580 10.3"),
    ("sed-by-default", "decrypt", "openpgp/sed.msg.asc", "openpgp/sed.key.asc", "-", "notdecrypted", "-",
     OP + "should fail to decrypt non-integrity-protected message by default;note=SED (packet 9), RFC 9580 5.7"),
    ("x25519-v4", "decrypt", "openpgp/x25519_v4.msg.asc", "openpgp/x25519_v4.key.asc", "-", "decrypt",
     "text:Hello World!", OP + "supports decrypting new x25519 format (v4 key)"),
    ("legacy-aead-gcm", "decrypt", "openpgp/legacy_aead_gcm.asc", "-", "passphrase", "notdecrypted", "-",
     OP + "supports decrypting a legacy AEAD message encrypted by OpenPGP.js v5;note=v5 SKESK and AEAD packet "
     "(tag 20): refused by policy"),
    ("modified-seipd-password", "decrypt", "derived/two_password_gpg_fail.modified.pgp", "-",
     "I am another password", "notdecrypted", "-",
     "ref=openpgp.js test/general/streaming.js: Detect modification (allowUnauthenticatedStream=true);note=derived: "
     "one ciphertext bit of two_password_gpg_fail flipped"),
    ("modified-seipd-pubkey", "decrypt", "derived/x25519_v4.modified.pgp", "openpgp/x25519_v4.key.asc", "-",
     "notdecrypted", "-",
     "ref=openpgp.js test/general/streaming.js: Detect modification when not passing public keys;note=derived: "
     "one ciphertext bit of x25519_v4 flipped"),
]


def write(rel: str, data) -> None:
    p = HERE / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def bypass_fake(original: str, standalone: bytes) -> str:
    """test/security/message_signature_bypass.js: the cleartext template with
    'You owe me' replaced by 'I owe you' and its signature replaced by the
    standalone signature packet."""
    text_part = original.strip().split("-----BEGIN PGP SIGNATURE-----")[0]
    text_part = text_part.replace("You owe me", "I owe you")
    return text_part + armor("SIGNATURE", new_packet(2, standalone))


def main(up: pathlib.Path) -> None:
    cache = {}

    def toks(f):
        if f not in cache:
            cache[f] = tokenize((up / f).read_text(encoding="utf-8"))
        return cache[f]

    for rel, (f, how) in LITERALS.items():
        how = dict(how)
        title = how.pop("title", None)
        v = in_block(toks(f), title, **how) if title else named(toks(f), how["name"])
        v = v.strip("\n") + "\n" if "-----BEGIN PGP" in v else v
        write(rel, v)
    for rel, data in TEXT.items():
        write(rel, data)
    write("openpgp/three_passwords.pgp", binascii.unhexlify(
        in_block(toks(OPG), "should decrypt with three passwords", index=0)))
    original = named(toks(BYP), "ORIGINAL")
    write("security/bypass_fake.asc", bypass_fake(original, hex_named(toks(BYP), "STANDALONE_PKT")))
    write("derived/two_password_gpg_fail.modified.pgp",
          flip_seipd(dearmor(named(toks(OPG), "twoPasswordGPGFail"))))
    write("derived/x25519_v4.modified.pgp", flip_seipd(dearmor(
        in_block(toks(OPG), "supports decrypting new x25519 format (v4 key)", name="messageToDecrypt"))))
    shutil.copyfile(up / "LICENSE", HERE / "LICENSE")
    lines = ["name\top\tinput\tkeys\tpassphrase\texpect\toutput\tflags",
             "# Generated by extract.py from openpgp.js; see README.md."]
    for row in ROWS:
        assert len(row) == 8 and all("\t" not in c for c in row), row
        assert ";" not in row[7].replace(";note=", ""), row
        lines.append("\t".join(row))
    (HERE / "MANIFEST.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]))
