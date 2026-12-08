#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Extract static vectors of the OpenPGP interoperability test suite.

    python3 -I extract.py RESULTS_JSON [SUITE_CHECKOUT]

RESULTS_JSON is the suite's published results.json; SUITE_CHECKOUT a
checkout of the suite at the commit results.json names (needed for the
rows that use files of the suite's data/ directory: without it those rows
are left out). Writes MANIFEST.tsv, vectors/ and data/ next to this
script, replacing what an earlier run wrote there, and LICENSE.txt when
SUITE_CHECKOUT is given. Standard library only; nothing it reads is run.

A row is kept when its artifacts were made by the suite itself (not by an
implementation under test), its consumer expectation is Success or
Failure, and the consumer step is one gfpipe has: sop decrypt (with a key,
a password, or a locked key and its password), sop verify (a detached
signature) or sop inline-verify. See README.md for the mapping.
"""

from __future__ import annotations

import base64
import binascii
import bz2
import collections
import datetime
import hashlib
import json
import pathlib
import re
import shutil
import sys
import zlib

HERE = pathlib.Path(__file__).resolve().parent
# Rows per suite test that run in the quick tier: the first ones by name,
# one more for a test with more than QUICK_BIG_TEST rows.
QUICK_PER_TEST = 1
QUICK_BIG_TEST = 10
# Leave the directory below this size: the largest artifacts go first.
SIZE_BUDGET = 5 * 1000 * 1000
# "Now" for the expiry checks: when the suite made results.json (set in
# main). Rows whose verdict would change after that are left out.
NOW = 0
# How far after NOW a timestamp makes a row time-dependent.
HORIZON = 50 * 365 * 86400
SHA1_CUTOFF = int(datetime.datetime(2023, 2, 1, tzinfo=datetime.timezone.utc).timestamp())

# Options of sop subcommands that take a value.
VALUE_OPTS = {
    "--with-password", "--with-key-password", "--verifications-out", "--verify-with",
    "--session-key-out", "--with-session-key", "--not-before", "--not-after", "--profile",
    "--verify-with-key", "--with-key", "--as", "--sign-with", "--signer",
}
# Options that make a row something gfpipe has no equivalent for.
UNSUPPORTED_OPTS = {
    "--with-session-key": "decrypts with a given session key",
    "--verify-with-key": "PSK (persistent symmetric key) verification",
    "--with-key": "PSK (persistent symmetric key) verification",
    "--not-before": "verification time window",
    "--not-after": "verification time window",
}


class Skip(Exception):
    pass


# --- shell commands as the suite prints them -----------------------------------

def _echo_e(s: str) -> bytes:
    """bash's echo -e escapes, on a string that is already unquoted."""
    out = bytearray()
    i = 0
    simple = {"n": 10, "r": 13, "t": 9, "a": 7, "b": 8, "e": 27, "f": 12, "v": 11, "\\": 92}
    while i < len(s):
        c = s[i]
        if c != "\\" or i + 1 == len(s):
            out += c.encode("latin-1")
            i += 1
            continue
        n = s[i + 1]
        if n in simple:
            out.append(simple[n])
            i += 2
        elif n == "x":
            m = re.match(r"[0-9a-fA-F]{1,2}", s[i + 2:])
            if not m:
                out += b"\\x"
                i += 2
            else:
                out.append(int(m.group(0), 16))
                i += 2 + len(m.group(0))
        elif n == "0":
            m = re.match(r"[0-7]{0,3}", s[i + 2:])
            out.append(int(m.group(0) or "0", 8) & 0xFF)
            i += 2 + len(m.group(0))
        elif n == "c":
            break
        else:
            out += b"\\" + n.encode("latin-1")
            i += 2
    return bytes(out)


class Word:
    """A shell word: its unquoted text and its raw source."""

    def __init__(self, text: str, raw: str):
        self.text, self.raw = text, raw

    def __repr__(self):
        return f"Word({self.raw!r})"


class ProcSub:
    def __init__(self, tokens):
        self.tokens = tokens


def tokenize(s: str, i: int = 0, until_paren: bool = False):
    """Tokens of a command line: Word, ProcSub, '|'. Returns (tokens, end)."""
    toks = []
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n and s[i + 1] == "\n":
            i += 2
            continue
        if c in " \t\n":
            i += 1
            continue
        if c == "#":
            while i < n and s[i] != "\n":
                i += 1
            continue
        if c == "|":
            toks.append("|")
            i += 1
            continue
        if c == ")" and until_paren:
            return toks, i + 1
        if s.startswith("<(", i):
            inner, i = tokenize(s, i + 2, until_paren=True)
            toks.append(ProcSub(inner))
            continue
        # A word: concatenated quoted and unquoted parts.
        start = i
        text = []
        while i < n and s[i] not in " \t\n|" and not (until_paren and s[i] == ")"):
            c = s[i]
            if c == '"':
                i += 1
                while i < n and s[i] != '"':
                    if s[i] == "\\" and i + 1 < n and s[i + 1] in '$`"\\\n':
                        if s[i + 1] != "\n":
                            text.append(s[i + 1])
                        i += 2
                    else:
                        text.append(s[i])
                        i += 1
                i += 1
            elif c == "'":
                j = s.index("'", i + 1)
                text.append(s[i + 1:j])
                i = j + 1
            elif c == "\\" and i + 1 < n:
                text.append(s[i + 1])
                i += 2
            else:
                text.append(c)
                i += 1
        toks.append(Word("".join(text), s[start:i]))
    if until_paren:
        raise Skip("unterminated process substitution")
    return toks, i


PLACEHOLDER = re.compile(r'^"\$(producer-artifact|additional-artifact)-(\d+)"$')


class Ctx:
    """Resolves what a command reads: placeholders, data/ files, literals."""

    def __init__(self, test, row, suite):
        self.test, self.row, self.suite = test, row, suite

    def _data(self, value: str):
        if value.startswith("data/"):
            return ("file", value)
        raw = base64.b64decode(value)
        if not raw:
            raise Skip("artifact not embedded (too large for results.json)")
        return ("bytes", raw)

    def echo_word(self, w: Word):
        m = PLACEHOLDER.match(w.raw)
        if m:
            kind, idx = m.group(1), int(m.group(2))
            if kind == "producer-artifact":
                arts = self.row["artifacts"]["artifacts"]
                if idx >= len(arts):
                    raise Skip("missing producer artifact")
                return self._data(arts[idx]["data"])
            arts = self.test["artifacts"]
            if idx >= len(arts):
                raise Skip("missing additional artifact")
            return self._data(arts[idx][1])
        if "$previous-output" in w.raw:
            raise Skip("reads the output of an earlier step")
        if "$" in w.raw.replace("\\$", ""):
            raise Skip(f"unknown placeholder in {w.raw[:40]}")
        return ("bytes", _echo_e(w.text))

    def operand(self, tok):
        """A file operand: data/ path or <(echo -ne ...)."""
        if isinstance(tok, ProcSub):
            t = tok.tokens
            if len(t) == 3 and all(isinstance(x, Word) for x in t) and t[0].text == "echo" \
                    and t[1].text == "-ne":
                return self.echo_word(t[2])
            raise Skip("unusual process substitution")
        if isinstance(tok, Word) and tok.text.startswith("data/"):
            return ("file", tok.text)
        if isinstance(tok, Word) and tok.text.startswith("/tmp/"):
            raise Skip("artifact not embedded (too large for results.json)")
        raise Skip(f"unusual operand {tok!r}")


def parse_step(cmd: str, ctx: Ctx):
    """(stdin, verb, opts, args) of one consumer step."""
    if "# too large, omitted" in cmd:
        raise Skip("artifact not embedded (too large for results.json)")
    toks, _ = tokenize(cmd)
    segs, cur = [], []
    for t in toks:
        if t == "|":
            segs.append(cur)
            cur = []
        else:
            cur.append(t)
    segs.append(cur)
    stdin = None
    if len(segs) == 2:
        src = segs[0]
        if [w.text for w in src[:2]] == ["echo", "-ne"] and len(src) == 3:
            stdin = ctx.echo_word(src[2])
        elif len(src) == 2 and src[0].text == "cat" and src[1].text.startswith("data/"):
            stdin = ("file", src[1].text)
        elif len(src) == 2 and src[0].text == "cat":
            raise Skip(f"reads {src[1].text}")
        else:
            raise Skip("unusual input")
    elif len(segs) != 1:
        raise Skip("pipeline")
    sop = segs[-1]
    if len(sop) < 2 or not isinstance(sop[1], Word):
        raise Skip("no sop verb")
    verb = sop[1].text
    opts, args = {}, []
    i = 2
    while i < len(sop):
        t = sop[i]
        if isinstance(t, Word) and t.text.startswith("--"):
            name, eq, val = t.text.partition("=")
            if eq:
                opts.setdefault(name, []).append(Word(val, val))
            elif name in VALUE_OPTS:
                i += 1
                opts.setdefault(name, []).append(sop[i])
            else:
                opts.setdefault(name, []).append(None)
        else:
            args.append(t)
        i += 1
    return stdin, verb, opts, args


# --- OpenPGP packets, just enough for the policy checks --------------------------

ARMOR = re.compile(rb"-----BEGIN PGP ([A-Z ,0-9/]+)-----")


def dearmor_all(data: bytes):
    """The binary of every armored block (except a cleartext header), or
    [data] when it is not armored. None where a block does not decode."""
    if not ARMOR.search(data):
        return [data]
    out = []
    for m in ARMOR.finditer(data):
        if m.group(1) == b"SIGNED MESSAGE":
            continue
        rest = data[m.end():]
        end = rest.find(b"-----END PGP")
        body = rest[:end if end >= 0 else len(rest)]
        lines = body.replace(b"\r", b"").split(b"\n")[1:]
        # Skip armor headers: up to the first empty line, if any.
        if b"" in lines:
            k = lines.index(b"")
            if all(b":" in ln for ln in lines[:k]):
                lines = lines[k + 1:]
        b64 = b"".join(ln.strip() for ln in lines
                       if ln.strip() and not (ln.startswith(b"=") and len(ln.strip()) == 5))
        try:
            out.append(base64.b64decode(b64, validate=False))
        except (binascii.Error, ValueError):
            out.append(None)
    return out


class Pkt:
    def __init__(self, tag, body):
        self.tag, self.body = tag, body


def packets(data: bytes, limit: int = 2000):
    """Packets of data; stops quietly at the first malformed header."""
    out, i, n = [], 0, len(data)
    while i < n and len(out) < limit:
        b = data[i]
        if not b & 0x80:
            break
        if b & 0x40:
            tag = b & 0x3F
            i += 1
            body = bytearray()
            while True:
                if i >= n:
                    return out
                l0 = data[i]
                if l0 < 192:
                    ln, i = l0, i + 1
                elif l0 < 224:
                    if i + 1 >= n:
                        return out
                    ln, i = ((l0 - 192) << 8) + data[i + 1] + 192, i + 2
                elif l0 == 255:
                    ln, i = int.from_bytes(data[i + 1:i + 5], "big"), i + 5
                else:
                    ln, i = 1 << (l0 & 0x1F), i + 1
                    body += data[i:i + ln]
                    i += ln
                    continue
                body += data[i:i + ln]
                i += ln
                break
            out.append(Pkt(tag, bytes(body)))
        else:
            tag = (b >> 2) & 0x0F
            lt = b & 3
            i += 1
            if lt == 3:
                ln = n - i
            else:
                w = (1, 2, 4)[lt]
                ln = int.from_bytes(data[i:i + w], "big")
                i += w
            out.append(Pkt(tag, data[i:i + ln]))
            i += ln
    return out


def decompress(body: bytes):
    if not body:
        return None
    alg, rest = body[0], body[1:]
    try:
        if alg == 0:
            return rest
        if alg == 1:
            return zlib.decompressobj(-15).decompress(rest, 1 << 24)
        if alg == 2:
            return zlib.decompressobj().decompress(rest, 1 << 24)
        if alg == 3:
            return bz2.BZ2Decompressor().decompress(rest, 1 << 24)
    except (zlib.error, OSError, ValueError, EOFError):
        return None
    return None


def message_packets(data: bytes, depth: int = 0, acc=None):
    """Packets of an unencrypted message, compressed packets opened.
    Returns (packets, maximum compression depth)."""
    acc = acc if acc is not None else []
    maxd = depth
    for p in packets(data):
        acc.append(p)
        if p.tag == 8 and depth < 40:
            inner = decompress(p.body)
            if inner is not None:
                _, d = message_packets(inner, depth + 1, acc)
                maxd = max(maxd, d)
            else:
                maxd = max(maxd, depth + 1)
    return acc, maxd


def subpackets(buf: bytes):
    i, out = 0, []
    while i < len(buf):
        l0 = buf[i]
        if l0 < 192:
            ln, i = l0, i + 1
        elif l0 < 255:
            if i + 1 >= len(buf):
                break
            ln, i = ((l0 - 192) << 8) + buf[i + 1] + 192, i + 2
        else:
            ln, i = int.from_bytes(buf[i + 1:i + 5], "big"), i + 5
        if ln == 0 or i + ln > len(buf):
            break
        out.append((buf[i] & 0x7F, buf[i + 1:i + ln]))
        i += ln
    return out


class Sig:
    def __init__(self, body: bytes):
        self.version = body[0] if body else 0
        self.type = self.pkalg = self.hash = None
        self.ctime = 0
        self.issuers = set()  # key IDs and fingerprints, upper hex
        self.key_exp = self.sig_exp = None
        self.embedded = []
        self.ctimes = []  # every creation time subpacket, hashed or not
        self.fp_versions = []  # version octets of Issuer Fingerprint subpackets
        self.rev_reason = None  # Reason for Revocation code
        self.ok = False
        try:
            self._parse(body)
            self.ok = True
        except (IndexError, ValueError):
            pass

    def _parse(self, b: bytes):
        if self.version in (2, 3):
            self.type = b[2]
            self.ctime = int.from_bytes(b[3:7], "big")
            self.issuers.add(b[7:15].hex().upper())
            self.pkalg, self.hash = b[15], b[16]
            return
        if self.version not in (4, 5, 6):
            raise ValueError
        self.type, self.pkalg, self.hash = b[1], b[2], b[3]
        w = 4 if self.version == 6 else 2
        hl = int.from_bytes(b[4:4 + w], "big")
        hashed = b[4 + w:4 + w + hl]
        j = 4 + w + hl
        ul = int.from_bytes(b[j:j + w], "big")
        unhashed = b[j + w:j + w + ul]
        hashed_sp = subpackets(hashed)
        for sp, val in hashed_sp + subpackets(unhashed):
            if sp == 2 and len(val) == 4:
                self.ctimes.append(int.from_bytes(val, "big"))
                if not self.ctime and (sp, val) in hashed_sp:
                    self.ctime = int.from_bytes(val, "big")
            elif sp == 3 and len(val) == 4:
                self.sig_exp = int.from_bytes(val, "big")
            elif sp == 29 and val and (sp, val) in hashed_sp:
                self.rev_reason = val[0]
            elif sp == 9 and len(val) == 4:
                self.key_exp = int.from_bytes(val, "big")
            elif sp == 16 and len(val) == 8:
                self.issuers.add(val.hex().upper())
            elif sp == 33 and len(val) > 1:
                self.issuers.add(val[1:].hex().upper())
                self.fp_versions.append(val[0])
            elif sp == 32:
                e = Sig(val)
                if e.ok:
                    self.embedded.append(e)


def ops_info(body: bytes):
    """(pkalg, hash, issuer) of a one-pass signature packet."""
    if len(body) < 13:
        return None
    if body[0] == 3:
        return body[3], body[2], body[4:12].hex().upper()
    if body[0] == 6 and len(body) > 5:
        sl = body[4]
        return body[3], body[2], body[5 + sl:5 + sl + 32].hex().upper()
    return None


OIDS = {
    "2b2403030208010107": "brainpoolP256r1", "2b240303020801010b": "brainpoolP384r1",
    "2b240303020801010d": "brainpoolP512r1", "2b8104000a": "secp256k1",
    "2a8648ce3d030107": "nistp256", "2b81040022": "nistp384", "2b81040023": "nistp521",
    "2b060104019755010501": "cv25519", "2b06010401da470f01": "ed25519legacy",
}


def _mpi_len(b: bytes, i: int) -> int:
    bits = int.from_bytes(b[i:i + 2], "big")
    return 2 + (bits + 7) // 8


class KeyPkt:
    def __init__(self, tag: int, body: bytes):
        self.tag = tag
        self.version = body[0] if body else 0
        self.algo = None
        self.bits = None
        self.curve = None
        self.ctime = 0
        self.fpr = self.keyid = ""
        self.s2k_usage = None  # of a secret key packet
        self.sigs = []  # self-signatures over this key (bindings, revocations)
        try:
            self._parse(body)
        except (IndexError, ValueError):
            pass

    def _parse(self, b: bytes):
        v = self.version
        self.ctime = int.from_bytes(b[1:5], "big")
        if v in (2, 3):
            self.algo = b[7]
            self.bits = int.from_bytes(b[8:10], "big")
            n_len = _mpi_len(b, 8)
            pub = b[:8 + n_len + _mpi_len(b, 8 + n_len)]
            self.fpr = hashlib.md5(b[10:8 + n_len] + b[10 + n_len:len(pub)]).hexdigest().upper()
            self.keyid = b[10:8 + n_len][-8:].hex().upper()
            return
        self.algo = b[5]
        i = 6
        if v in (5, 6):
            mlen = int.from_bytes(b[6:10], "big")
            i = 10
            pub_end = i + mlen
        else:
            pub_end = None
        a = self.algo
        if a in (1, 2, 3):
            self.bits = int.from_bytes(b[i:i + 2], "big")
            end = i + _mpi_len(b, i)
            end += _mpi_len(b, end)
        elif a in (18, 19, 22):
            ol = b[i]
            self.curve = OIDS.get(b[i + 1:i + 1 + ol].hex(), b[i + 1:i + 1 + ol].hex())
            end = i + 1 + ol
            end += _mpi_len(b, end)
            if a == 18:
                end += 1 + b[end]
        elif a == 17:
            end = i
            for _ in range(4):
                end += _mpi_len(b, end)
        elif a in (16, 20):
            end = i
            for _ in range(3):
                end += _mpi_len(b, end)
        elif a in (25, 26, 27, 28):
            end = i + {25: 32, 26: 56, 27: 32, 28: 57}[a]
        else:
            end = pub_end if pub_end is not None else len(b)
        if pub_end is not None:
            end = pub_end
        pub = b[:end]
        if self.tag in (5, 7) and end < len(b):
            self.s2k_usage = b[end]
        if v == 4:
            self.fpr = hashlib.sha1(b"\x99" + len(pub).to_bytes(2, "big") + pub).hexdigest().upper()
            self.keyid = self.fpr[-16:]
        elif v == 5:
            self.fpr = hashlib.sha256(b"\x9a" + len(pub).to_bytes(4, "big") + pub).hexdigest().upper()
            self.keyid = self.fpr[:16]
        elif v == 6:
            self.fpr = hashlib.sha256(b"\x9b" + len(pub).to_bytes(4, "big") + pub).hexdigest().upper()
            self.keyid = self.fpr[:16]

    def matches(self, issuer: str) -> bool:
        return bool(self.fpr) and (issuer == self.fpr or issuer == self.keyid)

    def refused_by_gfpack(self):
        # rPGP has no ECDH over secp256k1: gfpack-make refuses such a key.
        # (Brainpool ECDSA keys package; their signatures are not good.)
        if self.algo == 18 and self.curve == "secp256k1":
            return "ECDH over secp256k1"
        return None


class Cert:
    def __init__(self, pkts):
        self.primary = None
        self.subkeys = []
        cur = None
        in_uid = False
        for p in pkts:
            if p.tag in (5, 6) and self.primary is None:
                self.primary = cur = KeyPkt(p.tag, p.body)
            elif p.tag in (7, 14) and self.primary is not None:
                cur = KeyPkt(p.tag, p.body)
                self.subkeys.append(cur)
                in_uid = False
            elif p.tag in (13, 17):
                in_uid = True
                cur = self.primary
            elif p.tag == 2 and cur is not None:
                s = Sig(p.body)
                if s.ok:
                    s.on_uid = in_uid and cur is self.primary
                    cur.sigs.append(s)

    def keys(self):
        return ([self.primary] if self.primary else []) + self.subkeys

    def find(self, issuer: str):
        for k in self.keys():
            if k.matches(issuer):
                return k
        return None

    def _self(self, s: Sig) -> bool:
        return not s.issuers or any(self.primary.matches(i) for i in s.issuers)

    def bindings(self, key: KeyPkt):
        if key is self.primary:
            return [s for s in key.sigs if s.type in (0x10, 0x11, 0x12, 0x13, 0x1F) and self._self(s)]
        return [s for s in key.sigs if s.type == 0x18 and self._self(s)]

    def revocations(self, key: KeyPkt) -> list:
        out = [s for s in self.primary.sigs if s.type == 0x20 and self._self(s)]
        if key is not self.primary:
            out += [s for s in key.sigs if s.type == 0x28 and self._self(s)]
        return out

    def revoked(self, key: KeyPkt) -> bool:
        return bool(self.revocations(key))

    def hard_revoked(self, key: KeyPkt) -> bool:
        """Revoked for a reason RFC 9580 5.2.3.31 does not keep soft: only
        superseded (1) and retired (3) leave earlier signatures valid."""
        return any(s.rev_reason not in (1, 3) for s in self.revocations(key))

    def expiry(self, key: KeyPkt):
        b = self.bindings(key)
        if not b:
            return None
        last = max(b, key=lambda s: s.ctime)
        if last.key_exp:
            return key.ctime + last.key_exp
        return None


def read_certs(data: bytes):
    certs = []
    for blob in dearmor_all(data):
        if not blob:
            continue
        cur = []
        for p in packets(blob):
            if p.tag in (5, 6) and cur:
                certs.append(Cert(cur))
                cur = []
            cur.append(p)
        if cur:
            certs.append(Cert(cur))
    return [c for c in certs if c.primary is not None]


def data_sigs(data: bytes):
    """Signatures (Sig) and one-pass infos of a signature file or an
    unencrypted message, and its compression depth."""
    sigs, onepass, depth = [], [], 0
    for blob in dearmor_all(data):
        if not blob:
            continue
        pk, d = message_packets(blob)
        depth = max(depth, d)
        for p in pk:
            if p.tag == 2:
                s = Sig(p.body)
                if s.ok:
                    sigs.append(s)
            elif p.tag == 4:
                info = ops_info(p.body)
                if info:
                    onepass.append(info)
    return sigs, onepass, depth


def top_tags(data: bytes):
    tags = set()
    for blob in dearmor_all(data):
        if blob:
            pk, _ = message_packets(blob)
            tags |= {p.tag for p in pk}
    return tags


# Rows whose Success rests on a reading RFC 9580 does not require: they keep
# what the standard allows (and gpg does) instead.
OVERRIDES = {
    "temporary-validity.cert-c-sig-t3-now": (
        "revkeysig", "the suite lifts a soft revocation by a newer self-signature, but RFC 9580 does "
        "not, and gpg keeps the key revoked: REVKEYSIG"),
    # Success, as the suite reads it, says nothing of the signature: one with
    # an algorithm nobody implements cannot be checked, which gpg reports as
    # ERRSIG (exit 2) beside the plaintext.
    "messages-with-unknown-packets.pkesk3-seipdv1-ops3-h99-literal-sig4-h99": (
        "decrypt-errsig", "hash algorithm 99: the signature cannot be checked (ERRSIG), the "
        "message still decrypts"),
    "messages-with-unknown-packets.pkesk3-seipdv1-ops3-p99-literal-sig4-p99": (
        "decrypt-errsig", "public-key algorithm 99: the signature cannot be checked (ERRSIG), "
        "the message still decrypts"),
}

# Rows whose Argon2 asks for 2 GiB (m = 2^21 KiB): run alone, and refused by
# a 32-bit gfpipe (the bigmem flag of tests/gfptest/vectors.py).
BIGMEM = {
    "argon2-encrypted-seipdv1-message.aes-128",
    "argon2-encrypted-seipdv1-message.aes-192",
    "argon2-encrypted-seipdv1-message.aes-256",
}


# Suite files another source in tests/vectors already vendors, byte for
# byte: rows use that copy instead of a second one.
SHARED = {
    "data/messages/shattered-1.pdf": "../sequoia/messages/shattered-1.pdf",
    "data/messages/shattered-2.pdf": "../sequoia/messages/shattered-2.pdf",
}


# --- policy ---------------------------------------------------------------------

WEAK_HASH = {1: "MD5", 2: "SHA-1", 3: "RIPEMD-160"}


def sig_policy(sig: Sig, certs):
    """(expectation, note) gfpipe's policy gives one data signature, or None
    when the policy has nothing to say about it."""
    if any(v != sig.version for v in sig.fp_versions):
        return "notgood", ("RFC 9580 5.2.3.35: an Issuer Fingerprint whose version is not the "
                           "signature's makes the signature malformed")
    if sig.pkalg == 17:
        return "notgood", "DSA signature: gfpipe makes no good DSA signatures"
    if sig.hash in WEAK_HASH:
        return "notgood", f"{WEAK_HASH[sig.hash]} data signature: not good under gfpipe's policy"
    if sig.version == 5:
        return "notgood", "v5 signature: gfpipe does not support v5"
    for c in certs:
        key = None
        for i in sig.issuers:
            key = c.find(i)
            if key:
                break
        if not key:
            continue
        if key.version == 5 or c.primary.version == 5:
            return "notgood", "v5 key: gfpipe does not support v5"
        if key.algo in (1, 3) and key.bits and key.bits < 2048:
            return "notgood", f"RSA {key.bits} bits: under 2048 bits makes no good signatures"
        b = c.bindings(key)
        if b and all(s.hash == 2 and s.ctime > SHA1_CUTOFF for s in b):
            return "notgood", "SHA-1 self-signature after 2023-02-01 does not bind"
        # RFC 9580 5.2.3.31 keeps signatures made before a soft revocation
        # (superseded, retired) valid: those rows keep the suite's
        # expectation. Any other reason, or none, revokes every signature.
        if c.hard_revoked(key):
            return "revkeysig", "hard revocation (reason not superseded or retired): REVKEYSIG, exit 1"
        if sig.sig_exp and sig.ctime + sig.sig_exp < NOW:
            return "expsig", "expired signature: gfpipe gives EXPSIG, exit 1"
        for k in {id(c.primary): c.primary, id(key): key}.values():
            exp = c.expiry(k)
            if exp is not None and exp < NOW and sig.ctime < exp:
                return "expkeysig", "made while the key was valid, key expired since: EXPKEYSIG, exit 0"
    return None


def find_key(sig: Sig, certs):
    for c in certs:
        for i in sig.issuers:
            k = c.find(i)
            if k:
                return k
    return None


def later_times(sigs, certs):
    """Timestamps of the signatures and keys that lie after NOW (within
    HORIZON): the row's verdict changes when the clock passes them."""
    def of_sig(s):
        out = [s.ctime] + s.ctimes + ([s.ctime + s.sig_exp] if s.sig_exp else [])
        for e in s.embedded:
            out += of_sig(e)
        return out
    ts = []
    for s in sigs:
        ts += of_sig(s)
    for c in certs:
        for k in c.keys():
            ts.append(k.ctime)
            for s in k.sigs:
                ts += of_sig(s)
                if s.key_exp:
                    ts.append(k.ctime + s.key_exp)
    return sorted(t for t in ts if NOW < t <= NOW + HORIZON)


KNOWN_TAGS = set(range(1, 15)) | {17, 18, 19, 20, 21}


def unknown_critical_tag(data: bytes):
    """An unknown critical packet type ID (RFC 9580 4.3: 0 to 39) in a key
    file: the whole packet sequence is to be rejected."""
    for blob in dearmor_all(data):
        for p in packets(blob or b""):
            if p.tag < 40 and p.tag not in KNOWN_TAGS:
                return p.tag
    return None


def v6_bad_s2k(certs):
    """RFC 9580 3.7.2.1: a v6 secret key using S2K usage 255 (MalleableCFB)
    or a legacy usage (a cipher number) MUST be rejected."""
    for c in certs:
        for k in c.keys():
            if k.version == 6 and k.tag in (5, 7) and k.s2k_usage not in (None, 0, 253, 254):
                return k.s2k_usage
    return None


def key_refusal(certs):
    for c in certs:
        for k in c.keys():
            why = k.refused_by_gfpack()
            if why:
                return why
    return None


# --- the extraction ---------------------------------------------------------------

def slug(s: str) -> str:
    s = s.lower().replace(" - ", " minus ").replace("+", " plus ")
    s = re.sub(r"[^a-z0-9]+", "-", s).strip("-")
    return s or "x"


MALFORMED_TESTS = {"Packet boundaries", "Tests support for partial body encoding"}


def is_malformed(test_title: str, comment: str) -> bool:
    return ("Malformed" in comment or "unknown critical packet" in comment
            or test_title in MALFORMED_TESTS)


class Extractor:
    def __init__(self, results, suite):
        self.results = results
        self.suite = suite
        self.rows = []
        self.skipped = collections.Counter()  # (section, test, reason) -> n
        self.blobs = {}  # relative path -> bytes
        self.data_files = {}  # relative path in this dir -> suite path

    def blob(self, raw: bytes, kind: str) -> str:
        h = hashlib.sha256(raw).hexdigest()[:16]
        if ARMOR.search(raw[:200]):
            ext = ".asc"
        elif kind == "data":
            ext = ".txt" if all(32 <= c < 127 or c in (9, 10, 13) for c in raw) else ".bin"
        else:
            ext = ".pgp"
        rel = f"vectors/{h}{ext}"
        self.blobs[rel] = raw
        return rel

    def place(self, src, kind: str) -> str:
        what, value = src
        if what == "bytes":
            return self.blob(value, kind)
        if self.suite is None:
            raise Skip("needs the suite's data/ files (no SUITE_CHECKOUT given)")
        path = self.suite / value
        if not path.is_file():
            raise Skip(f"no {value} in the suite checkout")
        rel = re.sub(r"[+,]", "_", value)
        self.data_files[rel] = path
        return rel

    def read(self, src) -> bytes:
        what, value = src
        if what == "bytes":
            return value
        return (self.suite / value).read_bytes() if self.suite else b""

    def run(self):
        for sec in self.results["results"]:
            for test in sec["results"]:
                for row in test["results"]:
                    if row["artifacts"]["producer_imp"] is not None:
                        continue
                    try:
                        self.row(sec["section"], test, row)
                    except Skip as e:
                        self.skipped[(sec["section"], test["title"], str(e))] += 1

    def consumer_steps(self, row):
        for cr in row["results"]:
            if cr and cr["artifacts"] and cr["artifacts"][0]["command"]:
                return [a["command"] for a in cr["artifacts"] if a["command"]]
        raise Skip("no consumer ran")

    def consensus_output(self, row):
        outs = set()
        n = 0
        for cr in row["results"]:
            if cr and cr.get("score") == "Success" and cr["artifacts"]:
                outs.add(cr["artifacts"][0]["data"])
                n += 1
        if n >= 2 and len(outs) == 1:
            raw = base64.b64decode(outs.pop())
            if raw and all(32 <= c < 127 for c in raw) and "\\" not in raw.decode():
                return "text:" + raw.decode()
            if raw:
                return "sha256:" + hashlib.sha256(raw).hexdigest()
        return "-"

    def row(self, section, test, row):
        exp = (row.get("consumer_expectation") or {})
        result = exp.get("result")
        comment = exp.get("comment", "")
        if result not in ("Success", "Failure"):
            raise Skip(f"expectation {json.dumps(result)}")
        if test["title"].startswith("PSK"):
            raise Skip("persistent symmetric keys (draft): gfpipe has no equivalent")
        steps = self.consumer_steps(row)
        ctx = Ctx(test, row, self.suite)
        stdin, verb, opts, args = parse_step(steps[0], ctx)
        if verb not in ("decrypt", "verify", "inline-verify"):
            raise Skip(f"sop {verb}")
        for later in steps[1:]:
            if not later.strip().startswith("cat $verifications-out"):
                raise Skip("more than one consumer step")
        for o in opts:
            if o in UNSUPPORTED_OPTS:
                raise Skip(UNSUPPORTED_OPTS[o])
        if stdin is None:
            raise Skip("no input")
        label = row["artifacts"]["producer"]
        name = f"{slug(test['title'])}.{slug(label)}"
        ref = re.sub(r"[\t;\n]", " ", f"interop: {test['title']} / {label}")
        note = ""
        passphrase = "-"
        output = "-"
        key_srcs = []
        if verb == "decrypt":
            if "--with-password" in opts:
                pw = ctx.operand(opts["--with-password"][0])
                passphrase = self.read(pw).decode("utf-8", "replace")
            if "--with-key-password" in opts:
                pw = ctx.operand(opts["--with-key-password"][0])
                passphrase = self.read(pw).decode("utf-8", "replace")
            if passphrase != "-" and (re.search(r"[\t\n\r]", passphrase) or passphrase.strip() != passphrase
                                      or not passphrase):
                raise Skip("password the manifest cannot hold")
            for v in opts.get("--verify-with", []):
                key_srcs.append(ctx.operand(v))
            key_srcs += [ctx.operand(a) for a in args]
            op = "decrypt"
            msg_src = stdin
        elif verb == "verify":
            if len(args) < 2:
                raise Skip("verify without certificates")
            sig_src = ctx.operand(args[0])
            key_srcs = [ctx.operand(a) for a in args[1:]]
            op = "detached"
        else:
            key_srcs = [ctx.operand(a) for a in args]
            op = "verify"
            msg_src = stdin
        if not key_srcs and verb != "decrypt":
            raise Skip("no certificates")
        if verb == "decrypt" and not key_srcs and passphrase == "-":
            raise Skip("nothing to decrypt with")

        # Expectation from the suite.
        malformed = result == "Failure" and is_malformed(test["title"], comment)
        if op == "decrypt":
            expect = "decrypt" if result == "Success" else ("refused" if malformed else "notdecrypted")
        else:
            expect = "good" if result == "Success" else ("refused" if malformed else "notgood")

        # gfpipe's documented policy, where it contradicts the suite.
        key_bytes = [self.read(k) for k in key_srcs]
        certs = [c for kb in key_bytes for c in read_certs(kb)]
        refusal = key_refusal(certs)
        if op == "detached":
            sig_bytes = self.read(sig_src)
            sigs, _, depth = data_sigs(sig_bytes)
        else:
            msg_bytes = self.read(msg_src)
            sigs, _, depth = data_sigs(msg_bytes) if op == "verify" else ([], [], 0)
        if refusal:
            # gfpack-make refuses the keys: the row checks that instead.
            bad = next(i for i, kb in enumerate(key_bytes) if key_refusal(read_certs(kb)))
            key_file = self.place(key_srcs[bad], "key")
            note = f"{refusal} key: gfpack-make refuses it (suite expects {result})"
            self.add(name, "keys", key_file, "-", "-", "pack-refused", "-", ref, note, test)
            return
        usage = v6_bad_s2k(certs) if result == "Failure" else None
        if usage is not None:
            bad = next(i for i, kb in enumerate(key_bytes) if v6_bad_s2k(read_certs(kb)) is not None)
            key_file = self.place(key_srcs[bad], "key")
            note = (f"v6 secret key with S2K usage {usage}: RFC 9580 3.7.2.1 has it rejected, "
                    "refusing the key is the failure the suite expects")
            self.add(name, "keys", key_file, "-", "-", "pack-refused", "-", ref, note, test)
            return
        crit = [unknown_critical_tag(kb) for kb in key_bytes] if result == "Failure" else []
        if any(t is not None for t in crit):
            bad = next(i for i, t in enumerate(crit) if t is not None)
            key_file = self.place(key_srcs[bad], "key")
            note = (f"key file holds unknown critical packet type {crit[bad]}: RFC 9580 4.3 has the "
                    "whole sequence rejected, refusing the key is the failure the suite expects")
            self.add(name, "keys", key_file, "-", "-", "pack-refused", "-", ref, note, test)
            return
        if op != "decrypt":
            later = later_times(sigs, certs)
            if later:
                when = datetime.datetime.fromtimestamp(later[0], datetime.timezone.utc)
                raise Skip("time-dependent: a signature or key time lies after results.json "
                           f"was made (first {when:%Y-%m-%d})")
        if op == "decrypt":
            tags = top_tags(msg_bytes)
            v5 = any(k.version == 5 for c in certs for k in c.keys())
            if expect == "decrypt":
                if 9 in tags:
                    expect, note = "notdecrypted", "SED (tag 9): gfpipe refuses it"
                elif 20 in tags:
                    expect, note = "notdecrypted", "OCB encrypted data (tag 20): gfpipe does not support it"
                elif v5:
                    expect, note = "notdecrypted", "v5 key: gfpipe does not support v5"
                else:
                    output = self.consensus_output(row)
        else:
            if depth > 16 and expect != "refused":
                expect, note = "refused", f"{depth} nested compression layers: gfpipe refuses more than 16"
            elif sigs:
                known = [s for s in sigs if s.version in (3, 4, 6)]
                found = [(s, find_key(s, certs)) for s in known]
                found = [(s, k) for s, k in found if k]
                if expect == "good" and len(known) > 1 and len(found) == 1:
                    # sop verify succeeds on one good signature; gpg's
                    # convention fails the run for the one it cannot check.
                    expect = "onegood:" + found[0][1].fpr
                    sigs = [found[0][0]]
                verdicts = [sig_policy(s, certs) for s in sigs]
                hit = next((v for v in verdicts if v), None)
                if hit:
                    pexp, pnote = hit
                    if expect == "good" or expect.startswith("onegood"):
                        expect, note = pexp, pnote
                    elif expect == "notgood" and pexp == "expkeysig":
                        expect, note = pexp, pnote
                    elif expect == "notgood" and pexp in ("revkeysig", "expsig"):
                        pass  # agrees with the suite
                    if note:
                        note += f" (suite expects {result})"
        msg_file = self.place(stdin, "data") if op == "detached" else self.place(msg_src, "msg")
        if op == "detached":
            inp = f"{self.place(sig_src, 'sig')}+{msg_file}"
        else:
            inp = msg_file
        keys = ",".join(dict.fromkeys(self.place(k, "key") for k in key_srcs)) or "-"
        self.add(name, op, inp, keys, passphrase, expect, output, ref, note, test)

    def add(self, name, op, inp, keys, pw, expect, output, ref, note, test):
        base, k = name, 2
        while any(r["name"] == name for r in self.rows):
            name = f"{base}-{k}"
            k += 1
        self.rows.append(dict(name=name, op=op, input=inp, keys=keys, pw=pw, expect=expect,
                              output=output, ref=ref, note=re.sub(r"[\t;\n]", ",", note),
                              test=test["title"]))

    def files_of(self, r):
        fs = set(r["input"].split("+"))
        if r["keys"] != "-":
            fs |= set(r["keys"].split(","))
        return fs

    def size_of(self, rel):
        if rel in self.blobs:
            return len(self.blobs[rel])
        return self.data_files[rel].stat().st_size

    def trim(self):
        """Drop the rows of the largest files until the budget holds."""
        dropped = []
        while True:
            used = set().union(*(self.files_of(r) for r in self.rows)) if self.rows else set()
            total = sum(self.size_of(f) for f in used)
            if total <= SIZE_BUDGET:
                return dropped, total
            big = max(used, key=self.size_of)
            gone = [r for r in self.rows if big in self.files_of(r)]
            dropped += [(r["name"], big, self.size_of(big)) for r in gone]
            self.rows = [r for r in self.rows if big not in self.files_of(r)]

    def tier(self):
        by_test = collections.defaultdict(list)
        for r in self.rows:
            by_test[r["test"]].append(r)
        for rows in by_test.values():
            n = QUICK_PER_TEST + (len(rows) > QUICK_BIG_TEST)
            for i, r in enumerate(sorted(rows, key=lambda r: r["name"])):
                r["quick"] = i < n

    def write(self):
        for d in ("vectors", "data"):
            if (HERE / d).exists():
                shutil.rmtree(HERE / d)
        used = set().union(*(self.files_of(r) for r in self.rows))
        for rel in sorted(used):
            if rel in SHARED:  # vendored once, elsewhere: the rows point there
                same = (HERE / SHARED[rel]).read_bytes() == self.data_files[rel].read_bytes()
                assert same, f"{rel} differs from {SHARED[rel]}"
                continue
            dst = HERE / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rel in self.blobs:
                dst.write_bytes(self.blobs[rel])
            else:
                shutil.copyfile(self.data_files[rel], dst)
        lines = ["name\top\tinput\tkeys\tpassphrase\texpect\toutput\tflags"]
        for r in self.rows:
            if r["name"] in OVERRIDES:
                r["expect"], r["note"] = OVERRIDES[r["name"]]
            flags = [] if r["quick"] else ["full"]
            if r["name"] in BIGMEM:
                flags.append("bigmem")
            flags.append("ref=" + r["ref"])
            if r["note"]:
                flags.append("note=" + r["note"])
            # Whole file names only: the input column joins them with "+",
            # the keys column with ",".
            cols = ["+".join(",".join(SHARED.get(f, f) for f in part.split(","))
                             for part in col.split("+"))
                    for col in (r["input"], r["keys"])]
            lines.append("\t".join([r["name"], r["op"], *cols, r["pw"], r["expect"],
                                    r["output"], ";".join(flags)]))
        (HERE / "MANIFEST.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")
        if self.suite is not None and (self.suite / "LICENSE.txt").is_file():
            shutil.copyfile(self.suite / "LICENSE.txt", HERE / "LICENSE.txt")
        return used


def main(argv):
    if len(argv) not in (2, 3):
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    global NOW
    raw = pathlib.Path(argv[1]).read_bytes()
    results = json.loads(raw)
    stamp = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", results["timestamp"]).group(1)
    NOW = int(datetime.datetime.fromisoformat(stamp).replace(tzinfo=datetime.timezone.utc).timestamp())
    suite = pathlib.Path(argv[2]) if len(argv) == 3 else None
    ex = Extractor(results, suite)
    ex.run()
    dropped, total = ex.trim()
    ex.tier()
    used = ex.write()
    quick = sum(r["quick"] for r in ex.rows)
    print(f"results.json: commit {results.get('commit')}, {results.get('timestamp')}, "
          f"sha256 {hashlib.sha256(raw).hexdigest()}")
    print(f"rows: {len(ex.rows)} ({quick} quick, {len(ex.rows) - quick} full), "
          f"{len(used)} files, {total} bytes")
    by_exp = collections.Counter((r["op"], r["expect"]) for r in ex.rows)
    for (op, e), n in sorted(by_exp.items()):
        print(f"  {op:9} {e:13} {n}")
    print(f"policy notes: {sum(1 for r in ex.rows if r['note'])}")
    for name, f, size in dropped:
        print(f"dropped for size: {name} ({f}, {size} bytes)")
    reasons = collections.Counter()
    for (_, _, why), n in ex.skipped.items():
        reasons[re.sub(r"sop \S+", lambda m: m.group(0), why)] += n
    print(f"left out: {sum(reasons.values())} static rows")
    for why, n in reasons.most_common():
        print(f"  {n:5}  {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
