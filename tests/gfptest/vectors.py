# SPDX-License-Identifier: GPL-3.0-or-later
"""Vendored test vectors, described by tests/vectors/<source>/MANIFEST.tsv.

One vector per line, eight tab-separated columns:

    name  op  input  keys  passphrase  expect  output  flags

name        unique within the source; the case is vectors/<source>/<name>
op          verify      an inline-signed or cleartext-signed message
            detached    a detached signature: input is SIG+DATA
            decrypt     an encrypted message (verified too if signed)
            listonly    --list-only -d
            default     gfpipe's default action on the file
            keys        package the input as keys (expect pack-ok or
                        pack-refused)
input       a file of the source directory (SIG+DATA for detached)
keys        files to package, comma-separated, or - for none; with
            @main the run's main package is used instead
passphrase  given with --passphrase-file, or -
expect      good[:FPR[+FPR...]]  every signature good; with FPRs, made by
                                 exactly those keys (primary or subkey)
            onegood:FPR   exactly one good signature, by FPR; others not good
            expkeysig, revkeysig, expsig, bad, nokey
            errsig        a signature that cannot be checked (ERRSIG), none
                          bad, exit 2
            notgood       no good signature, whatever else
            decrypt       decrypts (and output matches)
            decrypt-errsig  decrypts (and output matches), but a signature
                          cannot be checked (ERRSIG), none bad, exit 2
            notdecrypted  does not decrypt: no DECRYPTION_OKAY, no output
            refused       exit 2 and no output
            pack-ok, pack-refused
            any           anything but a crash
output      - , text:STRING (\\n escapes), file:NAME or sha256:HEX
flags       separated by ";": full (full tier only), posix, needs=TOOL,
            bigmem (needs about 2 GiB: run alone; a 32-bit gfpipe must
            refuse it cleanly), ref=TEXT, note=TEXT; or -
Lines starting with # are comments; a first line starting with "name" is
the header.
"""

from __future__ import annotations

import dataclasses
import hashlib
import pathlib
from typing import Optional

OPS = ("verify", "detached", "decrypt", "listonly", "default", "keys")
EXPECT = ("good", "onegood", "expkeysig", "revkeysig", "expsig", "bad", "nokey", "errsig", "notgood", "decrypt",
          "decrypt-errsig", "notdecrypted", "refused", "pack-ok", "pack-refused", "any")
# Expectations that refuse something: a fake that accepts everything fails
# them. pack-refused is not among them: --self-check fakes gfpipe, not
# gfpack-make, so no fake could fail it.
REJECTING = ("revkeysig", "expsig", "bad", "nokey", "errsig", "notgood", "notdecrypted", "refused")


class ManifestError(ValueError):
    pass


@dataclasses.dataclass
class Vector:
    source: str
    dir: pathlib.Path
    name: str
    op: str
    input: list
    keys: list
    main_pack: bool
    passphrase: Optional[str]
    expect: str
    fprs: list
    output: Optional[tuple]
    tier: str = "quick"
    posix: bool = False
    needs: tuple = ()
    bigmem: bool = False
    ref: str = ""
    note: str = ""
    line: int = 0

    @property
    def case_name(self) -> str:
        return f"vectors/{self.source}/{self.name}"

    def path(self, name: str) -> pathlib.Path:
        return self.dir / name

    def expected_output(self) -> Optional[bytes]:
        if self.output is None:
            return None
        kind, value = self.output
        if kind == "text":
            return value.encode().decode("unicode_escape").encode("latin-1")
        if kind == "file":
            return self.path(value).read_bytes()
        return None

    def output_ok(self, out: bytes) -> bool:
        if self.output is None:
            return True
        kind, value = self.output
        if kind == "sha256":
            return hashlib.sha256(out).hexdigest() == value.lower()
        return out == self.expected_output()


def parse_manifest(path: pathlib.Path) -> list:
    source = path.parent.name
    out, names = [], set()
    for no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.startswith("#") or (no == 1 and raw.startswith("name\t")):
            continue
        cols = raw.split("\t")
        where = f"{path}:{no}"
        if len(cols) != 8:
            raise ManifestError(f"{where}: {len(cols)} columns, want 8")
        name, op, inp, keys, pw, expect, output, flags = (c.strip() for c in cols)
        if name in names:
            raise ManifestError(f"{where}: duplicate name {name}")
        names.add(name)
        if op not in OPS:
            raise ManifestError(f"{where}: unknown op {op}")
        exp, _, fpr_text = expect.partition(":")
        if exp not in EXPECT:
            raise ManifestError(f"{where}: unknown expectation {expect}")
        fprs = [f.upper() for f in fpr_text.split("+") if f]
        inputs = inp.split("+")
        if (op == "detached") != (len(inputs) == 2) or any(not i for i in inputs):
            raise ManifestError(f"{where}: input {inp!r} does not suit {op}")
        for i in inputs:
            if not (path.parent / i).is_file():
                raise ManifestError(f"{where}: no file {i}")
        main = keys == "@main"
        key_files = [] if keys in ("-", "@main") else keys.split(",")
        for k in key_files:
            if not (path.parent / k).is_file():
                raise ManifestError(f"{where}: no key file {k}")
        if op == "keys" and exp not in ("pack-ok", "pack-refused"):
            raise ManifestError(f"{where}: op keys wants pack-ok or pack-refused")
        if output == "-":
            out_spec = None
        else:
            kind, sep, value = output.partition(":")
            if not sep or kind not in ("text", "file", "sha256"):
                raise ManifestError(f"{where}: bad output {output!r}")
            if kind == "file" and not (path.parent / value).is_file():
                raise ManifestError(f"{where}: no output file {value}")
            out_spec = (kind, value)
        v = Vector(source, path.parent, name, op, inputs, key_files, main,
                   None if pw == "-" else pw, exp, fprs, out_spec, line=no)
        if flags != "-":
            for f in flags.split(";"):
                f = f.strip()
                key, _, val = f.partition("=")
                if key == "full":
                    v.tier = "full"
                elif key == "posix":
                    v.posix = True
                elif key == "bigmem":
                    v.bigmem = True
                elif key == "needs":
                    v.needs = tuple(val.split("+"))
                elif key == "ref":
                    v.ref = val
                elif key == "note":
                    v.note = val
                else:
                    raise ManifestError(f"{where}: unknown flag {f}")
        out.append(v)
    return out


def load_all(root: pathlib.Path) -> list:
    out = []
    for m in sorted(root.glob("*/MANIFEST.tsv")):
        out.extend(parse_manifest(m))
    return out
