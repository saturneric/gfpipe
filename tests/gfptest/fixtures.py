# SPDX-License-Identifier: GPL-3.0-or-later
"""Keys and key packages, made fresh for every run.

Keys come from both reference implementations: gpg makes v4 keys of each
common algorithm, sq makes v6 (RFC 9580) and v4 keys. gfpack-make puts them
into key packages gfpipe opens. gpg knows every v4 key (gpg 2.4 cannot read
v6 keys); sq is handed key and certificate files.
"""

from __future__ import annotations

import dataclasses
import os
import pathlib
import subprocess
import threading
from typing import Optional, Sequence

from . import pgp
from .core import Fail
from .tools import Gpg, ToolError, Tools

HERE = pathlib.Path(__file__).resolve().parent.parent
VECTORS = HERE / "vectors"

PASSPHRASE = "pass phrase 123"
PIN = "1234"


class PackRefused(ToolError):
    """gfpack-make refused the keys (cleanly)."""


@dataclasses.dataclass
class Key:
    name: str
    fpr: str
    version: int
    origin: str  # gpg or sq
    sec: Optional[pathlib.Path]  # binary transferable secret key
    cert: pathlib.Path  # binary certificate
    passphrase: Optional[str] = None
    gpg_secret: bool = False
    gpg_public: bool = False
    in_main: str = ""  # secret, public or ""
    email: str = ""
    # Every fingerprint of the key: the primary first, then the subkeys.
    fprs: list = dataclasses.field(default_factory=list)

    @property
    def keyid(self) -> str:
        return self.fpr[-16:] if self.version == 4 else self.fpr[:16]


def split_keys(data: bytes) -> list:
    """Binary keyring -> one binary transferable key per primary key."""
    out, cur = [], []
    for p in pgp.parse(data):
        if p.tag in (pgp.PUBKEY, pgp.SECKEY) and cur:
            out.append(pgp.serialize(cur))
            cur = []
        cur.append(p)
    if cur:
        out.append(pgp.serialize(cur))
    return out


def read_key_material(path: pathlib.Path) -> bytes:
    data = path.read_bytes()
    if not pgp.is_armored(data):
        return data
    # Some files (pubdemo.asc) hold several blocks; join them all.
    out = b""
    text = data
    while pgp.is_armored(text):
        out += pgp.dearmor(text)
        end = text.find(b"-----END PGP")
        nl = text.find(b"\n", end) if end >= 0 else -1
        if nl < 0:  # the last block, without a final line end
            break
        text = text[nl + 1:]
    return out


class Fixtures:
    def __init__(self, tools: Tools, gfpack_make: Sequence[str], root: pathlib.Path,
                 gfp, log=print):
        self.tools = tools
        self.gfpack_make = list(gfpack_make)
        self.dir = root / "fixtures"
        self.dir.mkdir()
        self.gfp = gfp
        self.log = log
        self.keys: dict = {}
        self.extras: dict = {}
        self.demo_keys: dict = {}

    # --- keys -----------------------------------------------------------------

    def _gpg_key(self, name: str, algo: str, sub: Optional[str], *,
                 passphrase: str = "", in_main: str = "secret") -> Key:
        gpg = self.tools.gpg
        email = f"{name}@example.org"
        uid = f"{name.capitalize()} <{email}>"
        usage = "sign" if sub else "default"
        gpg.run("--quick-gen-key", uid, algo, usage, "never", passphrase=passphrase)
        colons = gpg.run("--with-colons", "--list-secret-keys", f"={uid}").out.decode()
        fpr = next(line.split(":")[9] for line in colons.splitlines() if line.startswith("fpr:"))
        if sub:
            gpg.run("--quick-add-key", fpr, sub, "encr", "never", passphrase=passphrase)
        colons = gpg.run("--with-colons", "--list-secret-keys", fpr).out.decode()
        fprs = [line.split(":")[9] for line in colons.splitlines() if line.startswith("fpr:")]
        sec = self.dir / f"{name}.sec"
        cert = self.dir / f"{name}.cert"
        sec.write_bytes(gpg.run("--export-secret-keys", fpr, passphrase=passphrase).out)
        cert.write_bytes(gpg.run("--export", fpr).out)
        return Key(name, fpr, 4, "gpg", sec, cert, passphrase or None,
                   gpg_secret=True, gpg_public=True, in_main=in_main, email=email, fprs=fprs)

    def _sq_key(self, name: str, profile: str, suite: str = "cv25519", *,
                in_main: str = "secret") -> Key:
        sq = self.tools.sq
        email = f"{name}@example.org"
        armored = self.dir / f"{name}.sec.asc"
        sq.run("key", "generate", "--own-key", "--name", name.capitalize(), "--email", email,
               "--without-password", "--profile", profile, "--cipher-suite", suite,
               "--output", armored, "--rev-cert", self.dir / f"{name}.rev")
        cert_asc = self.dir / f"{name}.cert.asc"
        sq.run("key", "delete", "--cert-file", armored, "--output", cert_asc)
        sec = self.dir / f"{name}.sec"
        cert = self.dir / f"{name}.cert"
        sec.write_bytes(pgp.dearmor(armored.read_bytes()))
        cert.write_bytes(pgp.dearmor(cert_asc.read_bytes()))
        fprs = []
        for line in sq.run("inspect", cert_asc).out.decode().splitlines():
            line = line.strip()
            if line.startswith(("Fingerprint:", "Subkey:")):
                fprs.append(line.split(":", 1)[1].strip().upper())
        fpr = fprs[0] if fprs else None
        if not fpr:
            raise ToolError(f"no fingerprint for {name}")
        version = 6 if profile == "rfc9580" else 4
        k = Key(name, fpr.upper(), version, "sq", sec, cert, None, in_main=in_main,
                email=email, fprs=fprs)
        gpg = self.tools.gpg
        if gpg and version == 4:
            gpg.run("--import", sec if in_main == "secret" else cert)
            k.gpg_public = True
            k.gpg_secret = in_main == "secret"
        return k

    # --- extra keys, made on first use ------------------------------------------

    # name: (primary algo, [(subkey algo, usage, expiry)], primary usage,
    #        primary expiry, faked time, extra gpg options)
    EXTRA = {
        "p384": ("nistp384", [("nistp384", "encr", "never")], "sign", "never", None, ()),
        "p521": ("nistp521", [("nistp521", "encr", "never")], "sign", "never", None, ()),
        "bp256": ("brainpoolP256r1", [("brainpoolP256r1", "encr", "never")], "sign", "never", None, ()),
        "bp384": ("brainpoolP384r1", [("brainpoolP384r1", "encr", "never")], "sign", "never", None, ()),
        "bp512": ("brainpoolP512r1", [("brainpoolP512r1", "encr", "never")], "sign", "never", None, ()),
        "k256": ("secp256k1", [("secp256k1", "encr", "never")], "sign", "never", None, ()),
        "dsa": ("dsa2048", [("elg2048", "encr", "never")], "sign", "never", None, ()),
        "rsa4k": ("rsa4096", [("rsa4096", "encr", "never")], "sign", "never", None, ()),
        "rsa1k": ("rsa1024", [("rsa1024", "encr", "never")], "sign", "never", None, ()),
        "ed448": ("ed448", [("cv448", "encr", "never")], "sign", "never", None,
                  ("--compliance", "gnupg")),
        # Made in 2020 to expire a day later.
        "expired": ("ed25519", [("cv25519", "encr", "never")], "sign", "1d",
                    "20200101T000000!", ()),
        # Primary for certification only; signing and encryption subkeys
        # made in 2020 that expired a day later.
        "subexp": ("ed25519", [("ed25519", "sign", "1d"), ("cv25519", "encr", "1d")], "cert",
                   "never", "20200101T000000!", ()),
        # Self-signatures with SHA-1, made before and after gfpipe's SHA-1
        # cut-off of 2023-02-01.
        "sha1-2022": ("rsa3072", [("rsa3072", "encr", "never")], "sign", "never",
                      "20220601T000000!", ("--cert-digest-algo", "SHA1", "--digest-algo", "SHA1")),
        "sha1-2024": ("rsa3072", [("rsa3072", "encr", "never")], "sign", "never",
                      "20240601T000000!", ("--cert-digest-algo", "SHA1", "--digest-algo", "SHA1")),
        # Certification-only primary with separate signing and encryption subkeys.
        "certonly": ("ed25519", [("ed25519", "sign", "never"), ("cv25519", "encr", "never")],
                     "cert", "never", None, ()),
        # Made in 2020 and never expiring, for back-dated signatures.
        "old2020": ("ed25519", [("cv25519", "encr", "never")], "sign", "never",
                    "20200101T000000!", ()),
        # An RSA key that can sign and has no encryption subkey.
        "rsasign": ("rsa3072", [], "sign", "never", None, ()),
    }

    _extra_lock = threading.Lock()

    def extra(self, name: str) -> Key:
        """An extra key from EXTRA, made the first time a case asks for it:
        runs that never ask do not pay for it. ToolError if gpg cannot make
        it."""
        with self._extra_lock:
            if name in self.extras:
                return self.extras[name]
            algo, subs, usage, expire, faked, opts = self.EXTRA[name]
            gpg = self.tools.gpg
            if not gpg:
                raise ToolError("the extra keys are made with gpg")
            email = f"{name}@example.org"
            uid = f"{name.capitalize()} <{email}>"
            sec = self.dir / f"x-{name}.sec"
            cert = self.dir / f"x-{name}.cert"
            # Made in a home of its own, which no case reads, then imported
            # into the shared one while no other gpg runs (see tools.Gpg).
            maker = Gpg(gpg.exe, self.dir)
            try:
                maker.run(*opts, "--quick-gen-key", uid, algo, usage, expire, faked_time=faked)
                colons = maker.run("--with-colons", "--list-secret-keys", f"={uid}").out.decode()
                fpr = next(l.split(":")[9] for l in colons.splitlines() if l.startswith("fpr:"))
                for sub, sub_usage, sub_exp in subs:
                    maker.run(*opts, "--quick-add-key", fpr, sub, sub_usage, sub_exp,
                              faked_time=faked)
                colons = maker.run("--with-colons", "--list-secret-keys", fpr).out.decode()
                fprs = [l.split(":")[9] for l in colons.splitlines() if l.startswith("fpr:")]
                sec.write_bytes(maker.run(*opts, "--export-secret-keys", fpr).out)
                cert.write_bytes(maker.run(*opts, "--export", fpr).out)
            finally:
                maker.close()
            with gpg.writing():
                gpg.run(*opts, "--import", sec)
            version = 5 if len(fpr) == 64 else 4
            k = Key(name, fpr, version, "gpg", sec, cert, None, gpg_secret=True,
                    gpg_public=True, in_main="", email=email, fprs=fprs)
            # Kept apart from self.keys, which other cases iterate meanwhile.
            self.extras[name] = k
            return k

    def extra_pack(self, *names: str, public: bool = False) -> str:
        """A package of the named extra keys (secret, or with public=True
        their certificates only). PackRefused if gfpack-make refuses them."""
        keys = [self.extra(n) for n in names]
        pack = ("xpub-" if public else "x-") + "+".join(names)
        if pack not in self.gfp.packages:
            self.package(pack, [k.cert if public else k.sec for k in keys])
        return pack

    def build(self) -> None:
        t = self.tools
        if not t.gpg or not t.sq:
            raise ToolError("making the test keys needs both gpg and sq")
        self.log("== fixtures: keys from gpg and sq")
        ks = [
            # v6, RFC 9580: Ed25519 primary and signing subkey, X25519 encryption.
            self._sq_key("v6", "rfc9580"),
            self._sq_key("v6rsa", "rfc9580", "rsa3k"),
            self._sq_key("sqv4", "rfc4880"),
            self._gpg_key("ed", "ed25519", "cv25519"),
            self._gpg_key("rsa", "rsa3072", "rsa3072"),
            self._gpg_key("p256", "nistp256", "nistp256"),
            self._gpg_key("pw", "rsa2048", "rsa2048", passphrase=PASSPHRASE),
            # Certificate only in the package; sq holds its secret.
            self._sq_key("pubonly", "rfc4880", in_main="public"),
            self._sq_key("pubonly6", "rfc9580", in_main="public"),
            # In no package at all.
            self._gpg_key("outsider", "ed25519", "cv25519", in_main=""),
            self._sq_key("outsider6", "rfc9580", in_main=""),
        ]
        self.keys = {k.name: k for k in ks}

        self.log("== fixtures: key packages")
        main = [k.sec if k.in_main == "secret" else k.cert for k in ks if k.in_main]
        self.package("main", main)
        self.package("pub", [k.cert for k in ks if k.in_main])
        self.package("v6only", [self.keys["v6"].sec])
        self.package("pin", [self.keys["ed"].sec], pin=PIN)

        # GnuPG's demo keys, for its vendored vectors.
        g = VECTORS / "gnupg"
        demo = split_keys(read_key_material(g / "pubdemo.asc"))
        demo += split_keys(read_key_material(g / "samplekeys" / "ed25519-cv25519-sample-1.asc"))
        self.package("gnupg-demo", self._write_all("demo", demo))
        alpha = split_keys(read_key_material(g / "armor" / "alpha_seckey.asc"))
        self.package("gnupg-alpha", self._write_all("alpha", alpha))

        # RFC 9580 Appendix A keys.
        r = VECTORS / "rfc9580"
        self.package("rfc9580", self._write_all("rfc", [
            read_key_material(r / "a1-v4-ed25519legacy-cert.asc"),
            read_key_material(r / "a4-v6-secret.asc")]))
        self.package("rfc9580-locked", self._write_all("rfcl", [
            read_key_material(r / "a5-v6-secret-locked.asc")]))

    def _write_all(self, prefix: str, blobs) -> list:
        paths = []
        for i, b in enumerate(blobs):
            p = self.dir / f"{prefix}-{i}.bin"
            p.write_bytes(b)
            paths.append(p)
        return paths

    _package_lock = threading.Lock()

    def package(self, name: str, keys, pin: Optional[str] = None) -> pathlib.Path:
        """The package `name` of `keys`, made once: cases running in parallel
        that ask for the same package share it. It is written under another
        name and renamed into place, so a gfpipe that has a package mapped
        never sees its file change underneath it."""
        with self._package_lock:
            if name in self.gfp.packages:
                return self.gfp.packages[name][0]
            pack = self.dir / f"{name}.gfpack"
            keyf = self.dir / f"{name}.gfkey"
            tmp_pack = self.dir / f".{name}.gfpack.tmp"
            tmp_key = self.dir / f".{name}.gfkey.tmp"
            argv = self.gfpack_make + (["--pin", pin] if pin else []) + \
                [str(tmp_pack), str(tmp_key)] + [str(k) for k in keys]
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
            err = p.stderr.decode(errors="replace")
            # gfpack-make writes packages with gfpipe's own engine: a crash
            # there is a finding, a refusal an answer.
            if p.returncode < 0 or p.returncode >= 128 or "panicked" in err:
                raise Fail(f"gfpack-make crashed on {name} (exit {p.returncode}): {err[-400:]}")
            if p.returncode != 0:
                raise PackRefused(f"gfpack-make {name} failed: {err}")
            os.replace(tmp_pack, pack)
            os.replace(tmp_key, keyf)
            key = None if pin else keyf.read_text().strip()
            self.gfp.packages[name] = (pack, key)
            return pack

    def pack_blobs(self, name: str, blobs) -> str:
        """Package binary keys given as bytes (one transferable key each);
        returns the package name. PackRefused if gfpack-make refuses them."""
        if name not in self.gfp.packages:
            # Files of their own: two cases asking for the same package at
            # once must not rewrite each other's while gfpack-make reads them.
            import uuid
            safe = name.replace("/", "_")
            self.package(name, self._write_all(f"blob-{safe}-{uuid.uuid4().hex[:8]}", blobs))
        return name

    # --- lookups --------------------------------------------------------------

    def key(self, name: str) -> Key:
        return self.keys[name]

    def signers(self, *, gfpipe: bool = True) -> list:
        """Keys gfpipe can sign with (secret in the main package)."""
        return [k for k in self.keys.values() if k.in_main == "secret"]

    def pack_key(self, name: str) -> Optional[str]:
        return self.gfp.packages[name][1]

    def pack_path(self, name: str) -> pathlib.Path:
        return self.gfp.packages[name][0]
