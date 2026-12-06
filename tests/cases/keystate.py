# SPDX-License-Identifier: GPL-3.0-or-later
"""Keys whose state limits what they may do: expired, revoked, restricted
by key flags, bound without a back-signature, self-signed with SHA-1.

gfpipe's own rules, asserted as intended: a signature by an expired key
made while it was valid is EXPKEYSIG and exit 0; a signature whose own
expiry passed is EXPSIG and exit 1; a revoked key's signature is REVKEYSIG
and exit 1, except that a soft revocation (superseded, retired) leaves
signatures made before it valid (RFC 9580 5.2.3.31). gfpipe neither signs
with nor encrypts to a key that is expired, revoked or lacks the flag.
"""

from __future__ import annotations

import os

from gfptest import craft, pgp
from gfptest.core import Skip, add_case, case, check
from gfptest.fixtures import PackRefused
from gfptest.proc import expect_good, expect_not_good

from . import common as C
from gfptest.tools import ToolError

DATA = b"key state under test\n"


def _extra(ctx, name):
    ctx.need("gpg")
    try:
        return ctx.fx.extra(name), ctx.fx.extra_pack(name)
    except ToolError as e:
        raise Skip(f"cannot make {name}: {str(e)[-200:]}")


def _gpg_sig_at(ctx, k, when, *extra):
    d = ctx.gpg.run(*extra, "-u", k.fpr, "-b", input=DATA, faked_time=when, check=False)
    if d.rc != 0 or not d.out:
        raise Skip(f"gpg cannot sign with {k.name} at {when}: {d.text()[-200:]}")
    return d.out


def _refused_signer(ctx, k, pack, what):
    r = ctx.gfp.run("-b", "-u", k.fpr, input=DATA, pack=pack)
    check(r.rc == 2 and not r.out and r.has("INV_SGNR"), f"{what}: gfpipe signs; {r.describe()}")


def _refused_recipient(ctx, k, pack, what, code=None):
    r = ctx.gfp.run("-e", "-r", k.fpr, input=DATA, pack=pack)
    check(r.rc == 2 and not r.out, f"{what}: gfpipe encrypts; {r.describe()}")
    inv = r.fields("INV_RECP")
    check(inv, f"{what}: no INV_RECP; {r.describe()}")
    if code is not None:
        check(inv[0][0] == code, f"{what}: INV_RECP reason {inv[0][0]}, gpg gives {code}; {r.status('INV_RECP')}")


# --- expiry ---------------------------------------------------------------------

@case("keystate/expired/old-signature-is-expkeysig", needs=("gpg",), ref="gnupg doc/DETAILS EXPKEYSIG")
def _(ctx):
    k, pack = _extra(ctx, "expired")
    r = C.gfp_verify(ctx, _gpg_sig_at(ctx, k, "20200101T060000!"), DATA, pack=pack)
    check(r.rc == 0 and r.has("EXPKEYSIG") and not r.has("GOODSIG") and r.has("VALIDSIG"),
          f"a signature made while the key was valid; {r.describe()}")


@case("keystate/expired/not-a-signer-or-recipient", needs=("gpg",), ref="gnupg doc/DETAILS INV_RECP")
def _(ctx):
    k, pack = _extra(ctx, "expired")
    _refused_signer(ctx, k, pack, "expired key")
    _refused_recipient(ctx, k, pack, "expired key")


@case("keystate/subkey-expired/old-signature", needs=("gpg",))
def _(ctx):
    k, pack = _extra(ctx, "subexp")
    r = C.gfp_verify(ctx, _gpg_sig_at(ctx, k, "20200101T060000!"), DATA, pack=pack)
    check(r.rc == 0 and (r.has("EXPKEYSIG") or r.has("GOODSIG")) and r.has("VALIDSIG"),
          f"a signature made while the subkey was valid; {r.describe()}")
    v = r.fields("VALIDSIG")[0]
    check(v[0] != k.fpr and v[9] == k.fpr, f"VALIDSIG should name the subkey, then the primary: {v}")


@case("keystate/subkey-expired/not-a-signer-or-recipient", needs=("gpg",))
def _(ctx):
    k, pack = _extra(ctx, "subexp")
    _refused_signer(ctx, k, pack, "only subkeys expired")
    _refused_recipient(ctx, k, pack, "only subkeys expired")


@case("keystate/signature-expiry", needs=("gpg",), ref="gnupg doc/DETAILS EXPSIG; GpgFrontend: exit 1")
def _(ctx):
    k, pack = _extra(ctx, "old2020")
    expired = _gpg_sig_at(ctx, k, "20210101T000000!", "--default-sig-expire", "1d")
    r = C.gfp_verify(ctx, expired, DATA, pack=pack)
    check(r.rc == 1 and r.has("EXPSIG") and not r.has("GOODSIG"),
          f"a signature that expired in 2021; {r.describe()}")
    lasting = _gpg_sig_at(ctx, k, "20210101T000000!", "--default-sig-expire", "20y")
    expect_good(C.gfp_verify(ctx, lasting, DATA, pack=pack), "a 2021 signature valid for 20 years")


@case("keystate/future-signature", needs=("openssl",), ref="RFC 9580 5.2.3.11; rPGP clock skew")
def _(ctx):
    import time
    rp = C.rsa_parts(ctx)
    now = int(time.time())
    for skew, good in ((60, True), (3600 * 24, False)):
        body = craft.build_sig_v4(rp.primary, 0, DATA, created=now + skew)
        r = C.gfp_verify(ctx, pgp.encode(pgp.SIG, body), DATA)
        if good:
            check(r.rc == 0 or r.has("GOODSIG"), f"+{skew}s should be tolerated; {r.describe()}")
        else:
            expect_not_good(r, f"signature {skew}s in the future")


# --- SHA-1 self-signatures ---------------------------------------------------------

@case("keystate/sha1-self-signature-2022", needs=("gpg",), ref="GpgFrontend key.rs SHA-1 cut-off 2023-02-01")
def _(ctx):
    k, pack = _extra(ctx, "sha1-2022")
    sig = C.gpg_sign(ctx, k, DATA, "detach", extra=["--digest-algo", "SHA512"])
    expect_good(C.gfp_verify(ctx, sig, DATA, pack=pack), "key self-signed with SHA-1 in 2022")
    r = ctx.gfp.run("-e", "-r", k.fpr, input=DATA, pack=pack)
    check(r.rc == 0, f"encrypting to it; {r.describe()}")


@case("keystate/sha1-self-signature-2024", needs=("gpg",), security=True,
      ref="GpgFrontend key.rs SHA-1 cut-off 2023-02-01; gpg.fail sha1")
def _(ctx):
    k, pack = _extra(ctx, "sha1-2024")
    sig = C.gpg_sign(ctx, k, DATA, "detach", extra=["--digest-algo", "SHA512"])
    r = C.gfp_verify(ctx, sig, DATA, pack=pack)
    expect_not_good(r, "key self-signed with SHA-1 in 2024")
    _refused_recipient(ctx, k, pack, "key self-signed with SHA-1 in 2024")


# --- key flags ---------------------------------------------------------------------

@case("keystate/flags/encryption-subkey-signature", needs=("openssl",), security=True,
      ref="RFC 9580 5.2.3.29")
def _(ctx):
    """A data signature by a subkey flagged for encryption only."""
    rp = C.rsa_parts(ctx)
    body = craft.build_sig_v4(rp.subkeys[0], 0, DATA)
    expect_not_good(C.gfp_verify(ctx, pgp.encode(pgp.SIG, body), DATA), "encryption subkey signs")


@case("keystate/flags/certification-only-primary", needs=("openssl",), security=True,
      ref="RFC 9580 5.2.3.29")
def _(ctx):
    rp = C.rsa_parts(ctx)
    uid = b"Cert Only <certonly-rsa@example.org>"
    hashed = (craft.creation_sp(craft._now()) + craft.issuer_sps(rp.primary.pub)
              + craft.key_flags_sp(0x01))
    sig = craft.build_sig_v4(rp.primary, 0x13, craft.cert_signed(rp.primary.pub, uid=uid), hashed=hashed)
    cert = rp.cert_packets()
    at = next(i for i, p in enumerate(cert) if p.tag == pgp.PUBSUB)
    blob = pgp.serialize([cert[0], pgp.Packet(pgp.UID, uid), pgp.Packet(pgp.SIG, sig)] + cert[at:])
    pack = ctx.fx.pack_blobs("cert-only-rsa", [blob])
    data_sig = pgp.encode(pgp.SIG, craft.build_sig_v4(rp.primary, 0, DATA))
    expect_not_good(C.gfp_verify(ctx, data_sig, DATA, pack=pack), "certification-only primary signs")


@case("keystate/flags/certonly-key-signs-with-subkey", needs=("gpg",))
def _(ctx):
    k, pack = _extra(ctx, "certonly")
    r = ctx.gfp.run("-b", "-u", k.fpr, input=DATA, pack=pack)
    check(r.rc == 0, f"gfpipe cannot sign with the signing subkey; {r.describe()}")
    v = C.gfp_verify(ctx, r.out, DATA, pack=pack)
    expect_good(v)
    f = v.fields("VALIDSIG")[0]
    check(f[0] != k.fpr and f[0] in k.fprs and f[9] == k.fpr, f"VALIDSIG {f}")
    check(C.gpg_good(C.gpg_verify(ctx, r.out, DATA), k.fpr), "gpg rejects it")


@case("keystate/flags/sign-only-key-not-a-recipient", needs=("gpg",), ref="gnupg doc/DETAILS INV_RECP")
def _(ctx):
    k, pack = _extra(ctx, "rsasign")
    _refused_recipient(ctx, k, pack, "sign-only key")
    r = ctx.gfp.run("-b", "-u", k.fpr, input=DATA, pack=pack)
    check(r.rc == 0, r.describe())


# --- back-signatures -------------------------------------------------------------------

def _rebound(ctx, mode):
    rp = C.rsa_parts(ctx)
    sub = rp.subkeys[0]
    if mode == "dropped":
        back = b""
    elif mode == "corrupted":
        b = bytearray(craft.make_backsig(sub, rp.primary.pub))
        b[-1] ^= 1
        back = bytes(b)
    elif mode == "made-by-primary":
        back = craft.build_sig_v4(rp.primary, 0x19, craft.cert_signed(rp.primary.pub, subkey=sub.pub))
    elif mode == "for-another-primary":
        other = craft.parse_pubkey(next(p.body for p in pgp.parse(ctx.fx.key("pw").cert.read_bytes())
                                        if p.tag == pgp.PUBKEY))
        back = craft.make_backsig(sub, other)
    elif mode == "wrong-type":
        back = craft.build_sig_v4(sub, 0x18, craft.cert_signed(rp.primary.pub, subkey=sub.pub))
    else:
        raise ValueError(mode)
    cert = rp.cert_packets()
    at = next(i for i, p in enumerate(cert) if p.tag == pgp.PUBSUB)
    binding = craft.make_subkey_binding(rp.primary, sub.pub, 0x02, backsig=back)
    try:
        pack = ctx.fx.pack_blobs(f"backsig-{mode}",
                                 [pgp.serialize(cert[:at + 1] + [pgp.Packet(pgp.SIG, binding)])])
    except PackRefused as e:
        ctx.note(f"gfpack-make refused the certificate: {str(e)[-160:]}")
        return
    sig = pgp.encode(pgp.SIG, craft.build_sig_v4(sub, 0, DATA))
    expect_not_good(C.gfp_verify(ctx, sig, DATA, pack=pack), f"signing subkey, back-signature {mode}")


for _m in ("dropped", "corrupted", "made-by-primary", "for-another-primary", "wrong-type"):
    # gfpack-make refuses a binding whose embedded signature has the wrong
    # type: refusing is right, and no fake can be told apart from it.
    add_case(f"keystate/backsig/{_m}", lambda ctx, m=_m: _rebound(ctx, m), needs=("openssl",),
             security=_m != "wrong-type", ref="RFC 9580 5.2.1 0x19; CVE-2013-4402 class")


# --- revocation -------------------------------------------------------------------------

HARD = ("compromised", "unspecified")


class _SqKey:
    """A key made by sq in 2020, with signatures from 2021 and 2023, and
    the certificate as it is before and after a revocation in 2022."""

    def __init__(self, ctx, profile, target, reason):
        sq = self.sq = ctx.tools.sq
        tag = f"{profile}-{target}-{reason}"
        d = self.dir = ctx.fx.dir / f"sqrev-{tag}"
        d.mkdir()
        self.key = d / "k.asc"
        sq.run("--time", "2020-01-01T00:00:00Z", "key", "generate", "--own-key", "--name", "Rev",
               "--email", "rev@example.org", "--without-password", "--profile", profile,
               "--expiration", "never", "--output", self.key, "--rev-cert", d / "k.rev")
        lines = [ln.strip() for ln in sq.run("inspect", self.key).out.decode().splitlines()]
        self.fpr = next(ln.split(":", 1)[1].strip() for ln in lines if ln.startswith("Fingerprint:"))
        self.sign_sub, cur = None, None
        for ln in lines:
            if ln.startswith("Subkey:"):
                cur = ln.split(":", 1)[1].strip()
            if ln.startswith("Key flags:") and "signing" in ln and cur:
                self.sign_sub = cur
        data = d / "data"
        data.write_bytes(DATA)
        self.sigs = {}
        for year in ("2021", "2023"):
            out = d / f"s{year}.sig"
            sq.run("--time", f"{year}-01-01T00:00:00Z", "sign", "--signer-file", self.key,
                   "--signature-file", out, data)
            self.sigs[year] = out.read_bytes()
        cert = pgp.dearmor(sq.run("key", "delete", "--cert-file", self.key, "--output", "-").out)
        self.plain = ctx.fx.pack_blobs(f"rev-none-{tag}", [cert])
        self.pack = None
        if target == "subkey" and not self.sign_sub:
            return
        self.pack = ctx.fx.pack_blobs(f"rev-{tag}", [self._revoked(cert, target, reason)])

    def _revoked(self, cert: bytes, target, reason) -> bytes:
        out = self.dir / "revoked.asc"
        when = ("--time", "2022-01-01T00:00:00Z")
        if target == "primary":
            self.sq.run(*when, "key", "revoke", "--cert-file", self.key, "--reason", reason,
                        "--message", "test", "--output", out)
            rev = [p for p in pgp.parse(pgp.dearmor(out.read_bytes())) if p.tag == pgp.SIG]
            pk = pgp.parse(cert)
            return pgp.serialize(pk[:1] + rev + pk[1:])
        self.sq.run(*when, "key", "subkey", "revoke", "--cert-file", self.key, "--key", self.sign_sub,
                    "--reason", reason, "--message", "test", "--output", out)
        # sq writes only the primary key, the subkey and the revocation: put
        # the revocation into the certificate after the subkey's binding.
        stub = pgp.parse(pgp.dearmor(out.read_bytes()))
        sub = next(p for p in stub if p.tag == pgp.PUBSUB)
        rev = [p for p in stub if p.tag == pgp.SIG]
        pk = pgp.parse(cert)
        at = next(i for i, p in enumerate(pk) if p.tag == pgp.PUBSUB and p.body == sub.body) + 1
        while at < len(pk) and pk[at].tag == pgp.SIG:
            at += 1
        return pgp.serialize(pk[:at] + rev + pk[at:])


_SQKEYS: dict = {}
_SQKEYS_LOCK = __import__("threading").Lock()


def _sqkey(ctx, profile, target, reason) -> _SqKey:
    ctx.need("sq")
    with _SQKEYS_LOCK:
        key = (id(ctx.fx), profile, target, reason)
        if key not in _SQKEYS:
            _SQKEYS[key] = _SqKey(ctx, profile, target, reason)
        k = _SQKEYS[key]
    if k.pack is None:
        raise Skip("sq made no signing subkey")
    for year in ("2021", "2023"):
        expect_good(C.gfp_verify(ctx, k.sigs[year], DATA, pack=k.plain), f"control: {year} signature")
    return k


def _rev_after_not_good(ctx, profile, target, reason):
    k = _sqkey(ctx, profile, target, reason)
    r = C.gfp_verify(ctx, k.sigs["2023"], DATA, pack=k.pack)
    check(r.rc == 1 and not r.has("GOODSIG") and not r.has("EXPKEYSIG"),
          f"{target} revoked ({reason}) in 2022, signature from 2023; {r.describe()}")


def _rev_reported(ctx, profile, target, reason):
    """Reported as revoked, as gpg does (REVKEYSIG, which may come with
    VALIDSIG): a BADSIG would claim the data was changed."""
    k = _sqkey(ctx, profile, target, reason)
    r = C.gfp_verify(ctx, k.sigs["2023"], DATA, pack=k.pack)
    check(r.has("REVKEYSIG") and not r.has("BADSIG"), f"want REVKEYSIG, not BADSIG; {r.describe()}")


def _rev_before(ctx, profile, target, reason):
    k = _sqkey(ctx, profile, target, reason)
    r = C.gfp_verify(ctx, k.sigs["2021"], DATA, pack=k.pack)
    if reason in HARD:
        check(r.rc == 1 and not r.has("GOODSIG") and not r.has("EXPKEYSIG"),
              f"{target} revoked ({reason}): even a 2021 signature is not good; {r.describe()}")
    else:
        check(r.rc == 0 and r.has("VALIDSIG") and not r.has("REVKEYSIG") and not r.has("BADSIG"),
              f"{target} {reason} in 2022: a 2021 signature stays valid; {r.describe()}")


def _rev_recipient(ctx, profile, target, reason):
    k = _sqkey(ctx, profile, target, reason)
    r = ctx.gfp.run("-e", "-r", k.fpr, input=DATA, pack=k.pack)
    check(r.rc == 2 and not r.out, f"gfpipe encrypts to a revoked key; {r.describe()}")
    check(r.has("INV_RECP"), f"no INV_RECP for a revoked key (gpg writes INV_RECP 0); {r.describe()}")


REASONS = ("compromised", "unspecified", "superseded", "retired")
for _p, _pn in (("rfc4880", "v4"), ("rfc9580", "v6")):
    for _t in ("primary", "subkey"):
        for _r in REASONS:
            tier = "quick" if _pn == "v4" and _r in ("compromised", "retired") else "full"
            row = f"keystate/revoked/{_pn}-{_t}-{_r}"
            hard = _r in HARD
            add_case(f"{row}/after-not-good", lambda ctx, p=_p, t=_t, r=_r: _rev_after_not_good(ctx, p, t, r),
                     needs=("sq",), security=True, tier=tier, ref="RFC 9580 5.2.3.31")
            add_case(f"{row}/reported-revoked", lambda ctx, p=_p, t=_t, r=_r: _rev_reported(ctx, p, t, r),
                     needs=("sq",), tier=tier, ref="gnupg doc/DETAILS REVKEYSIG")
            add_case(f"{row}/{'before-not-good' if hard else 'before-still-valid'}",
                     lambda ctx, p=_p, t=_t, r=_r: _rev_before(ctx, p, t, r),
                     needs=("sq",), security=hard, tier=tier, ref="RFC 9580 5.2.3.31")
            if _t == "primary":
                add_case(f"{row}/not-a-recipient", lambda ctx, p=_p, t=_t, r=_r: _rev_recipient(ctx, p, t, r),
                         needs=("sq",), tier=tier, ref="gnupg doc/DETAILS INV_RECP")


@case("keystate/revoked/third-party-revoker-ignored", needs=("openssl",),
      ref="RFC 9580 5.2.3.23 (designated revoker); gpg.fail")
def _(ctx):
    """A key revocation signed by another key that was never designated as
    revoker: ignored."""
    rp = C.rsa_parts(ctx)
    victim = ctx.fx.key("ed")
    vic_pub = craft.parse_pubkey(next(p.body for p in pgp.parse(victim.cert.read_bytes())
                                      if p.tag == pgp.PUBKEY))
    rev = craft.build_sig_v4(rp.primary, 0x20, vic_pub.prefix())
    cert = pgp.parse(victim.cert.read_bytes())
    blob = pgp.serialize(cert[:1] + [pgp.Packet(pgp.SIG, rev)] + cert[1:])
    try:
        pack = ctx.fx.pack_blobs("third-party-rev", [blob, rp.key.cert.read_bytes()])
    except PackRefused:
        return
    sig = C.gfp_signed(ctx, victim, DATA, "detach")
    expect_good(C.gfp_verify(ctx, sig, DATA, pack=pack), "a stranger's revocation")


# --- several signers ---------------------------------------------------------------------

@case("keystate/multiple-signers", needs=("gpg",))
def _(ctx):
    """One message signed by a known key and an unknown one: the good one
    is reported, and the exit is 2 as gpg's is when one signature cannot be
    checked."""
    a, b = ctx.fx.key("ed"), ctx.fx.key("outsider")
    C.need_gpg_key(ctx, a, secret=True)
    C.need_gpg_key(ctx, b, secret=True)
    d = ctx.gpg.run("-u", a.fpr, "-u", b.fpr, "-s", input=DATA)
    r = C.gfp_verify(ctx, d.out)
    check(r.out == DATA or not r.out, r.describe())
    check(len(r.status("NEWSIG")) == 2, f"want two NEWSIG; {r.describe()}")
    check(len(r.status("GOODSIG")) == 1 and r.has("NO_PUBKEY"), r.describe())
    check(r.rc == 2, f"gpg exits 2 when a signature cannot be checked; {r.describe()}")
