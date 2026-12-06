#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate the vendored GnuPG vectors from a GnuPG checkout.

    tests/vectors/gnupg/extract.py GNUPG_SOURCE_DIR

Copies GnuPG test files from tests/openpgp to the same path here, writes
the armored strings of some Scheme test scripts as SCRIPT/NAME.asc (the
script's name without .scm), and builds the few derived key files of
derived/ (see README.md). Building derived/ needs gpg on PATH. The files
are GnuPG's, under GPL-3.0-or-later.
"""

import base64
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent

# Copied as they are, from tests/openpgp, to the same relative path.
FILES = [
    "pubdemo.asc", "forged-keyring.gpg",
    "samplemsgs/enc-sym-cfb-1.asc", "samplemsgs/enc-sym-cfb-2.asc",
    "samplemsgs/enc-sym-ocb-1.asc", "samplemsgs/enc-sym-ocb-2.asc",
    "samplemsgs/issue2419.asc",
    "plain-1.asc", "plain-2.asc", "plain-3.asc", "plain-large.asc", "plain-1-pgp.asc",
    "secring.asc", "secdemo.asc", "bug537-test.data.asc", "bug894-test.asc", "bug1223-good.asc",
    "key-selection/0.asc", "key-selection/1.asc", "key-selection/2.asc",
    "key-selection/3.asc", "key-selection/4.asc",
    "samplekeys/ecc-sample-1-pub.asc", "samplekeys/ecc-sample-1-sec.asc",
    "samplekeys/ecc-sample-2-pub.asc", "samplekeys/ecc-sample-3-pub.asc",
    "samplekeys/rsa-rsa-sample-1.asc", "samplekeys/ed25519-cv25519-sample-1.asc",
    "samplekeys/ed25519-cv25519-sample-2.asc",
    "samplekeys/dda252ebb8ebe1af-1.asc", "samplekeys/dda252ebb8ebe1af-2.asc",
    "samplekeys/silent-running.asc", "samplekeys/whats-new-in-2.1.asc",
    "samplekeys/issue2346.gpg", "samplekeys/no-creation-time.gpg",
    "samplekeys/E657FB607BB4F21C90BB6651BC067AF28BC90111.asc",
    "samplekeys/authenticate-only.pub.asc", "samplekeys/authenticate-only.sec.asc",
    "samplekeys/rsa-primary-auth-only.pub.asc", "samplekeys/rsa-primary-auth-only.sec.asc",
    "samplekeys/eddsa-sample-1-pub.asc", "samplekeys/eddsa-sample-1-sec.asc",
    "samplekeys/e2e-p256-1-clr.asc", "samplekeys/e2e-p256-1-prt.asc",
    "samplekeys/v5-sample-1-pub.asc", "samplekeys/v5-sample-1-sec.asc",
    "samplemsgs/revoke-2D727CC768697734.asc", "samplemsgs/signed-data-1.txt",
]
for _n in ("clearsig-1-key-1", "clearsig-2-keys-1", "clearsig-2-keys-2"):
    FILES.append(f"samplemsgs/{_n}.asc")
for _n in ("signed-1-key-1", "signed-1-key-2", "signed-2-keys-1", "signed-2-keys-2",
           "enc-1-key-1", "enc-1-key-2", "enc-2-keys-1", "enc-2-keys-2",
           "encsig-2-keys-1", "encsig-2-keys-2", "encsig-2-keys-3", "encsig-2-keys-4",
           "encsig-2-2-keys-3", "encsig-2-2-keys-4"):
    FILES += [f"samplemsgs/{_n}.asc", f"samplemsgs/{_n}.gpg"]
for _n in ("sig-1-key-1", "sig-1-key-2", "sig-2-keys-1", "sig-2-keys-2"):
    FILES += [f"samplemsgs/{_n}.asc", f"samplemsgs/{_n}.sig"]
FILES += [f"samplemsgs/{n}.gpg" for n in
          ("signedz0-1-key-1", "signedz0-1-key-2", "signedz0-2-keys-1", "signedz0-2-keys-2")]
FILES += [f"samplemsgs/{n}.asc" for n in
          ("enc-2-keys-hh-1", "enc-2-keys-hr-1", "enc-2-keys-rh-1", "encz0-1-key-1", "encz0-1-key-2")]

# Scheme strings: script -> names, or None for every armored one.
SCHEME = {
    "signed-messages.scm": None,
    "multisig.scm": None,
    "armor.scm": ["armored_key_8192", "nopad_armored_msg", "alpha_seckey"],
    "gpgv-forged-keyring.scm": ["msg_signed_asc"],
    "ecc.scm": None,
    "issue5120.scm": None,
}

DEFINE = re.compile(r'\(define\s+([A-Za-z0-9_-]+)\s+"(.*?)"\)', re.S)

# Agent-format secret keys in tests/openpgp/privkeys, by keygrip.
PRIVKEYS = {
    "rsa-rsa-sample-1": ("samplekeys/rsa-rsa-sample-1.asc",
                         ["C6A6390E9388CDBAD71EAEA698233FE5E04F001E",
                          "D69102E0F5AC6B6DB8E4D16DA8E18CF46D88CAE3"]),
    "ed25519-cv25519-sample-1": ("samplekeys/ed25519-cv25519-sample-1.asc",
                                 ["1E28F20E41B54C2D1234D896096495FF57E08D18",
                                  "EB33B687EB8581AB64D04852A54453E85F3DF62D"]),
}


# --- OpenPGP packets, just enough to splice keyblocks ------------------------

def dearmor(text: bytes) -> bytes:
    """The binary of the first armored block (any BEGIN PGP label)."""
    lines = text.split(b"\n")
    start = next(i for i, l in enumerate(lines) if l.startswith(b"-----BEGIN PGP"))
    i = start + 1
    while lines[i].strip():  # armor headers
        i += 1
    body = []
    for l in lines[i + 1:]:
        l = l.strip()
        if l.startswith(b"-----END") or l.startswith(b"="):
            break
        body.append(l)
    return base64.b64decode(b"".join(body))


def packets(data: bytes) -> list:
    """[(tag, raw packet bytes)] of non-partial packets."""
    out, i = [], 0
    while i < len(data):
        start, ctb = i, data[i]
        if ctb & 0x40:  # new format
            tag = ctb & 0x3F
            o = data[i + 1]
            if o < 192:
                n, h = o, 2
            elif o < 224:
                n, h = ((o - 192) << 8) + data[i + 2] + 192, 3
            elif o == 255:
                n, h = int.from_bytes(data[i + 2:i + 6], "big"), 6
            else:
                raise ValueError("partial length in a keyblock")
        else:
            tag = (ctb >> 2) & 0x0F
            lt = ctb & 3
            h = 1 + (1, 2, 4)[lt]
            n = int.from_bytes(data[i + 1:i + h], "big")
        i = start + h + n
        out.append((tag, data[start:i]))
    return out


SIG, SECKEY, PUBKEY, SECSUB, UID, TRUST, PUBSUB = 2, 5, 6, 7, 13, 12, 14


def body(raw: bytes) -> bytes:
    ctb = raw[0]
    if ctb & 0x40:
        o = raw[1]
        return raw[2:] if o < 192 else raw[3:] if o < 224 else raw[6:]
    return raw[1 + (1, 2, 4)[ctb & 3]:]


def components(pkts: list) -> list:
    """[(packet, [signatures])] for each key, user ID or subkey packet."""
    out = []
    for tag, raw in pkts:
        if tag == TRUST:
            continue
        if tag == SIG and out:
            out[-1][1].append(raw)
        else:
            out.append(((tag, raw), []))
    return out


def merge_sigs(secret: bytes, public: bytes) -> bytes:
    """A secret keyblock with the signatures of its public keyblock added,
    as gpg's import merges a secret and a public keyring: user IDs are
    matched by content, subkeys by their public key material."""
    pub_sigs = {}
    for (tag, raw), sigs in components(packets(public)):
        b = body(raw)
        pub_sigs[(tag, b[:6] if tag in (PUBKEY, PUBSUB) else b)] = sigs
    out = b""
    for (tag, raw), sigs in components(packets(secret)):
        b = body(raw)
        if tag in (SECKEY, SECSUB):
            key = (PUBKEY if tag == SECKEY else PUBSUB, b[:6])
        else:
            key = (tag, b)
        extra = [s for s in pub_sigs.get(key, []) if s not in sigs]
        out += raw + b"".join(sigs + extra)
    return out


def armor(data: bytes, label: str, comment: str) -> bytes:
    crc = 0xB704CE
    for byte in data:
        crc ^= byte << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    b64 = base64.b64encode(data).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    crc_b64 = base64.b64encode((crc & 0xFFFFFF).to_bytes(3, "big")).decode()
    return (f"-----BEGIN PGP {label}-----\nComment: {comment}\n\n" + "\n".join(lines)
            + f"\n={crc_b64}\n-----END PGP {label}-----\n").encode()


def read_block(path: pathlib.Path) -> bytes:
    data = path.read_bytes()
    return dearmor(data) if b"-----BEGIN PGP" in data else data


# --- derived files --------------------------------------------------------------

def derive(src: pathlib.Path) -> None:
    d = HERE / "derived"
    d.mkdir(exist_ok=True)
    # ecc.scm: PGP made the secret keys of samples 2 and 3 without any
    # self-signature; gpg merges them with the public keys' signatures.
    for n in (2, 3):
        sec = read_block(src / f"samplekeys/ecc-sample-{n}-sec.asc")
        pub = read_block(src / f"samplekeys/ecc-sample-{n}-pub.asc")
        out = d / f"ecc-sample-{n}-sec-merged.asc"
        out.write_bytes(armor(merge_sigs(sec, pub), "PRIVATE KEY BLOCK",
                              f"samplekeys/ecc-sample-{n}-sec.asc + signatures of -pub.asc"))
        print(f"derived {out.name}")
    # ecc.scm's msg_opaque_signed_256 ends in a four-dash armor tail, which
    # gpg tolerates; this copy has the tail RFC 9580 6.2 gives.
    msg = (HERE / "ecc" / "msg_opaque_signed_256.asc").read_bytes()
    assert msg.endswith(b"\n-----END PGP MESSAGE----\n")
    out = d / "msg_opaque_signed_256-tail-fixed.asc"
    out.write_bytes(msg[:-1] + b"-\n")
    print(f"derived {out.name}")
    # decrypt-dsa.scm: PGP 5's secret ring holds no signatures; its public
    # ring (armored binary keyring with trust packets) does.
    sec = read_block(src / "secring.skr.asc")
    pub = read_block(src / "pubring.pkr.asc")
    out = d / "pgp5-sec-merged.asc"
    out.write_bytes(armor(merge_sigs(sec, pub), "PRIVATE KEY BLOCK",
                          "secring.skr.asc + signatures of pubring.pkr.asc"))
    print(f"derived {out.name}")
    # import-revocation-certificate.scm: Alpha's secret key from secdemo.asc
    # with the revocation certificate applied, as gpg --import stores it.
    # Alpha is the first key of secdemo.asc.
    alpha = []
    for (tag, raw), sigs in components(packets(read_block(src / "secdemo.asc"))):
        if tag == SECKEY and alpha:
            break
        alpha.append(((tag, raw), sigs))
    rev = read_block(src / "samplemsgs/revoke-2D727CC768697734.asc")
    (tag, raw), sigs = alpha[0]
    block = raw + rev + b"".join(sigs)
    for (tag, raw), sigs in alpha[1:]:
        block += raw + b"".join(sigs)
    out = d / "alpha-sec-revoked.asc"
    out.write_bytes(armor(block, "PRIVATE KEY BLOCK",
                          "secdemo.asc (Alpha) + samplemsgs/revoke-2D727CC768697734.asc"))
    print(f"derived {out.name}")
    # The sample keys' secret parts exist only as gpg-agent key files.
    for name, (pubfile, grips) in PRIVKEYS.items():
        with tempfile.TemporaryDirectory() as home:
            h = pathlib.Path(home)
            (h / "private-keys-v1.d").mkdir(mode=0o700)
            for g in grips:
                (h / "private-keys-v1.d" / f"{g}.key").write_bytes(
                    dearmor((src / "privkeys" / f"{g}.asc").read_bytes()))
            gpg = ["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback",
                   "--passphrase", ""]
            subprocess.run(gpg + ["--import", str(src / pubfile)], check=True,
                           capture_output=True)
            exp = subprocess.run(gpg + ["--armor", "--export-secret-keys"], check=True,
                                 capture_output=True).stdout
            subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)
        out = d / f"{name}-sec.asc"
        out.write_bytes(exp)
        print(f"derived {out.name}")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    src = pathlib.Path(sys.argv[1]) / "tests" / "openpgp"
    for rel in FILES:
        dst = HERE / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src / rel, dst)
        print(f"copied {rel}")
    for scm, wanted in SCHEME.items():
        sub = scm.removesuffix(".scm")
        (HERE / sub).mkdir(exist_ok=True)
        for name, text in DEFINE.findall((src / scm).read_text()):
            if "-----BEGIN PGP" not in text or (wanted is not None and name not in wanted):
                continue
            out = HERE / sub / f"{name}.asc"
            out.write_text(text.strip("\n") + "\n")
            print(f"{scm}: {sub}/{out.name}")
    derive(src)
    return 0


if __name__ == "__main__":
    sys.exit(main())
