# SPDX-License-Identifier: GPL-3.0-or-later
"""Vendor the OpenPGP interoperability test cases (google/openpgp-interop,
as rPGP carries them in tests/openpgp-interop) and write MANIFEST.tsv from
their JSON expectations.

    python3 -I extract.py RPGP_CHECKOUT

Copies testcases/{keys,messages}/* and LICENSE next to this script, then
rewrites MANIFEST.tsv. The camellia cases decrypt with rPGP's Bob, which
the manifest takes from tests/vectors/rpgp. Nothing here runs at test time.

Mapping (JSON "type"):
  import   -> op keys, expect pack-ok (every import case is a valid key).
  decrypt  -> op decrypt with keys decryptKey[,verifyKey] and the case's
              passphrase; output text:<textcontent>.
              Without verifyKey: expect decrypt.
              With verifyKey: expect good:<verify key fingerprint>, unless
              gfpipe's policy says the signature is not good (DSA, RSA
              under 2048 bits, Brainpool ECDSA, MD5/SHA-1/
              RIPEMD-160 data signature): then expect notgood.
The verify key's algorithm and size are read from its primary key packet.

Left out (written to the manifest as comments): cases with a key whose
primary is RSA Encrypt-Only or Sign-Only (algorithm 2 or 3). The vectors
runner fingerprints every key it packages (gfptest.craft.public_part), and
that does not know those algorithm IDs.
The data signature's hash is inside the encrypted message, so it comes from
SIG_HASH below (read with gpg --list-packets after decryption).
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent
BOB_UPSTREAM = "../../../draft-bre-openpgp-samples-00/bob.sec.asc"
BOB_LOCAL = "../rpgp/bob.sec.asc"

# Hash algorithm of each signed message's data signature (RFC 9580 9.5 IDs).
SIG_HASH = {
    "e2e-001": 8, "e2e-002": 8,
    "gnupg-v1-001": 8, "gnupg-v1-003": 8,
    "gnupg-v2-1-5-001": 10, "gnupg-v2-1-5-002": 10, "gnupg-v2-1-5-003": 10,
    "openkeychain-001": 8,
}
WEAK_HASHES = {1: "MD5", 2: "SHA-1", 3: "RIPEMD-160"}
BRAINPOOL = (bytes.fromhex("2B2403030208010107"), bytes.fromhex("2B240303020801010B"),
             bytes.fromhex("2B240303020801010D"))

# The quick tier: one case per producer and feature; the rest run in full.
QUICK = {"camellia256-001", "e2e-001", "gnupg-v1-002", "gnupg-v1-4-11-001",
         "gnupg-v2-1-5-003", "openkeychain-001", "openpgp-001", "pgp-10-0-007",
         "gnupg-v1-004", "uid-003"}


def dearmor(text: bytes) -> bytes:
    lines = text.decode("ascii").splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("-----BEGIN PGP"))
    i = start + 1
    while lines[i].strip():  # armor headers
        i += 1
    body = []
    for l in lines[i + 1:]:
        if l.startswith("-----END") or l.startswith("="):
            break
        body.append(l.strip())
    return base64.b64decode("".join(body))


def packets(data: bytes):
    i = 0
    while i < len(data):
        ctb = data[i]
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
                raise ValueError("partial lengths in a key")
        else:
            tag = (ctb >> 2) & 0x0F
            lt = ctb & 3
            size = {0: 1, 1: 2, 2: 4}[lt]
            n, h = int.from_bytes(data[i + 1:i + 1 + size], "big"), 1 + size
        yield tag, data[i + h:i + h + n]
        i += h + n


def mpi_len(b: bytes, at: int) -> int:
    return 2 + (int.from_bytes(b[at:at + 2], "big") + 7) // 8


def primary_info(path: pathlib.Path) -> dict:
    """Algorithm, size and v4 fingerprint of the file's primary key."""
    tag, body = next(packets(dearmor(path.read_bytes())))
    assert tag in (5, 6) and body[0] == 4, f"{path}: not a v4 key"
    algo = body[5]
    at = 6
    info = {"algo": algo, "bits": 0, "oid": b""}
    if algo in (1, 2, 3):  # RSA n, e
        info["bits"] = int.from_bytes(body[at:at + 2], "big")
        at += mpi_len(body, at)
        at += mpi_len(body, at)
    elif algo == 17:  # DSA p, q, g, y
        info["bits"] = int.from_bytes(body[at:at + 2], "big")
        for _ in range(4):
            at += mpi_len(body, at)
    elif algo in (16, 20):  # ElGamal p, g, y
        for _ in range(3):
            at += mpi_len(body, at)
    elif algo in (18, 19, 22):  # OID, point (ECDH: KDF too)
        info["oid"] = body[at + 1:at + 1 + body[at]]
        at += 1 + body[at]
        at += mpi_len(body, at)
        if algo == 18:
            at += 1 + body[at]
    else:
        raise ValueError(f"{path}: algorithm {algo}")
    pub = body[:at]
    info["fpr"] = hashlib.sha1(b"\x99" + len(pub).to_bytes(2, "big") + pub).hexdigest().upper()
    return info


def runner_cannot(paths) -> str:
    """Why the vectors runner cannot package these key files, or ''."""
    for p in paths:
        algo = primary_info(p)["algo"]
        if algo in (2, 3):
            return f"{p.name}: primary is RSA algorithm {algo}, which the runner cannot fingerprint"
    return ""


def signature_policy(base: str, key: dict):
    """None if gfpipe's policy lets the signature be good, else the reason."""
    if key["algo"] == 17:
        return "DSA signature (gfpipe policy, RFC 9580 12.5)"
    if key["algo"] in (1, 3) and key["bits"] < 2048:
        return f"RSA-{key['bits']} signature (gfpipe policy, RFC 9580 12.4)"
    if key["algo"] == 19 and key["oid"] in BRAINPOOL:
        return "Brainpool ECDSA, which rPGP cannot verify (gfpipe policy)"
    h = SIG_HASH.get(base)
    if h in WEAK_HASHES:
        return f"{WEAK_HASHES[h]} data signature (gfpipe policy)"
    return None


def esc(s: str) -> str:
    out = s.encode("unicode_escape").decode("ascii")
    assert "\t" not in out
    return out


def main(argv) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    src = pathlib.Path(argv[1]) / "tests" / "openpgp-interop"
    tc = src / "testcases"
    for sub in ("keys", "messages"):
        (HERE / sub).mkdir(exist_ok=True)
        for f in sorted((tc / sub).iterdir()):
            shutil.copyfile(f, HERE / sub / f.name)
    shutil.copyfile(src / "LICENSE", HERE / "LICENSE")

    rows, skipped = [], []
    for j in sorted((tc / "keys").glob("*.json")):
        d = json.loads(j.read_text())
        assert d["type"] == "import"
        base = j.stem
        flags = [] if base in QUICK else ["full"]
        if "comment" in d:
            flags.append("note=" + d["comment"].replace(";", ","))
        why = runner_cannot([HERE / "keys" / f"{base}.asc"])
        if why:
            skipped.append(f"key-{base}-import: {why}")
            continue
        rows.append([f"key-{base}-import", "keys", f"keys/{base}.asc", "-", "-", "pack-ok", "-",
                     ";".join(flags) or "-"])
    for j in sorted((tc / "messages").glob("*.json")):
        d = json.loads(j.read_text())
        assert d["type"] == "decrypt"
        base = j.stem
        dk = d["decryptKey"]
        dk = BOB_LOCAL if dk == BOB_UPSTREAM else f"messages/{dk}"
        keys = [dk]
        pw = d.get("passphrase") or "-"
        out = "text:" + esc(d["textcontent"]) if "textcontent" in d else "-"
        flags = [] if base in QUICK else ["full"]
        why = runner_cannot([(HERE / "messages" / d["decryptKey"]) if dk != BOB_LOCAL else HERE / dk]
                            + ([HERE / "messages" / d["verifyKey"]] if "verifyKey" in d else []))
        if why:
            skipped.append(f"msg-{base}: {why}")
            continue
        if "verifyKey" in d:
            vk = HERE / "messages" / d["verifyKey"]
            keys.append(f"messages/{d['verifyKey']}")
            info = primary_info(vk)
            why = signature_policy(base, info)
            if why:
                name, expect, out = f"msg-{base}-signature-not-good", "notgood", "-"
                flags.append("note=decrypts per the suite, " + why)
            else:
                name, expect = f"msg-{base}-decrypt-verify", "good:" + info["fpr"]
        else:
            name, expect = f"msg-{base}-decrypt", "decrypt"
        rows.append([name, "decrypt", f"messages/{base}.asc", ",".join(keys), pw, expect, out,
                     ";".join(flags) or "-"])

    with open(HERE / "MANIFEST.tsv", "w", encoding="utf-8") as fh:
        fh.write("name\top\tinput\tkeys\tpassphrase\texpect\toutput\tflags\n")
        fh.write("# Generated by extract.py from the suite's JSON files: do not edit by hand.\n")
        for r in rows:
            fh.write("\t".join(r) + "\n")
        for s in skipped:
            fh.write(f"# left out: {s}\n")
    print(f"{len(rows)} rows, {len(skipped)} left out")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
