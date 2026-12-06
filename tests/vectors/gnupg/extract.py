#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate the vendored GnuPG vectors from a GnuPG checkout.

    tests/vectors/gnupg/extract.py GNUPG_SOURCE_DIR

GnuPG keeps its crafted test messages as strings inside the Scheme test
scripts of tests/openpgp. This writes each one as NAME.asc beside this file
and copies the few fixture files the tests need. The vectors are GnuPG's,
under GPL-3.0-or-later; see README.md here.
"""

import pathlib
import re
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent

# Scheme files and the string definitions to take from each.
SCHEME = {
    "signed-messages.scm": None,  # every armored string
    "multisig.scm": None,
    "armor.scm": ["armored_key_8192", "nopad_armored_msg", "alpha_seckey"],
    "gpgv-forged-keyring.scm": ["msg_signed_asc"],
}

# Files copied as they are, from tests/openpgp.
FILES = [
    "pubdemo.asc",
    "secdemo.asc",
    "samplekeys/ed25519-cv25519-sample-1.asc",
    "samplemsgs/enc-sym-cfb-1.asc",
    "samplemsgs/enc-sym-cfb-2.asc",
    "samplemsgs/enc-sym-ocb-1.asc",
    "samplemsgs/enc-sym-ocb-2.asc",
    "samplemsgs/issue2419.asc",
    "bug537-test.data.asc",
    "forged-keyring.gpg",
]

RENAME = {"msg_signed_asc": "forged_keyring_msg"}

DEFINE = re.compile(r'\(define\s+([A-Za-z0-9_-]+)\s+"(.*?)"\)', re.S)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    src = pathlib.Path(sys.argv[1]) / "tests" / "openpgp"
    for scm, wanted in SCHEME.items():
        text = (src / scm).read_text()
        for name, body in DEFINE.findall(text):
            if "-----BEGIN PGP" not in body:
                continue
            if wanted is not None and name not in wanted:
                continue
            out = HERE / (RENAME.get(name, name.replace("-", "_")) + ".asc")
            out.write_text(body.strip("\n") + "\n")
            print(f"{scm}: {out.name}")
    for rel in FILES:
        shutil.copyfile(src / rel, HERE / pathlib.Path(rel).name)
        print(f"copied {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
