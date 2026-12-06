# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate this directory from a checkout of ProtonMail go-crypto.

    git clone https://github.com/ProtonMail/go-crypto <dir>
    python3 -I extract.py <dir>

Reads the upstream files only (JSON, Go string constants, test_data files);
nothing upstream is built or run. Writes the vector files next to this script
and MANIFEST.tsv from ROWS below. Not needed at test time.
"""

from __future__ import annotations

import binascii
import json
import pathlib
import re
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent

# Go string constants used, from openpgp/read_write_test_data.go and
# openpgp/keys_test_data.go: name -> output file (hex constants are written
# as binary .pgp, raw-string constants as they are).
CONSTS = {
    "testKeys1And2Hex": "read/testKeys1And2.pgp",
    "testKeys1And2PrivateHex": "read/testKeys1And2Private.pgp",
    "dsaTestKeyHex": "read/dsaTestKey.pgp",
    "dsaElGamalTestKeysHex": "read/dsaElGamalTestKeys.pgp",
    "p256TestKeyHex": "read/p256TestKey.pgp",
    "signedMessageHex": "read/signedMessage.pgp",
    "signedEncryptedMessageHex": "read/signedEncryptedMessage.pgp",
    "signedEncryptedMessage2Hex": "read/signedEncryptedMessage2.pgp",
    "recipientUnspecifiedHex": "read/recipientUnspecified.pgp",
    "symmetricallyEncryptedCompressedHex": "read/symmetricallyEncryptedCompressed.pgp",
    "detachedSignatureHex": "read/detachedSignature.sig",
    "detachedSignatureDSAHex": "read/detachedSignatureDSA.sig",
    "detachedSignatureP256Hex": "read/detachedSignatureP256.sig",
    "unknownHashFunctionHex": "read/unknownHashFunction.sig",
    "missingHashFunctionHex": "read/missingHashFunction.sig",
    "rsaSignatureBadMPIlength": "read/rsaSignatureBadMPIlength.sig",
    "campbellQuine": "read/campbellQuine.pgp",
    "keyWithExpiredCrossSig": "read/keyWithExpiredCrossSig.asc",
    "sigFromKeyWithExpiredCrossSig": "read/sigFromKeyWithExpiredCrossSig.asc",
    "criticalNotationSigner": "read/criticalNotationSigner.asc",
    "signedMessageWithCriticalNotation": "read/signedMessageWithCriticalNotation.asc",
    "keyV4forVerifyingSignedMessageV3": "read/keyV4forVerifyingSignedMessageV3.asc",
    "signedMessageV3": "read/signedMessageV3.asc",
    "v6PrivKey": "read/v6PrivKey.asc",
    "v6PrivKeyMsg": "read/v6PrivKeyMsg.asc",
    "keyv5Test": "read/keyv5Test.asc",
    "msgv5Test": "read/msgv5Test.asc",
    "signedInput": "read/signedInput.txt",
}
# Hex strings given inline in read_test.go (TestIssue11503, TestIssue11504).
INLINE_HEX = {
    "read/issue11503.pgp": "8c040402000aa430aa8228b9248b01fc899a91197130303030",
    "read/issue11504.pgp": "9303000130303030303030303030983002303030303030030000000130",
}
# The first raw-string literal in a read_test.go function.
FUNC_LITERALS = {
    "TestSymmetricDecryptionArgon2LessMemory": "read/argon2LessMemory.asc",
}
# The data TestDetachedSignatureExpiredCrossSig signs.
TEXT_FILES = {"read/helloWorld.txt": b"Hello World :)"}
# openpgp/test_data files copied as they are.
TEST_DATA = ["aead-ocb-asym-key.asc", "aead-ocb-asym-message.asc",
             "sym-corrupted-message-invalid-sig-header.asc",
             "sym-corrupted-message-long-length.asc", "sym-message-without-mdc.asc"]
# integration_tests/testdata/test_vectors.json entries used.
JSON_NAMES = ["rsa", "curve25519", "curve448rfc9580", "dsa", "p256", "p384", "p521",
              "secp256k1", "ed25519", "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1"]

E2E = "ref=go-crypto TestEndToEnd/DecryptPreparedMessage"
R = "ref=go-crypto openpgp/read_test.go "
ROWS = [
    # name, op, input, keys, passphrase, expect, output, flags
    ("json-rsa", "decrypt", "json/rsa.msg.asc", "json/rsa.key.asc", "hello world", "notgood", "-",
     E2E + ";note=signed by an RSA-1024 key: no good signature by policy"),
    ("json-curve25519", "decrypt", "json/curve25519.msg.asc", "json/curve25519.key.asc", "-",
     "good:8540710E6B39A887595D208E0CBDF9CB43824137", "file:json/curve25519.txt", E2E),
    ("json-curve448rfc9580", "decrypt", "json/curve448rfc9580.msg.asc", "json/curve448rfc9580.key.asc", "-",
     "good:1333FE50A09D3E5D83A7CB84CB5D6E0B48E4917C", "file:json/curve448rfc9580.txt", E2E),
    ("json-dsa", "decrypt", "json/dsa.msg.asc", "json/dsa.key.asc", "abcd", "notgood", "-",
     E2E + ";note=DSA signer and ElGamal recipient: no good signature by policy"),
    ("json-p256", "decrypt", "json/p256.msg.asc", "json/p256.key.asc", "-",
     "good:0AE7CB493B12CA9588BBD4032D2035200EFAB1F6", "file:json/p256.txt", E2E),
    ("json-p384", "decrypt", "json/p384.msg.asc", "json/p384.key.asc", "-", "notgood", "-",
     "ref=RFC 9580 5.2.3.2;note=P-384 ECDSA signature over SHA-256: the RFC requires a hash of at "
     "least 384 bits (go-crypto accepts it)"),
    ("json-p521", "decrypt", "json/p521.msg.asc", "json/p521.key.asc", "-", "notgood", "-",
     "ref=RFC 9580 5.2.3.2;note=P-521 ECDSA signature over SHA-256: the RFC requires a hash of at "
     "least 512 bits (go-crypto accepts it)"),
    ("json-secp256k1-key", "keys", "json/secp256k1.key.asc", "-", "-", "pack-refused", "-",
     E2E + ";note=secp256k1 keys are refused by policy"),
    ("json-ed25519", "decrypt", "json/ed25519.msg.asc", "json/ed25519.key.asc", "sun",
     "good:864B41AE5442D3DD1B34C2871ECDF026C0245830", "file:json/ed25519.txt", E2E),
    ("json-brainpoolp256r1", "decrypt", "json/brainpoolp256r1.msg.asc", "json/brainpoolp256r1.key.asc", "-",
     "notgood", "-", E2E + ";note=Brainpool ECDSA/ECDH are unsupported by policy"),
    ("json-brainpoolp384r1", "decrypt", "json/brainpoolp384r1.msg.asc", "json/brainpoolp384r1.key.asc", "-",
     "notgood", "-", E2E + ";note=Brainpool ECDSA/ECDH are unsupported by policy"),
    ("json-brainpoolp512r1", "decrypt", "json/brainpoolp512r1.msg.asc", "json/brainpoolp512r1.key.asc", "-",
     "notgood", "-", E2E + ";note=Brainpool ECDSA/ECDH are unsupported by policy"),

    ("signed-message-rsa1024", "verify", "read/signedMessage.pgp", "read/testKeys1And2.pgp", "-",
     "notgood", "-", R + "TestSignedMessage;note=RSA-1024 and SHA-1: not good by policy"),
    ("detached-rsa1024", "detached", "read/detachedSignature.sig+read/signedInput.txt",
     "read/testKeys1And2.pgp", "-", "notgood", "-",
     R + "TestDetachedSignature;note=RSA-1024 and SHA-1: not good by policy"),
    ("detached-dsa", "detached", "read/detachedSignatureDSA.sig+read/signedInput.txt",
     "read/dsaTestKey.pgp", "-", "notgood", "-", R + "TestDetachedSignatureDSA;note=DSA: not good by policy"),
    ("detached-p256", "detached", "read/detachedSignatureP256.sig+read/signedInput.txt",
     "read/p256TestKey.pgp", "-", "good:2E3287E4A4D31A3388409B13D44A2C495918513E", "-",
     R + "TestDetachedSignatureP256"),
    ("detached-unknown-hash", "detached", "read/unknownHashFunction.sig+read/signedInput.txt",
     "read/testKeys1And2.pgp", "-", "notgood", "-", R + "TestUnknownHashFunction"),
    ("detached-ripemd160", "detached", "read/missingHashFunction.sig+read/signedInput.txt",
     "read/testKeys1And2.pgp", "-", "notgood", "-", R + "TestMissingHashFunction"),
    ("detached-rsa-bad-mpi-length", "detached", "read/rsaSignatureBadMPIlength.sig+read/signedInput.txt",
     "read/testKeys1And2.pgp", "-", "notgood", "-", R + "TestRSASignatureBadMPILength"),
    ("campbell-quine", "verify", "read/campbellQuine.pgp", "-", "-", "refused", "-", R + "TestCampbellQuine"),
    ("signed-encrypted-rsa1024", "decrypt", "read/signedEncryptedMessage.pgp",
     "read/testKeys1And2Private.pgp", "passphrase", "notgood", "-",
     R + "TestSignedEncryptedMessage#0;note=RSA-1024 signer: not good by policy"),
    ("signed-encrypted-dsa-elgamal", "decrypt", "read/signedEncryptedMessage2.pgp",
     "read/dsaElGamalTestKeys.pgp", "passphrase", "notgood", "-",
     R + "TestSignedEncryptedMessage#1;note=DSA signer and ElGamal recipient: policy"),
    ("recipient-unspecified", "decrypt", "read/recipientUnspecified.pgp", "read/testKeys1And2Private.pgp",
     "passphrase", "decrypt", "text:Recipient unspecified\\n",
     R + "TestUnspecifiedRecipient;note=wildcard key ID (RFC 9580 5.1)"),
    ("symmetric-compressed", "decrypt", "read/symmetricallyEncryptedCompressed.pgp", "-", "password",
     "decrypt", "text:Symmetrically encrypted.\\r\\n", R + "TestSymmetricallyEncrypted"),
    ("issue11503", "decrypt", "read/issue11503.pgp", "-", "insecure", "notdecrypted", "-", R + "TestIssue11503"),
    ("issue11504", "decrypt", "read/issue11504.pgp", "-", "insecure", "notdecrypted", "-", R + "TestIssue11504"),
    ("expired-cross-sig", "detached", "read/sigFromKeyWithExpiredCrossSig.asc+read/helloWorld.txt",
     "read/keyWithExpiredCrossSig.asc", "-", "notgood", "-",
     R + "TestDetachedSignatureExpiredCrossSig;note=the subkey's back-signature had expired when it signed"),
    ("critical-notation", "verify", "read/signedMessageWithCriticalNotation.asc",
     "read/criticalNotationSigner.asc", "-", "notgood", "-",
     R + "TestSignatureUnknownNotation;note=unknown critical notation (RFC 9580 5.2.3.24), also RSA-1024"),
    ("v3-signature", "verify", "read/signedMessageV3.asc", "read/keyV4forVerifyingSignedMessageV3.asc", "-",
     "notgood", "-", R + "TestSignatureV3Message;note=go-crypto rejects v3 signatures, also RSA-1024"),
    ("v6-decrypt", "decrypt", "read/v6PrivKeyMsg.asc", "read/v6PrivKey.asc", "-", "decrypt",
     "text:Hello, world!", R + "TestReadV6Messages"),
    ("argon2-less-memory", "decrypt", "read/argon2LessMemory.asc", "-", "password", "decrypt",
     "text:Hello, world!", R + "TestSymmetricDecryptionArgon2LessMemory"),
    ("aead-ocb-openpgpjs", "decrypt", "test_data/aead-ocb-asym-message.asc", "test_data/aead-ocb-asym-key.asc",
     "-", "notdecrypted", "-",
     R + "TestAsymmestricAeadOcbOpenPGPjsCompressedMessage;note=AEAD packet (tag 20): refused by policy"),
    ("corrupted-invalid-sig-header", "decrypt", "test_data/sym-corrupted-message-invalid-sig-header.asc", "-",
     "password", "notdecrypted", "-", R + "TestCorruptedMessageInvalidSigHeader"),
    ("corrupted-long-length", "decrypt", "test_data/sym-corrupted-message-long-length.asc", "-",
     "password", "notdecrypted", "-", R + "TestCorruptedMessageWrongLength"),
    ("message-without-mdc", "decrypt", "test_data/sym-message-without-mdc.asc",
     "test_data/aead-ocb-asym-key.asc", "-", "notdecrypted", "-",
     R + "TestMessageWithoutMdc;note=SED (packet 9): RFC 9580 5.7"),
    ("v5-signed-message", "decrypt", "read/msgv5Test.asc", "read/keyv5Test.asc", "-", "notgood", "-",
     R + "TestReadV5Messages;note=signed by a v5 key, which is not in the package"),
]


def go_consts(path: pathlib.Path) -> dict:
    src = path.read_text(encoding="utf-8")
    out = {}
    for m in re.finditer(r'(?m)^(?:const|var)\s+([A-Za-z_]\w*)\s*(?:string\s*)?=\s*(`[^`]*`|"(?:[^"\\\n]|\\.)*")', src):
        name, val = m.group(1), m.group(2)
        out.setdefault(name, val[1:-1] if val[0] == "`" else json.loads(val))
    return out


def func_literal(path: pathlib.Path, func: str) -> str:
    src = path.read_text(encoding="utf-8")
    body = src[src.index(f"func {func}("):]
    return re.search(r"`([^`]*)`", body).group(1)


def write(rel: str, data) -> None:
    p = HERE / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def main(up: pathlib.Path) -> None:
    pgp = up / "openpgp"
    consts = {}
    for f in ("read_write_test_data.go", "keys_test_data.go"):
        consts.update(go_consts(pgp / f))
    for name, rel in CONSTS.items():
        v = consts[name]
        if rel.endswith((".pgp", ".sig")):
            write(rel, binascii.unhexlify(v))
        else:
            write(rel, v)
    for rel, hx in INLINE_HEX.items():
        write(rel, binascii.unhexlify(hx))
    for func, rel in FUNC_LITERALS.items():
        write(rel, func_literal(pgp / "read_test.go", func))
    for rel, data in TEXT_FILES.items():
        write(rel, data)
    for f in TEST_DATA:
        write("test_data/" + f, (pgp / "test_data" / f).read_bytes())
    vectors = {e["name"]: e for e in json.loads(
        (pgp / "integration_tests/testdata/test_vectors.json").read_text(encoding="utf-8"))}
    for n in JSON_NAMES:
        e = vectors[n]
        write(f"json/{n}.key.asc", e["privateKey"])
        if n != "secp256k1":
            write(f"json/{n}.msg.asc", e["encryptedSignedMessage"])
            write(f"json/{n}.txt", e["message"])
    shutil.copyfile(up / "LICENSE", HERE / "LICENSE")
    lines = ["name\top\tinput\tkeys\tpassphrase\texpect\toutput\tflags",
             "# Generated by extract.py from ProtonMail go-crypto; see README.md."]
    for row in ROWS:
        assert len(row) == 8 and all("\t" not in c for c in row), row
        lines.append("\t".join(row))
    (HERE / "MANIFEST.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]))
