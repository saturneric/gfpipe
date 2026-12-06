# SPDX-License-Identifier: GPL-3.0-or-later
"""Regenerate this directory from a checkout of ProtonMail gopenpgp.

    git clone https://github.com/ProtonMail/gopenpgp <dir>
    python3 -I extract.py <dir>

Reads the upstream files only (crypto/testdata, mime/testdata and the
raw-string literals of crypto/interop_test.go); nothing upstream is built or
run. Writes the vector files next to this script and MANIFEST.tsv from ROWS
below. Not needed at test time.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import sys

HERE = pathlib.Path(__file__).resolve().parent

# Upstream files copied as they are: local path -> upstream path.
COPY = {
    "testdata/keyring_privateKey": "crypto/testdata/keyring_privateKey",
    "testdata/keyring_publicKey": "crypto/testdata/keyring_publicKey",
    "testdata/message_signed": "crypto/testdata/message_signed",
    "testdata/message_sha256_signed": "crypto/testdata/message_sha256_signed",
    "testdata/message_sha1_signed": "crypto/testdata/message_sha1_signed",
    "testdata/message_mixedPasswordPublic": "crypto/testdata/message_mixedPasswordPublic",
    "testdata/message_mixedPasswordPublicExpected": "crypto/testdata/message_mixedPasswordPublicExpected",
    "testdata/issue11_privatekey": "crypto/testdata/issue11_privatekey",
    "testdata/issue11_publickey": "crypto/testdata/issue11_publickey",
    "testdata/issue11_message": "crypto/testdata/issue11_message",
    "testdata/message_badmdc": "crypto/testdata/message_badmdc",
    "testdata/sed_key": "crypto/testdata/sed_key",
    "testdata/sed_message": "crypto/testdata/sed_message",
    "testdata/gpg2.3-aead-test-key.asc": "crypto/testdata/gpg2.3-aead-test-key.asc",
    "testdata/gpg2.3-aead-pgp-message.pgp": "crypto/testdata/gpg2.3-aead-pgp-message.pgp",
    "testdata/signature/critical_context_detached_sig": "crypto/testdata/signature/critical_context_detached_sig",
    "testdata/signature/non_critical_context_detached_sig":
        "crypto/testdata/signature/non_critical_context_detached_sig",
    "testdata/signature/no_context_detached_sig": "crypto/testdata/signature/no_context_detached_sig",
    "testdata/signature/double_critical_context_detached_sig":
        "crypto/testdata/signature/double_critical_context_detached_sig",
    "testdata/signature/detachedSigSignedTwice": "crypto/testdata/signature/detachedSigSignedTwice",
    "testdata/signature/publicKey1": "crypto/testdata/signature/publicKey1",
    "testdata/signature/publicKey2": "crypto/testdata/signature/publicKey2",
    "mime/decryption-key.asc": "mime/testdata/mime/decryption-key.asc",
    "mime/verification-key.asc": "mime/testdata/mime/verification-key.asc",
    "mime/scenario_00.asc": "mime/testdata/mime/scenario_00.asc",
    "mime/scenario_10.asc": "mime/testdata/mime/scenario_10.asc",
    "mime/scenario_20.asc": "mime/testdata/mime/scenario_20.asc",
}
# Raw-string literals of crypto/interop_test.go: local path -> (test, variable).
INTEROP = {
    "interop/unknown_packets.key.asc": ("TestDetachedSignaturesWithUnknownPackets", "ricarda_key_armor"),
    "interop/unknown_packets.sig.asc": ("TestDetachedSignaturesWithUnknownPackets", "sig"),
    "interop/bob.sec.asc": ("TestSignedAndEncryptedMessages", "bob_key_armor"),
    "interop/signed_encrypted.asc": ("TestSignedAndEncryptedMessages", "msg"),
    "interop/low_rsa_bits.key.asc": ("TestDetachedSignaturesLowRSABits", "ricarda_key_armor"),
    "interop/low_rsa_bits.sig.asc": ("TestDetachedSignaturesLowRSABits", "sig"),
    "interop/android.key.asc": ("TestDetachedSignaturesAndroid", "ricarda_key_armor"),
    "interop/android.sig.asc": ("TestDetachedSignaturesAndroid", "sig"),
}
# The message TestDetachedSignaturesAndroid verifies: its literal, put
# through internal.TrimEachLine (trailing " \t\r" off each line), then with
# line ends made CRLF, as the verifier's Utf8() mode does before hashing.
ANDROID_MESSAGE = ("This is a test\nWith trailing spaces:    \n  With leading spaces\nWith trailing tabs:\t\t\n"
                   "\tWith leading tabs\nWith trailing carriage returns:\r\n\rWith leading carriage returns\n"
                   "\t \r With a mix \t\r\n")


def android_signed_text() -> bytes:
    lines = [line.rstrip(" \t\r") for line in ANDROID_MESSAGE.split("\n")]
    return "\r\n".join(lines).encode()


GENERATED = {
    # testMessage (crypto/base_test.go), signed by the signature/*context* files
    "data/hello_world_bang.txt": b"Hello world!",
    # signed by signature/detachedSigSignedTwice
    "data/hello_world.txt": b"hello world",
    # the message of TestDetachedSignaturesWithUnknownPackets and ...LowRSABits
    "data/hello_world_smiley.txt": b"Hello World :)",
    "interop/android.txt": android_signed_text(),
}

M = "ref=gopenpgp crypto/message_test.go "
S = "ref=gopenpgp crypto/signature_test.go "
I = "ref=gopenpgp crypto/interop_test.go "
MIME = "ref=gopenpgp mime/mime_test.go "
UPK = "6E8BA229B0CCCAF6962F97953EB6259EDF21DF24"  # keyring_publicKey
ROWS = [
    ("sha256-signed", "decrypt", "testdata/message_sha256_signed", "testdata/keyring_privateKey", "apple",
     f"good:{UPK}", "file:expected/message_plaintext", M + "TestSHA256SignedMessageDecryption"),
    ("sha1-signed", "decrypt", "testdata/message_sha1_signed", "testdata/keyring_privateKey", "apple",
     "notgood", "-", M + "TestSHA1SignedMessageDecryption;note=SHA-1 data signature"),
    ("signed-unknown-signer", "decrypt", "testdata/message_signed", "testdata/keyring_privateKey", "apple",
     "nokey", "-",
     M + "TestSignedMessageDecryption;note=decrypts, but its EdDSA signer F55603A8654AD169 is not in the testdata"),
    ("mixed-password-public", "decrypt", "testdata/message_mixedPasswordPublic", "-", "pinata", "nokey", "-",
     M + "TestTextMixedMessageDecryptionWithPassword;note=decrypts with the password, but its signer "
     "90CC13C5F9F61FB9 is not in the testdata"),
    ("issue11", "decrypt", "testdata/issue11_message", "testdata/issue11_privatekey,testdata/issue11_publickey",
     "1234", "good:2D8C0CD469FAE38AC3D05D47643B3595E6EE4FDF", "text:message from sender", M + "TestIssue11"),
    ("bad-mdc", "decrypt", "testdata/message_badmdc", "testdata/sed_key", "-", "notdecrypted", "-",
     "ref=gopenpgp crypto/sessionkey_test.go TestMDCFailDecryption;note=upstream decrypts with the session "
     "key, here with the key its PKESK names"),
    ("sed-message", "decrypt", "testdata/sed_message", "testdata/sed_key", "-", "notdecrypted", "-",
     "ref=RFC 9580 5.7;note=SED (packet 9), gopenpgp testdata"),
    ("gpg23-aead", "decrypt", "testdata/gpg2.3-aead-pgp-message.pgp", "testdata/gpg2.3-aead-test-key.asc",
     "test", "notdecrypted", "-",
     "ref=gopenpgp crypto/encrypt_decrypt_test.go TestAEADDecryptionStream;note=AEAD packet (tag 20): "
     "refused by policy"),
    ("critical-context", "detached",
     "testdata/signature/critical_context_detached_sig+data/hello_world_bang.txt", "testdata/keyring_publicKey",
     "-", "notgood", "-", S + "Test_VerifyWithUnknownCriticalContext;note=unknown critical notation"),
    ("non-critical-context", "detached",
     "testdata/signature/non_critical_context_detached_sig+data/hello_world_bang.txt",
     "testdata/keyring_publicKey", "-", f"good:{UPK}", "-", S + "Test_VerifyWithUnKnownNonCriticalContext"),
    ("no-context", "detached", "testdata/signature/no_context_detached_sig+data/hello_world_bang.txt",
     "testdata/keyring_publicKey", "-", f"good:{UPK}", "-", S + "Test_VerifyWithMissingNonRequiredContext"),
    ("double-critical-context", "detached",
     "testdata/signature/double_critical_context_detached_sig+data/hello_world_bang.txt",
     "testdata/keyring_publicKey", "-", "notgood", "-", S + "Test_VerifyWithDoubleContext"),
    ("signed-twice", "detached", "testdata/signature/detachedSigSignedTwice+data/hello_world.txt",
     "testdata/signature/publicKey1,testdata/signature/publicKey2", "-",
     "good:E8A5269B512A83504BFF14C1C90B672FE1186DE9+4AC33DCE8E62451A35008B86861C25F76185B935", "-",
     S + "Test_KeyRing_GetVerifiedSignatureWithTwoKeysTimestampSuccess"),
    ("interop-unknown-issuer", "detached", "interop/unknown_packets.sig.asc+data/hello_world_smiley.txt",
     "interop/unknown_packets.key.asc", "-", "onegood:2ADE0F8AA0596BC94E50D2AD916253AB652EF195", "-",
     I + "TestDetachedSignaturesWithUnknownPackets;note=two signatures, the other by a key not given"),
    ("interop-signed-encrypted", "decrypt", "interop/signed_encrypted.asc", "interop/bob.sec.asc", "-",
     "onegood:D1A66E1A23B182C9980F788CFBFCC82A015E7330", "-",
     I + "TestSignedAndEncryptedMessages;note=signed by Bob and by 415B7EBA2CF72587, a key not given"),
    ("interop-low-rsa-bits", "detached", "interop/low_rsa_bits.sig.asc+data/hello_world_smiley.txt",
     "interop/low_rsa_bits.key.asc", "-", "notgood", "-",
     I + "TestDetachedSignaturesLowRSABits;note=subkey bound by a 512-bit RSA primary key"),
    ("interop-android", "detached", "interop/android.sig.asc+interop/android.txt", "interop/android.key.asc",
     "-", "good:20CF363B58EC99E722E53EC411C31E8E5E07F4D0", "-", I + "TestDetachedSignaturesAndroid"),
    ("mime-signed", "decrypt", "mime/scenario_00.asc", "mime/decryption-key.asc,mime/verification-key.asc",
     "test_passphrase", "good:6AE9378296174996B81B7170D2D0FCD05407521F", "-",
     MIME + "TestMessageVerificationOkOk;note=outer OpenPGP layer only"),
    ("mime-unsigned", "decrypt", "mime/scenario_10.asc", "mime/decryption-key.asc,mime/verification-key.asc",
     "test_passphrase", "decrypt", "-", MIME + "TestMessageVerificationNotSignedOk;note=outer layer unsigned"),
    ("mime-unknown-signer", "decrypt", "mime/scenario_20.asc",
     "mime/decryption-key.asc,mime/verification-key.asc", "test_passphrase", "nokey", "-",
     MIME + "TestMessageVerificationNoVerifierOk;note=outer layer signed by a key not given"),
]


def go_literals(path: pathlib.Path) -> dict:
    src = path.read_text(encoding="utf-8")
    parts = re.split(r"(?m)^func (\w+)", src)
    out = {}
    for i in range(1, len(parts), 2):
        for m in re.finditer(r"(\w+)\s*:?=\s*`([^`]*)`", parts[i + 1]):
            out.setdefault((parts[i], m.group(1)), m.group(2))
    return out


def write(rel: str, data) -> None:
    p = HERE / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def main(up: pathlib.Path) -> None:
    for rel, src in COPY.items():
        write(rel, (up / src).read_bytes())
    lits = go_literals(up / "crypto/interop_test.go")
    for rel, key in INTEROP.items():
        write(rel, lits[key])
    for rel, data in GENERATED.items():
        write(rel, data)
    # readTestFile("message_plaintext", true): trailing newlines trimmed
    write("expected/message_plaintext", (up / "crypto/testdata/message_plaintext").read_bytes().rstrip(b"\n"))
    shutil.copyfile(up / "LICENSE", HERE / "LICENSE")
    lines = ["name\top\tinput\tkeys\tpassphrase\texpect\toutput\tflags",
             "# Generated by extract.py from ProtonMail gopenpgp; see README.md."]
    for row in ROWS:
        assert len(row) == 8 and all("\t" not in c for c in row), row
        assert ";" not in row[7].replace(";note=", "").replace(";full", ""), row
        lines.append("\t".join(row))
    (HERE / "MANIFEST.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(pathlib.Path(sys.argv[1]))
