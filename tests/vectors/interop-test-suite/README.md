# OpenPGP interoperability test suite vectors

Static vectors from Sequoia's OpenPGP interoperability test suite, run as
`vectors/interop-test-suite/<name>` cases (see `tests/gfptest/vectors.py`
for the manifest format).

- Suite: <https://gitlab.com/sequoia-pgp/openpgp-interoperability-test-suite>,
  commit `beeab2d0aadde97af9efb0981696b03fac7b428e` (2026-11-17).
- Results: <https://tests.sequoia-pgp.org/results.json>, which redirects to
  <https://sequoia-pgp.gitlab.io/openpgp-interoperability-test-suite/results.json>.
  The copy used was fetched on 2026-12-06: `"commit": "beeab2d"`,
  `"timestamp": "2026-11-28T11:35:45.031087045Z"`, 194445803 bytes, sha256
  `6147c71a0d60896ba73ca77798f2390a5ed9f8f859f9d2afb2983354042ca3b0`. It is
  not vendored: it is 194 MB.
- Licence: the suite is GPL-3.0-only (its `Cargo.toml` says `GPL-3.0`).
  `LICENSE.txt` is its licence text, copied from the checkout. The vectors
  under `vectors/` and `data/` come from it. `extract.py` is ours.

## Regenerating

    git clone https://gitlab.com/sequoia-pgp/openpgp-interoperability-test-suite suite
    git -C suite checkout beeab2d0aadde97af9efb0981696b03fac7b428e
    curl -L -o results.json https://tests.sequoia-pgp.org/results.json
    python3 -I tests/vectors/interop-test-suite/extract.py results.json suite

`extract.py` uses only the standard library and runs nothing it reads. It
replaces `MANIFEST.tsv`, `vectors/` and `data/`, and copies `LICENSE.txt`.
Given the same results.json and checkout, it writes the same files. Without
the checkout, the rows that need the suite's `data/` files are left out. A
results.json from another suite run gives different rows, because the suite
makes new artifacts on every run.

## What is kept

results.json holds, for each of the suite's 279 tests, one result row per
artifact. That artifact was made either by an implementation under test or by
the suite itself. Only the suite's own artifacts are used (rows with
`producer_imp: null`: 1487 rows in 121 tests). A row is kept when:

- its consumer expectation is `Success` or `Failure`. `Any`,
  `WarningOrFailure`, `SoftFailure`, `CheckSuccess` and `SuccessOrSoftFailure`
  are left out;
- its consumer step is one gfpipe has:
  - `sop decrypt KEY...`: `decrypt`, with the key packaged;
  - `sop decrypt --with-password PW`: `decrypt` with that passphrase;
  - `sop decrypt --with-key-password PW KEY`: `decrypt` with the locked key
    and its passphrase;
  - `sop decrypt --verify-with CERT KEY`: `decrypt` with both packaged. The
    case checks the decryption only;
  - `sop verify SIG CERT...` with the data on stdin: `detached`;
  - `sop inline-verify CERT...`: `verify`.
  
  A trailing `cat $verifications-out` step is ignored. Any other multi-step
  consumer is left out;
- every artifact it needs is embedded in results.json, or is a file in the
  suite's `data/`.

Each command is parsed as the suite prints it: `echo -ne "..."` literals,
`<(echo -ne "...")` operands, and `$producer-artifact-N` /
`$additional-artifact-N` placeholders, which are resolved from results.json.

This gives 598 rows from 85 tests. 95 run in the quick tier: the first row by
name of each test, plus a second for tests with more than 10 rows. The other
503 are `full`. Every row has `ref=interop: <test> / <artifact>`.

Files: embedded artifacts are stored by content as `vectors/<first 16 hex
digits of sha256>.{asc,pgp,txt,bin}`. Suite files keep their `data/` path,
except that `+` and `,` in a name become `_`, since the manifest uses those
characters as separators. The directory holds about 1.9 MB, so no artifact was
dropped for size (the budget in `extract.py` is 5 MB).

## Mapping

- Success: `decrypt` for a decryption, `good` for a detached or inline
  verification
- Failure: `notdecrypted` for a decryption, `notgood` for a verification
- Failure on malformed input: `refused` for both

"Malformed" means the expectation comment says "Malformed message" or "An
unknown critical packet MUST be rejected", or the test is "Packet boundaries"
or "Tests support for partial body encoding".

Successful decryptions check the output when at least two implementations
passed the row and all of them produced the same plaintext. The check is
`text:` for printable ASCII, otherwise `sha256:`.

Other mappings:

- `onegood:FPR`: a `Success` signature row where exactly one of several
  known-version signatures is by a given certificate. sop verify succeeds on
  any one good signature, but gpg's convention fails the run when a signature
  cannot be checked.
- `pack-refused` (op `keys`) replaces a `Failure` row when the key file itself
  is what RFC 9580 has rejected:
  - a v6 secret key with S2K usage 255 or a legacy usage (RFC 9580 3.7.2.1);
  - a key file holding an unknown critical packet (RFC 9580 4.3).
  
  Refusing to package such a key is the failure the suite expects.

gfpipe's own policy changes a row only where the suite's expectation
contradicts it. Each such row carries a `note=`. The checks run on the
artifacts with a small packet parser in `extract.py`:

- keys that gfpack-make refuses (an ECDH subkey over secp256k1):
  `pack-refused`. No row has one;
- DSA, MD5/SHA-1/RIPEMD-160 data signatures, v5 keys or signatures, RSA
  signing keys under 2048 bits, SHA-1 self-signatures after 2023-02-01:
  `notgood`. No `Success` row has one;
- a signing key revoked for a reason other than superseded or retired:
  `revkeysig`. RFC 9580 5.2.3.31 keeps only those two soft. This changes one
  row, "Key revocation test" uid retired t1-t2, whose key revocation carries
  reason 32. Soft revocations keep the suite's expectation;
- a v4 signature with a v6 Issuer Fingerprint: `notgood` (RFC 9580 5.2.3.35
  makes it malformed). Two "Detached signature with Subpackets" rows;
- a key expired after the signature was made: `expkeysig`. An expired
  signature: `expsig`;
- SED, OCB encrypted data (tag 20), v5 keys: `notdecrypted`. More than 16
  nested compression layers: `refused`. No row needs these.

Where the suite's `Success` rests on a reading RFC 9580 does not require,
the row expects what the standard allows (and gpg does) instead; these are
listed in `OVERRIDES` in `extract.py`. There is one: "Temporary validity"
Cert C, sig t3-now. The suite lets a newer self-signature lift a soft
revocation; RFC 9580 does not, so the row expects `revkeysig`.

Two files of the suite's `data/` are not vendored here, because
`../sequoia` already has them byte for byte: `data/messages/shattered-1.pdf`
and `shattered-2.pdf`. The rows use `../sequoia/messages/` instead (`SHARED`
in `extract.py`).

## Left out

Of the 1487 static rows, 889 are left out:

- 544: expectation `Any`
- 173: `sop encrypt`: gfpipe making the artifact (certificate selection, key
  flags, ECDH parameters, perturbed certificates, ...)
- 53: `sop sign`: likewise, on the signing side
- 50: expectation `WarningOrFailure` (RSA key sizes)
- 43, 5, 5: expectations `SoftFailure`, `CheckSuccess`, `SuccessOrSoftFailure`
  (production-side checks)
- 8: the key artifact was too large to be embedded in results.json
- 6: time-dependent (see below)
- 2: persistent symmetric keys (PSK, an IETF draft): gfpipe has no equivalent

Time-dependent rows: the suite makes these artifacts relative to the time of
the run. A row is left out when any signature or key time in it, such as a
creation time, signature expiry or key expiry, lies after results.json's
timestamp, because its verdict changes once the clock passes that time. These
are three "future creation time" signatures, which are already in the past
now, and three "Signed messages" rows whose certificate expires on 2029-11-24.

Not taken at all are the 4931 rows whose artifacts were made by an
implementation under test (round trips), which include all of the 158 tests
without static artifacts. These cover key generation, extract-cert,
armor/dearmor, encrypt/sign round trips, and SOP-only verbs and options:
session keys, `--not-before`/`--not-after`, profiles, and PSK.
