# Sequoia PGP test vectors

Copied, unchanged, from two Sequoia PGP repositories:

- <https://gitlab.com/sequoia-pgp/sequoia>, commit
  `d4cbf04143b5c693a90d177f3ea64877be3353a5` (2026-12-04): `messages/` and
  `keys/` here
- <https://gitlab.com/sequoia-pgp/sequoia-sqv>, commit
  `afe153057963bd4e9273a032ac289114d68ddce1` (2026-12-04): `sqv/` here

## Licence

Both repositories are licensed under the GNU Library General Public License,
version 2 or (at your option) any later version (`LGPL-2.0-or-later`, as
`openpgp/Cargo.toml` and sqv's `Cargo.toml` state). Neither data directory
carries a licence of its own. The licence texts are copied as `LICENSE.txt`
(from Sequoia's top level) and `sqv/LICENSE.txt` (from sqv's top level). The
SHAttered PDFs (`messages/shattered-*.pdf`) are the published collision of
<https://shattered.io>, as Sequoia ships them; `../rnp` and
`../interop-test-suite` use these copies too.

## File map

- `messages/*` (except the three directories below), from sequoia
  `openpgp/tests/data/messages/*`
- `messages/encrypted/*`, from sequoia
  `openpgp/tests/data/messages/encrypted/*` (11 key/message pairs, plus the
  secp256k1 key without its message, since that key is only packaged)
- `messages/s2k/*`, from sequoia
  `openpgp/tests/data/messages/s2k/{simple,salted,iterated.min,iterated.max}{,.esk}.pgp`
- `messages/seip/*`, from sequoia `openpgp/tests/data/messages/seip/msg-*.pgp`
  and `foo.pgp`
- `keys/*`, from sequoia `openpgp/tests/data/keys/*`
- `sqv/*`, from sqv `tests/data/*`
- `local/empty`, not upstream: an empty file, the empty data Sequoia's
  `issue_682` test verifies against

## How the expectations were chosen

Each row of `MANIFEST.tsv` names the upstream test it follows in its `ref=`
flag. The expectation is what that test asserts, adjusted only where RFC 9580
or gfpipe's policy says otherwise (noted in the row's `note=`):

- **Password-encrypted messages** (`pw-*`, `seip-*`): `openpgp/src/parse.rs`
  `DECRYPT_TESTS` decrypts each one to `a-cypherpunks-manifesto.txt` or to the
  short text given there. The signed `seip-*` messages are signed by
  `messages/seip/foo.pgp` (expired 2020, signature from 2018). Camellia and
  Twofish are registered but optional in RFC 9580 9.3 (only AES-128 is a
  MUST). GnuPG decrypts both.
- **S2K** (`s2k-*`): `openpgp/src/packet/skesk/v4.rs` decrypts every Simple,
  Salted and Iterated variant, with and without an encrypted session key, to
  `Hello World :)`. RFC 9580 3.7.2 forbids *generating* Simple S2K, not
  reading it. The `mode-*` files of `messages/s2k/` are bare SKESK packets
  without data and are not vendored.
- **Public-key encryption per algorithm** (`enc-*`):
  `openpgp/src/parse/stream.rs` `decryptor()` decrypts each
  `messages/encrypted/<algo>.msg.pgp` with its `.sec.pgp` to `Hello World!\n`
  (the unclamped Curve25519 one to `дружба`). Decryption is expected for
  ElGamal and Brainpool ECDH too. RFC 9580 12.6 forbids encrypting to ElGamal
  keys but allows decrypting with them, and Brainpool is optional (9.2).
  gfpipe's policy only stops *encrypting* to ElGamal; Brainpool P-512, which
  rPGP lacks, is an expected failure. gfpack-make refuses the
  secp256k1 key, whose encryption subkey is ECDH over secp256k1
  (`pack-refused`). The `enc-to-testy*` rows follow
  `openpgp/src/packet/pkesk/v3.rs`; their plaintexts were read with `sq
  decrypt`.
- **Signed messages**: `openpgp/src/packet/signature.rs` (which key verifies
  which message) and `parse/stream.rs` `verifier()` (how many good
  signatures). Sequoia checks them at 2019-04-06. Today `neal.pgp` (expired
  2019-04-06) and `testy.pgp` (expired 2019-11-22) are expired, so their
  signatures, made while the keys were valid, are `expkeysig`.
  `signed-1-sha1-neal` is SHA-1 and `signed-1-dsa` and the v3
  `detached-dsa-v3` are DSA: not good by gfpipe's policy. In
  `signed-1-notarized-by-ed25519` both one-pass packets have the nested flag
  set, so the ed25519 signature encloses the signed message. Sequoia counts
  two good signatures, and gpg reports the ed25519 one bad; RFC 9580 (5.4,
  10.3) does not say what such a signature is computed over, so it is
  expected `errsig`: it cannot be checked.
- **Cleartext signatures**: `parse/stream.rs` `verifier()` and `armor.rs`
  `cleartext_signed_message`. Output is not compared, because the framework
  drops the final line end.
- **SHAttered**: `openpgp/src/crypto/backend/sha1cd.rs` `shattered()` expects
  both signatures to be invalid, even with SHA-1 allowed. The extra row
  `shattered-1-sig-over-2` checks the signature of one document against the
  colliding one.
- **sqv**: `tests/basics.rs`, `duplicate-signatures.rs`, `policy-as-of.rs`
  (SHA-1 without `--policy-as-of` fails), `wrong-key-flags.rs`,
  `no-issuer-subpacket.rs` and `bad-subkey.rs`. sqv reports a good signature
  from `bad-subkey-keyring.pgp`, made in 2018 by Neal's key, which has expired
  since: `expkeysig`.
- **sqv revoked-key matrix** (`sqv-<cert>-f<flavor>-<sig>`):
  `tests/revoked-key.rs`. Flavor 0: the primary key signs and is revoked.
  Flavor 1: the subkey signs and the primary key is revoked. Flavor 2: the
  subkey signs and is revoked. Signatures are dated t0 (before the key
  existed), t1-t2 (before the revocation, and before the subkey's first
  binding signature), t2-t3 (after the revocation) and t3-now (after a new
  direct-key or binding signature). The expectations are sqv's, except
  where sqv applies a rule RFC 9580 does not have; there they are what the
  standard allows, which is also what gpg does:
  - t0: not good, the key did not exist yet.
  - Hard revocations (no reason, unspecified, compromised, private 100,
    unknown 200): `revkeysig` from t1 on.
  - Soft revocations (superseded, retired): good at t1-t2 (RFC 9580
    5.2.3.31: old signatures stay valid), `revkeysig` from t2 on. sqv
    counts them good again at t3-now, after the newer self-signature;
    RFC 9580 does not say a self-signature lifts a revocation, and gpg
    keeps the key revoked, so those rows expect `revkeysig`.
  - Not revoked: good from t1 on. sqv rejects a subkey's signature made
    before the subkey's first binding signature (flavor 1 at t1-t2, and the
    soft-revocation rows of flavors 1 and 2 at t1-t2); RFC 9580 has no such
    rule and gpg accepts it, so those rows expect good.
  - sqv treats a key revocation with reason 32 (User ID no longer valid)
    as soft. RFC 9580 5.2.3.31 defines 32 for certification revocations
    only and keeps only superseded and retired soft, so the
    `revoked-uid_retired` rows expect a hard revocation.

## Left out

- `emmelie-dorothea-dina-samantha-awina-detached-signature-of-100MB-of-zeros.sig`:
  its data, 100 MB of zeros, would have to be vendored. The runner cannot
  generate input.
- `signed-1.pgp` with a marker packet put in front (`verifier()`): it is built
  at test time and is not a file upstream.
- `signed.pgp` and `signed-3-partial-body-multiple-sigs.pgp`: their second
  signer (`7FAF6ED7238143557BDF7ED26863C9AD5B4D22D3`) is in none of the
  vendored certificates. The runner cannot express "one EXPKEYSIG and one
  missing key".
- `messages/s2k/mode-*.pgp`: lone SKESK packets without encrypted data.
- `keys/sha-mbles.{alice,bob}.asc`: Sequoia tests canonicalization and SHA-1CD
  fingerprints. A key package can only be accepted or refused, so that cannot
  be expressed.
- `crypto-refresh/*`: these are RFC 9580's own vectors, in `../rfc9580`.
- The runner cannot fake the system time, so nothing can be verified as of
  Sequoia's frozen 2019 date. The expired-key rows expect what holds today.
