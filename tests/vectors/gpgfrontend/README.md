# GpgFrontend test vectors

Copied, unchanged, from GpgFrontend's own test data:

- Repository: <https://github.com/saturneric/GpgFrontend>
- Commit: `be8abe93c784402a2dc59328f2a865f9c162402a` (2026-12-04), the last
  one to touch the directory
- Directory: `resource/lfs/test`

## Licence

GpgFrontend is licensed under the GNU General Public License, version 3 or
later (GPL-3.0-or-later), like gfpipe. The vectors carry no licence of their
own.

## File map

- `vectors/*`, from `rpgp_vectors/*`: messages and signatures;
  `UPSTREAM-MANIFEST.txt` is upstream's description of each
- `auxkeys/*`, from `rpgp_aux_keys/*`: the keys that made them: good,
  expired, revoked (before and after signing), SHA-1, v6, forged revocation
  (not `aux/`, a reserved device name on Windows)
- `keys/key{1,2,3}.asc`, from `rpgp/key{1,2,3}.asc`: key1 is a secret key;
  key2 and key3 are public certificates only
- `openkeychain/*`, from `openkeychain/*`: a key and a backup made by hand in
  OpenKeychain 6.0.4; `UPSTREAM-MANIFEST.txt` says how

Each upstream `MANIFEST.txt` is kept, unchanged, as `UPSTREAM-MANIFEST.txt`,
so it is not mistaken for this directory's `MANIFEST.tsv`.

Every secret key uses the passphrase `123456`, except the OpenKeychain ones,
whose passwords are in `openkeychain/UPSTREAM-MANIFEST.txt`. The keys in
`auxkeys/` are dated 2029: their generator sets that creation time.

## How the expectations were chosen

`MANIFEST.tsv` (format in `tests/gfptest/vectors.py`) follows upstream's
`UPSTREAM-MANIFEST.txt` and gfpipe's policy. Each row that departs from
upstream, or needs explaining, has a `note=` or `ref=`:

- `sig-expired` is `expkeysig`: the signature was made while its key was
  valid, and gpg reports such a signature as EXPKEYSIG with exit 0. Upstream's
  description calls it invalid.
- `sig-inline-compressed` is signed by `auxkeys/aux_sha1.asc`
  (01BB973D…10DAF4F), not by `aux_good`.
- Rows decrypting with key2 or key3 expect no decryption: those files hold no
  secret key.
- `sig-sha1-detached` is not good: gfpipe treats SHA-1 data signatures as bad.
- `enc-sed-tag9` (Symmetrically Encrypted Data, no integrity protection) is
  refused, also by the default action (RFC 9580 5.7).
- `corrupt-crc` accepts any result short of a crash: RFC 9580 6.1 lets an
  implementation ignore the armor checksum.
