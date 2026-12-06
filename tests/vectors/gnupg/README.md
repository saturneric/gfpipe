# GnuPG test vectors

Copied from GnuPG's own test suite, commit `bc7c91bee` of
<https://dev.gnupg.org/source/gnupg.git>. GnuPG is licensed under the GNU
General Public License, version 3 or later, like gfpipe.

`extract.py GNUPG_SOURCE_DIR` regenerates every file here:

- **From Scheme strings.** It writes each `(define name "...")` string from
  these files as `name.asc`:
  - `tests/openpgp/signed-messages.scm` and `multisig.scm`: every string
  - `armor.scm`: `armored_key_8192`, `nopad_armored_msg` and `alpha_seckey`
  - `gpgv-forged-keyring.scm`: `msg_signed_asc`, saved as `forged_keyring_msg`
- **Copied as they are.** From `tests/openpgp`:
  - `pubdemo.asc` and `secdemo.asc`
  - `samplekeys/ed25519-cv25519-sample-1.asc`
  - `samplemsgs/enc-sym-{cfb,ocb}-{1,2}.asc` and `samplemsgs/issue2419.asc`
  - `bug537-test.data.asc`
  - `forged-keyring.gpg`

`tests/cases/gnupg_vectors.py` runs them through gfpipe. GnuPG's "valid"
signed messages are DSA with SHA-1, made between 2001 and 2006. RFC 9580
forbids accepting those (sections 9.5 and 12.5), so gfpipe must not call them
good.
