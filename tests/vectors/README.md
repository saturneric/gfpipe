# Vendored test vectors

Test data from other OpenPGP projects, one directory per source. Each
directory has:

- `README.md`: where the files come from (repository and pinned commit),
  their licence, a map from each file here to its upstream path, how the
  expected results were chosen, and what was left out and why.
- The upstream licence file, under its upstream name, where the source has
  one.
- `MANIFEST.tsv`, where the cases are data-driven: one case per row,
  named `vectors/<directory>/<row>`, run by `tests/cases/vectors.py`. The
  format is described in `tests/gfptest/vectors.py`.
- `extract.py`, where files were extracted or derived by a script rather
  than copied by hand: it regenerates them from an upstream checkout.
  Each is run as `python3 -I extract.py ...`, reads only upstream files,
  and is not needed at test time.

The sources:

- `rfc9580/`: RFC 9580 Appendix A; hand-written cases in
  `tests/cases/rfc9580.py`. IETF Trust.
- `gnupg/`: GnuPG's `tests/openpgp`; hand-written cases in
  `tests/cases/gnupg_vectors.py` and a manifest (106 rows).
  GPL-3.0-or-later, with `extract.py`.
- `rpgp/`: rPGP's `tests/`; hand-written cases in
  `tests/cases/sq_vectors.py` and a manifest (119 rows). MIT or
  Apache-2.0.
- `gpgfrontend/`: GpgFrontend's `resource/lfs/test` (42 rows).
  GPL-3.0-or-later.
- `openpgp-interop/`: Google End-to-End's openpgp-interop cases, as rPGP
  carries them (47 rows). Apache-2.0, with `extract.py`.
- `interop-test-suite/`: static vectors of Sequoia's OpenPGP
  interoperability test suite, chosen from its published results (598
  rows). GPL-3.0-only, with `extract.py`.
- `sequoia/`: Sequoia PGP's and sqv's test data (175 rows).
  LGPL-2.0-or-later.
- `rnp/`: RNP's test data (33 rows). BSD-2-Clause.
- `go-crypto/`: ProtonMail go-crypto (36 rows). BSD-3-Clause, with
  `extract.py`.
- `gopenpgp/`: ProtonMail GopenPGP (20 rows). MIT, with `extract.py`.
- `openpgpjs/`: OpenPGP.js (31 rows). LGPL-3.0-or-later, with
  `extract.py`.

A file that two sources ship byte for byte is vendored once, and the
other source's rows point at it with a `../` path: the SHAttered PDFs live
in `sequoia/`, Bob's key from draft-bre-openpgp-samples in `rpgp/`, and
the RFC 9580 A.3 certificate in `rfc9580/`. Each README names the files it
borrows.

The expected results follow the upstream tests, changed only where RFC
9580 or gfpipe's documented policy says otherwise. Where an upstream test
expects a behaviour the standard does not require (for example Sequoia's
or OpenPGP.js's stricter rules), the row expects what the standard allows,
which is also what gpg does, and its `note=` says so. Cases gfpipe fails
today are listed, with a reason, in `tests/xfail.txt`.
