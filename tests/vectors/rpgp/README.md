# rPGP test vectors

Copied from rPGP <https://github.com/rpgp/rpgp>, at the commit GpgFrontend's
engine builds against (saturneric/rpgp `7cd74a6`). rPGP is licensed under MIT
or Apache-2.0; `LICENSE-MIT` is its MIT licence.

| File | rPGP path |
|------|-----------|
| `bob.sec.asc` | `tests/draft-bre-openpgp-samples-00/bob.sec.asc` |
| `gpg.fail-notdash.asc` | `tests/unit-tests/csf/gpg.fail-notdash` |
| `literal_eating_mdc.asc`, `multi_message_1.asc`, `two_messages.asc` | `tests/` |
| `partial_invalid_{short_last,two_fixed,two_fixed_empty}.asc` | `tests/` |
| `two_literals_first_compressed{,_two_times}.asc` | `tests/` |
| `quine.out` | `tests/quine.out` |
| `polyglot.armor` | `tests/unit-tests/polyglot.armor` |

Some of these reproduce attacks first published elsewhere. `bob.sec.asc` is
the sample key of draft-bre-openpgp-samples. The `gpg.fail` vectors reproduce
the findings published at gpg.fail. The message-structure vectors follow the
OpenPGP interoperability test suite. rPGP distributes them under its own
licence.
