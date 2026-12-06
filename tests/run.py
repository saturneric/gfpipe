#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""gfpipe's black-box test suite.

    tests/run.py GFPIPE --gfpack-make GFPACK_MAKE [options] [PATTERN...]

Runs the gfpipe executable against GnuPG (gpg) and Sequoia (sq), RFC 9580's
own vectors, GnuPG's regression vectors and crafted, damaged and hostile
input. PATTERNs (shell globs over case names, e.g. 'rfc9580/*') pick cases.

  --tier quick|full   quick runs on every leg, full adds the slow cases
  --emulator CMD      run gfpipe and gfpack-make with CMD (e.g. qemu-aarch64)
  --seed N            seed for generated and mutated cases (default: random)
  --jobs N            parallel runs (default: CPUs)
  --self-check        run the security cases against fake gfpipes, which
                      must fail every one of them
  --list              list the selected cases and exit
  --keep              keep the temporary directory
  -v                  print every case

Expected failures are listed in tests/xfail.txt (see core.XFail for the
format and categories); --no-xfail ignores the list. --write-xfail [PATH]
runs the selected cases and rewrites the list from the result: a case that
now passes loses its line, a new failure gets an 'untriaged' line to be
given a category and reason by hand, and lines of cases this run did not
select are kept. --xfail-build TEXT names the gfpipe build in its header.

GFPIPE_TEST_REQUIRE=gpg,sq,git makes a missing tool an error, not a skip.
Exit status: 0 when every case passed or was skipped, 1 otherwise.
"""

from __future__ import annotations

import argparse
import importlib
import os
import pathlib
import random
import datetime
import hashlib
import shlex
import shutil
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from gfptest import core, fixtures, proc, tools  # noqa: E402

# The case modules, RFC 9580 first: every module in cases/ but common.
FIRST = [m for m in ["rfc9580"] if (HERE / "cases" / f"{m}.py").exists()]
CASE_MODULES = FIRST + sorted(
    m.stem for m in (HERE / "cases").glob("*.py")
    if m.stem not in FIRST + ["common", "__init__"])

FAKE = r'''#!/usr/bin/env python3
# A fake gfpipe for --self-check: MODE accept reports a good signature and a
# good decryption and copies the input; MODE echo only copies the input. Both
# write where a real gfpipe would: -o, --status-file, --status-fd.
import os, sys
mode = %r
args = sys.argv[1:]
status_file = status_fd = out = None
files = []
i = 0
while i < len(args):
    a = args[i]
    name, eq, val = a.partition("=")
    if eq and name in ("--status-fd", "--status-file", "--output"):
        a, args[i + 1:i + 1] = name, [val]
    if a in ("--status-file", "-o", "--output", "-u", "-r", "--local-user", "--recipient",
             "--passphrase-file", "--passphrase-fd", "--status-fd", "--keypack", "--key-file",
             "--keyid-format", "--default-key", "-R", "--hidden-recipient", "--encrypt-to",
             "--hidden-encrypt-to", "--default-recipient", "--passphrase", "--digest-algo",
             "--cipher-algo", "--compress-algo", "--pinentry-mode", "--log-file", "-z"):
        v = args[i + 1] if i + 1 < len(args) else ""
        if a == "--status-file":
            status_file = v
        elif a == "--status-fd":
            status_fd = v
        elif a in ("-o", "--output"):
            out = v
        i += 2
        continue
    if a != "-" and not a.startswith("-") and a not in ("sign", "verify", "encrypt", "decrypt"):
        files.append(a)
    i += 1
data = open(files[0], "rb").read() if files and os.path.exists(files[0]) else sys.stdin.buffer.read()
if mode == "accept":
    lines = ("[GNUPG:] NEWSIG\n[GNUPG:] GOODSIG 0000000000000000 Fake\n"
             "[GNUPG:] VALIDSIG " + "0" * 40 + " 2026-01-01 0 0 4 0 22 10 00 " + "0" * 40 + "\n"
             "[GNUPG:] SIG_CREATED D 22 10 00 0 " + "0" * 40 + "\n"
             "[GNUPG:] DECRYPTION_OKAY\n[GNUPG:] GOODMDC\n")
    if status_file:
        with open(status_file, "w") as f:
            f.write(lines)
    if status_fd and status_fd.isdigit():
        try:
            os.write(int(status_fd), lines.encode())
        except OSError:
            pass
if out:
    with open(out, "wb") as f:
        f.write(data)
else:
    sys.stdout.buffer.write(data)
sys.exit(0)
'''


def load_xfail(path: pathlib.Path) -> dict:
    """The expected failures; a malformed line or a name that is no case
    stops the run, so the list cannot rot."""
    if not path.exists():
        return {}
    entries = core.parse_xfail(path.read_text())
    known = {c.name for c in core.REGISTRY}
    stale = sorted(n for n in entries if n not in known)
    if stale:
        raise core.XFailError(f"{path.name} names cases that do not exist: {', '.join(stale[:10])}")
    return entries


def write_xfail(path: pathlib.Path, outcomes, old: dict, *, build: str, exe: pathlib.Path,
                version: str, tier: str, seed: int) -> int:
    """Rewrite the expected failures from a run; returns the number of new
    untriaged entries."""
    entries = dict(old)
    new, seeded = 0, []
    for o in outcomes:
        name = o.case.name
        if o.status in ("PASS", "XPASS"):
            if name in entries and not entries[name].may_pass:
                del entries[name]
        elif o.status in ("FAIL", "XFAIL"):
            if name in entries:
                continue
            if o.case.seeded:
                seeded.append(name)
                continue
            first = (o.detail.strip().splitlines() or ["failed"])[0].replace("#", "")[:200]
            entries[name] = core.XFail(name, "untriaged", first)
            new += 1
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()[:16]
    header = [
        "# Cases expected to fail, one per line: NAME CATEGORY: REASON. An",
        "# expected failure shows as XFAIL; a listed case that passes shows as",
        "# XPASS and fails the run, so its line has to go. Categories: bug, rfc,",
        "# compat, gap (see tests/gfptest/core.py, XFail). Regenerate with",
        "# tests/run.py GFPIPE --gfpack-make ... --write-xfail --xfail-build TEXT",
        "#",
        f"# Written against: {build or '(build not named)'}",
        f"#   {version}; sha256 {digest}; {datetime.date.today().isoformat()}; "
        f"tier {tier}, seed {seed}",
        "",
    ]
    path.write_text(core.format_xfail(entries, header))
    for n in seeded:
        print(f"seed-dependent failure, not recorded: {n}")
    return new


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("gfpipe")
    ap.add_argument("patterns", nargs="*")
    ap.add_argument("--gfpack-make", required=True)
    ap.add_argument("--tier", choices=("quick", "full"), default="full")
    ap.add_argument("--emulator", default="")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    ap.add_argument("--timeout", type=float)
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--xfail", type=pathlib.Path, default=HERE / "xfail.txt")
    ap.add_argument("--no-xfail", action="store_true")
    ap.add_argument("--write-xfail", nargs="?", const="", default=None, metavar="PATH")
    ap.add_argument("--xfail-build", default="")
    a = ap.parse_args()

    for m in CASE_MODULES:
        importlib.import_module(f"cases.{m}")
    try:
        xfail = {} if a.no_xfail else load_xfail(a.xfail)
    except core.XFailError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    seed = a.seed if a.seed is not None else random.SystemRandom().randrange(1, 1 << 31)
    emulator = shlex.split(a.emulator)
    timeout = a.timeout or (300.0 if emulator else 60.0)

    if a.list:
        session = core.Session(gfp=None, fixtures=None, tools=None, root=pathlib.Path("."),
                               seed=seed, tier=a.tier, keep=False, xfail={})
        for c in session.select(a.patterns, security_only=a.self_check):
            flags = ",".join(f for f, on in (("security", c.security), ("full", c.tier == "full")) if on)
            print(f"{c.name}" + (f"  [{flags}]" if flags else "") + (f"  {c.ref}" if c.ref else ""))
        return 0

    exe = pathlib.Path(a.gfpipe).resolve()
    if not exe.is_file():
        print(f"error: {exe} not found", file=sys.stderr)
        return 2
    root = pathlib.Path(tempfile.mkdtemp(prefix="gfpipe-tests-"))
    required = [t for t in os.environ.get("GFPIPE_TEST_REQUIRE", "").split(",") if t]
    print(f"gfpipe {exe}")
    print(f"tier {a.tier}, seed {seed} (replay with --seed {seed}), jobs {a.jobs}")
    if emulator:
        print(f"emulator {' '.join(emulator)}")
    t = None
    try:
        t = tools.Tools(root, required)
        print(f"gpg {'.'.join(map(str, t.gpg.version)) if t.gpg else 'missing'}; "
              f"sq {t.sq.version if t.sq else 'missing'}; git {'yes' if t.git else 'missing'}")
        gfp = proc.Gfpipe(str(exe), emulator, root, timeout)
        try:
            v = gfp.run("version", pack=None)
        except core.Fail as e:
            print(f"error: gfpipe does not run: {e}", file=sys.stderr)
            return 2
        version = v.out.decode(errors="replace").splitlines()[0] if v.out else "(no version)"
        print(version)
        start = time.monotonic()
        fx = fixtures.Fixtures(t, emulator + [str(pathlib.Path(a.gfpack_make).resolve())], root, gfp)
        fx.build()
        print(f"fixtures ready in {time.monotonic() - start:.1f}s")

        if a.self_check:
            return self_check(a, gfp, fx, t, root, seed)

        session = core.Session(gfp=gfp, fixtures=fx, tools=t, root=root, seed=seed,
                               tier=a.tier, keep=a.keep, xfail=xfail)
        cases = session.select(a.patterns)
        print(f"== running {len(cases)} cases")
        outcomes = session.run(cases, a.jobs, a.verbose)
        failed = core.summarize(outcomes)
        if a.write_xfail is not None:
            path = pathlib.Path(a.write_xfail) if a.write_xfail else a.xfail
            old = load_xfail(path) if path.exists() else {}
            new = write_xfail(path, outcomes, old, build=a.xfail_build, exe=exe,
                              version=version, tier=a.tier, seed=seed)
            print(f"wrote {path}" + (f": {new} new untriaged entries to triage" if new else ""))
            return 0
        untriaged = [x for x in xfail.values() if x.category == "untriaged"]
        if untriaged:
            print(f"{len(untriaged)} untriaged entries in {a.xfail.name}")
        if failed:
            print(f"replay with: --seed {seed}")
        return 1 if failed else 0
    except (tools.ToolError, core.Fail) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    finally:
        if t:
            t.close()
        if not a.keep:
            shutil.rmtree(root, ignore_errors=True)
        else:
            print(f"kept {root}")


def self_check(a, gfp, fx, t, root, seed) -> int:
    """Every security case must fail against both fakes; one that passes
    would pass whatever gfpipe did."""
    if os.name != "posix":
        print("--self-check needs POSIX")
        return 2
    vacuous = []
    total = 0
    for mode in ("accept", "echo"):
        fake = root / f"fake-{mode}"
        fake.write_text(FAKE % mode)
        fake.chmod(0o755)
        fake_gfp = proc.Gfpipe(str(fake), [], root, 30.0)
        fake_gfp.packages = gfp.packages
        session = core.Session(gfp=fake_gfp, fixtures=fx, tools=t, root=root, seed=seed,
                               tier=a.tier, keep=False, xfail={})
        cases = session.select(a.patterns, security_only=True)
        total = len(cases)
        print(f"== self-check against the '{mode}' fake: {len(cases)} security cases")
        for o in session.run(cases, a.jobs, False, out=open(os.devnull, "w")):
            if o.status == "PASS":
                vacuous.append(f"{mode}: {o.case.name}")
    if vacuous:
        print(f"\n{len(vacuous)} security cases passed against a fake gfpipe:")
        for v in vacuous:
            print(f"  {v}")
        return 1
    print(f"\nall {total} security cases fail against both fakes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
