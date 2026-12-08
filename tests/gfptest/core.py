# SPDX-License-Identifier: GPL-3.0-or-later
"""Test registry, contexts and the parallel runner.

A case is a function of one argument, a Ctx. It passes by returning, fails
by raising Fail (or any other exception) and is skipped by raising Skip.
Cases register themselves at import time with @case or add_case.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import fnmatch
import hashlib
import os
import pathlib
import random
import shutil
import sys
import tempfile
import threading
import time
import traceback
from typing import Callable, Iterable, Optional


class Fail(Exception):
    """The case found gfpipe misbehaving."""


class Skip(Exception):
    """The case cannot run here (a missing tool, an unsupported platform)."""


@dataclasses.dataclass
class Case:
    name: str
    fn: Callable[["Ctx"], None]
    # quick: every leg, emulated ones included. full: native legs only.
    tier: str = "quick"
    # A security case states a property a broken gfpipe would lack; the
    # self-check runs these against fake gfpipes and expects every one to
    # fail there.
    security: bool = False
    needs: tuple = ()
    posix: bool = False
    # The RFC 9580 section (or other source) a case checks, for the report.
    ref: str = ""
    # The case's result depends on the seed (mutation fuzzing): its failures
    # are never recorded as expected ones automatically.
    seeded: bool = False
    # gfpipe needs about 2 GiB (Argon2 with m = 2^21 KiB): such cases run one
    # at a time, and a 32-bit gfpipe must refuse them cleanly.
    bigmem: bool = False


REGISTRY: list[Case] = []


# --- expected failures -----------------------------------------------------------

XFAIL_CATEGORIES = ("bug", "rfc", "compat", "gap", "untriaged")


@dataclasses.dataclass
class XFail:
    """One line of tests/xfail.txt: NAME CATEGORY[~]: REASON.

    bug     gfpipe breaks its own policy or a security property
    rfc     gfpipe misses an RFC 9580 requirement (the reason cites it)
    compat  gfpipe differs from gpg where a caller or gnupg's DETAILS
            depends on it (the reason names which)
    gap     a caller needs something gfpipe does not offer
    untriaged  written by --write-xfail for a new failure; never committed
    A ~ after the category lets the case pass too (a result that differs
    between platforms or legs), without failing the run.
    """
    name: str
    category: str
    reason: str
    may_pass: bool = False


class XFailError(ValueError):
    pass


def parse_xfail(text: str) -> dict:
    out = {}
    for no, line in enumerate(text.splitlines(), 1):
        line = line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        name, _, rest = line.strip().partition(" ")
        cat, colon, reason = rest.strip().partition(":")
        may_pass = cat.endswith("~")
        cat = cat.rstrip("~")
        if not colon or cat not in XFAIL_CATEGORIES or not reason.strip():
            raise XFailError(f"xfail line {no}: want 'NAME CATEGORY: REASON' with CATEGORY "
                             f"one of {', '.join(XFAIL_CATEGORIES)}: {line.strip()[:120]}")
        if name in out:
            raise XFailError(f"xfail line {no}: {name} listed twice")
        out[name] = XFail(name, cat, reason.strip(), may_pass)
    return out


def format_xfail(entries: dict, header: list) -> str:
    lines = list(header)
    order = {c: i for i, c in enumerate(XFAIL_CATEGORIES)}
    for x in sorted(entries.values(), key=lambda x: (order[x.category], x.name)):
        lines.append(f"{x.name} {x.category}{'~' if x.may_pass else ''}: {x.reason}")
    return "\n".join(lines) + "\n"


def case(name: str, **kw) -> Callable:
    def deco(fn):
        add_case(name, fn, **kw)
        return fn

    return deco


def add_case(name: str, fn: Callable, **kw) -> None:
    if any(c.name == name for c in REGISTRY):
        raise RuntimeError(f"duplicate test case {name}")
    REGISTRY.append(Case(name, fn, **kw))


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise Fail(msg)


def check_eq(got, want, what: str) -> None:
    if got != want:
        raise Fail(f"{what}: got {_short(got)}, want {_short(want)}")


def _short(v, n: int = 160) -> str:
    r = repr(v)
    return r if len(r) <= n else r[:n] + f"... ({len(v) if hasattr(v, '__len__') else '?'} long)"


class Ctx:
    """What a case sees: gfpipe, the fixtures, the tools and a temp dir."""

    def __init__(self, session: "Session", c: Case):
        self.session = session
        self.case = c
        self.gfp = session.gfp
        self.fx = session.fixtures
        self.tools = session.tools
        self.gpg = session.tools.gpg
        self.sq = session.tools.sq
        seed = hashlib.sha256(f"{session.seed}:{c.name}".encode()).digest()
        self.rng = random.Random(seed)
        self._tmp: Optional[pathlib.Path] = None
        self.notes: list[str] = []

    @property
    def tmp(self) -> pathlib.Path:
        if self._tmp is None:
            self._tmp = pathlib.Path(tempfile.mkdtemp(prefix="c-", dir=self.session.root))
        return self._tmp

    def write(self, name: str, data: bytes | str) -> pathlib.Path:
        p = self.tmp / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode()
        p.write_bytes(data)
        return p

    def need(self, *tools: str) -> None:
        for t in tools:
            if not self.tools.have(t):
                raise Skip(f"{t} not found")

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    def cleanup(self) -> None:
        if self._tmp is not None and not self.session.keep:
            shutil.rmtree(self._tmp, ignore_errors=True)


@dataclasses.dataclass
class Outcome:
    case: Case
    status: str  # PASS FAIL SKIP XFAIL XPASS
    detail: str = ""
    seconds: float = 0.0
    notes: tuple = ()


class Session:
    def __init__(self, *, gfp, fixtures, tools, root: pathlib.Path, seed: int,
                 tier: str, keep: bool, xfail: dict[str, str]):
        self.gfp = gfp
        self.fixtures = fixtures
        self.tools = tools
        self.root = root
        self.seed = seed
        self.tier = tier
        self.keep = keep
        self.xfail = xfail
        self.bigmem_lock = threading.Lock()

    def select(self, patterns: Iterable[str], security_only: bool = False) -> list[Case]:
        pats = list(patterns) or ["*"]
        out = []
        for c in REGISTRY:
            if self.tier == "quick" and c.tier != "quick":
                continue
            if security_only and not c.security:
                continue
            if not any(fnmatch.fnmatchcase(c.name, p) for p in pats):
                continue
            out.append(c)
        return out

    def run_one(self, c: Case) -> Outcome:
        ctx = Ctx(self, c)
        start = time.monotonic()
        try:
            if c.posix and os.name != "posix":
                raise Skip("POSIX only")
            for t in c.needs:
                if not self.tools.have(t):
                    raise Skip(f"{t} not found")
            if c.bigmem:
                with self.bigmem_lock:
                    c.fn(ctx)
            else:
                c.fn(ctx)
            status, detail = "PASS", ""
        except Skip as e:
            status, detail = "SKIP", str(e)
        except Fail as e:
            status, detail = "FAIL", str(e)
        except Exception:  # a bug in the case, or gfpipe output it cannot read
            status, detail = "FAIL", "exception in test:\n" + traceback.format_exc(limit=6)
        finally:
            ctx.cleanup()
        if c.name in self.xfail:
            x = self.xfail[c.name]
            if status == "FAIL":
                status, detail = "XFAIL", f"{x.category}: {x.reason}: {detail}"
            elif status == "PASS":
                if x.may_pass:
                    ctx.note(f"passed, though listed as expected to fail ({x.category}~)")
                else:
                    status, detail = "XPASS", f"expected to fail ({x.category}: {x.reason}) but passed"
        return Outcome(c, status, detail, time.monotonic() - start, tuple(ctx.notes))

    def run(self, cases: list[Case], jobs: int, verbose: bool, out=sys.stdout) -> list[Outcome]:
        outcomes: list[Outcome] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
            futs = {pool.submit(self.run_one, c): c for c in cases}
            done = 0
            for fut in concurrent.futures.as_completed(futs):
                o = fut.result()
                outcomes.append(o)
                done += 1
                if o.status in ("FAIL", "XPASS") or verbose:
                    print(f"[{done}/{len(cases)}] {o.status:5} {o.case.name} ({o.seconds:.1f}s)", file=out)
                    if o.detail and o.status != "PASS":
                        for line in o.detail.rstrip().splitlines():
                            print(f"        {line}", file=out)
                elif done % 200 == 0:
                    print(f"[{done}/{len(cases)}] ...", file=out)
                out.flush()
        outcomes.sort(key=lambda o: o.case.name)
        return outcomes


def summarize(outcomes: list[Outcome], out=sys.stdout) -> int:
    """Print the report; return the number of failures (FAIL and XPASS)."""
    groups: dict[str, dict[str, int]] = {}
    for o in outcomes:
        parts = o.case.name.split("/")
        g = "/".join(parts[:2]) if parts[0] == "vectors" and len(parts) > 2 else parts[0]
        groups.setdefault(g, {}).setdefault(o.status, 0)
        groups[g][o.status] += 1
    print("\n== summary", file=out)
    for g in sorted(groups):
        counts = groups[g]
        parts = [f"{k.lower()} {counts[k]}" for k in ("PASS", "FAIL", "XFAIL", "XPASS", "SKIP") if counts.get(k)]
        print(f"  {g:22} {', '.join(parts)}", file=out)
    skips: dict[str, int] = {}
    for o in outcomes:
        if o.status == "SKIP":
            skips[o.detail] = skips.get(o.detail, 0) + 1
    for reason, n in sorted(skips.items()):
        print(f"  skipped {n}: {reason}", file=out)
    xcats: dict[str, int] = {}
    for o in outcomes:
        if o.status == "XFAIL":
            cat = o.detail.split(":", 1)[0]
            xcats[cat] = xcats.get(cat, 0) + 1
    if xcats:
        print("  expected failures: " + ", ".join(f"{k} {v}" for k, v in sorted(xcats.items())),
              file=out)
    slow = sorted(outcomes, key=lambda o: -o.seconds)[:10]
    if slow and slow[0].seconds >= 1:
        print("\n== slowest", file=out)
        for o in slow:
            print(f"  {o.seconds:6.1f}s  {o.case.name}", file=out)
    notes = [(o.case.name, n) for o in outcomes for n in o.notes]
    if notes:
        print("\n== notes", file=out)
        for name, n in notes:
            print(f"  {name}: {n}", file=out)
    bad = [o for o in outcomes if o.status in ("FAIL", "XPASS")]
    if bad:
        print(f"\n== {len(bad)} failed", file=out)
        for o in bad:
            ref = f"  [{o.case.ref}]" if o.case.ref else ""
            first = o.detail.strip().splitlines()[0] if o.detail.strip() else ""
            print(f"  {o.case.name}{ref}: {first}", file=out)
    total = len(outcomes)
    passed = sum(1 for o in outcomes if o.status == "PASS")
    print(f"\n{passed}/{total} passed", file=out)
    return len(bad)
