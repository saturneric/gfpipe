# SPDX-License-Identifier: GPL-3.0-or-later
"""gfpipe as git's gpg.program: git's command lines, its status protocol,
and real git signing and verifying commits and tags, crossed with real gpg.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import subprocess

from gfptest.core import Fail, Skip, case, check
from gfptest.proc import parse_status

from . import common as C


def git_status_run(ctx, args, input=b"", pack="main"):
    # git reads status lines from a descriptor gfpipe shares with its own
    # output, so these runs use --status-fd as git does, not --status-file.
    return ctx.gfp.run(*args, input=input, pack=pack, status=False)


@case("git/sign-command-line")
def _(ctx):
    for name in ("ed", "v6", "rsa"):
        k = ctx.fx.key(name)
        r = git_status_run(ctx, ["--status-fd=2", "-bsau", k.fpr], b"tree 0\n\ncommit\n")
        check(r.rc == 0, f"{name}: git's signing command failed; {r.describe()}")
        st = parse_status(r.err)
        created = [s for s in st if s.startswith("SIG_CREATED ")]
        check(len(created) == 1, f"{name}: git needs one SIG_CREATED line, got {st}")
        check(created[0].split()[1] == "D", f"{name}: SIG_CREATED is not for a detached signature: {created[0]}")
        check(r.out.startswith(b"-----BEGIN PGP SIGNATURE-----"), f"{name}: git expects an armored signature")


@case("git/verify-command-line")
def _(ctx):
    data = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nmessage\n"
    for name in ("ed", "v6", "p256"):
        k = ctx.fx.key(name)
        sig = C.gfp_signed(ctx, k, data, "detach", armor=True)
        s = ctx.write(f"sig-{name}", sig)
        r = git_status_run(ctx, ["--keyid-format=long", "--status-fd=1", "--verify", s, "-"], data)
        st = parse_status(r.out)
        kws = [x.split()[0] for x in st]
        check(r.rc == 0 and "GOODSIG" in kws and "VALIDSIG" in kws and "NEWSIG" in kws,
              f"{name}: git's verify command: exit {r.rc}, status {kws}")
        validsig = next(x for x in st if x.startswith("VALIDSIG"))
        check(any(f in validsig for f in k.fprs), f"{name}: VALIDSIG does not name the key: {validsig}")
        r = git_status_run(ctx, ["--keyid-format=long", "--status-fd=1", "--verify", s, "-"], data + b"x")
        kws = [x.split()[0] for x in parse_status(r.out)]
        check(r.rc != 0 and "BADSIG" in kws and "GOODSIG" not in kws,
              f"{name}: changed data: exit {r.rc}, status {kws}")


class Repo:
    def __init__(self, ctx, program: str, env_extra: dict):
        if not ctx.tools.have("git"):
            raise Skip("git not found")
        self.ctx = ctx
        self.dir = ctx.tmp / "repo"
        self.dir.mkdir()
        self.env = {"HOME": str(ctx.tmp), "GIT_CONFIG_NOSYSTEM": "1", "PATH": os.environ["PATH"],
                    "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.org",
                    "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.org",
                    "LC_ALL": "C", "TZ": "UTC"}
        self.env.update(env_extra)
        self.git("init", "-q", "-b", "main")
        self.git("config", "gpg.program", program)

    def git(self, *args, check_rc=True, input=b""):
        # A git that may start gpg on the shared home holds it like Gpg.run.
        gpg = self.ctx.tools.gpg
        hold = gpg.reading() if gpg and self.env.get("GNUPGHOME") == str(gpg.home) \
            else contextlib.nullcontext()
        with hold:
            p = subprocess.run([self.ctx.tools.git, *args], cwd=self.dir, env=self.env,
                               input=input, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               timeout=600)
        if check_rc and p.returncode != 0:
            raise Fail(f"git {' '.join(args)} failed ({p.returncode}): {p.stderr.decode(errors='replace')[-500:]}")
        return p

    def commit(self, name, key_fpr):
        (self.dir / name).write_text(name + "\n")
        self.git("add", name)
        self.git("-c", f"user.signingkey={key_fpr}", "commit", "-q", "-S", "-m", f"add {name}")
        return self.git("rev-parse", "HEAD").stdout.decode().strip()

    def forge(self, rev: str) -> str:
        """A copy of a commit with its message changed but its signature kept."""
        obj = self.git("cat-file", "commit", rev).stdout
        forged = obj.replace(b"add ", b"ADD ", 1)
        return self.git("hash-object", "-t", "commit", "-w", "--stdin", input=forged).stdout.decode().strip()


def gfpipe_program(ctx):
    """A gpg.program for git: gfpipe, under the emulator, with the package."""
    if os.name != "posix":
        raise Skip("the gpg.program wrapper needs POSIX")
    gfp = ctx.gfp
    path, key = gfp.packages["main"]
    wrapper = ctx.write("gfpipe-for-git", "#!/bin/sh\n" + "".join(
        f"export {k}={shlex.quote(v)}\n" for k, v in
        {"GFPIPE_KEYPACK": str(path), "GFPIPE_KEY": key, "GFPIPE_NO_KEYSTORE": "1",
         "GFPIPE_NO_PROMPT": "1"}.items()) +
        "exec " + " ".join(shlex.quote(x) for x in gfp.emulator + [gfp.exe]) + ' "$@"\n')
    wrapper.chmod(0o755)
    return str(wrapper)


@case("git/commit-and-verify", needs=("git",), posix=True)
def _(ctx):
    repo = Repo(ctx, gfpipe_program(ctx), {})
    for name in ("ed", "v6", "rsa", "sqv4"):
        k = ctx.fx.key(name)
        rev = repo.commit(f"file-{name}", k.fpr)
        v = repo.git("verify-commit", "--raw", rev, check_rc=False)
        check(v.returncode == 0 and b"GOODSIG" in v.stderr, f"{name}: verify-commit: {v.stderr.decode()[-400:]}")
        log = repo.git("log", "-1", "--format=%G?", rev).stdout.strip()
        check(log in (b"G", b"U"), f"{name}: git log %G? is {log!r}, not G/U")
        forged = repo.forge(rev)
        v = repo.git("verify-commit", forged, check_rc=False)
        check(v.returncode != 0, f"{name}: a commit with a changed message still verifies")


@case("git/tag-and-verify", needs=("git",), posix=True)
def _(ctx):
    repo = Repo(ctx, gfpipe_program(ctx), {})
    k = ctx.fx.key("v6")
    repo.commit("f", k.fpr)
    repo.git("-c", f"user.signingkey={k.fpr}", "tag", "-s", "-m", "release", "v1")
    v = repo.git("verify-tag", "--raw", "v1", check_rc=False)
    check(v.returncode == 0 and b"GOODSIG" in v.stderr, f"verify-tag: {v.stderr.decode()[-400:]}")


@case("git/gfpipe-commit-verified-by-gpg", needs=("git", "gpg"), posix=True)
def _(ctx):
    repo = Repo(ctx, gfpipe_program(ctx), {})
    k = ctx.fx.key("ed")
    rev = repo.commit("f", k.fpr)
    repo.git("config", "gpg.program", ctx.tools.paths["gpg"])
    repo.env["GNUPGHOME"] = str(ctx.gpg.home)
    v = repo.git("verify-commit", "--raw", rev, check_rc=False)
    check(v.returncode == 0 and b"GOODSIG" in v.stderr, f"gpg rejects gfpipe's commit signature: {v.stderr.decode()[-400:]}")


@case("git/gpg-commit-verified-by-gfpipe", needs=("git", "gpg"), posix=True)
def _(ctx):
    repo = Repo(ctx, ctx.tools.paths["gpg"], {"GNUPGHOME": str(ctx.gpg.home)})
    repo.git("config", "gpg.program", ctx.tools.paths["gpg"])
    k = ctx.fx.key("rsa")
    rev = repo.commit("f", k.fpr)
    forged = repo.forge(rev)
    repo.git("config", "gpg.program", gfpipe_program(ctx))
    v = repo.git("verify-commit", "--raw", rev, check_rc=False)
    check(v.returncode == 0 and b"GOODSIG" in v.stderr, f"gfpipe rejects gpg's commit signature: {v.stderr.decode()[-400:]}")
    v = repo.git("verify-commit", forged, check_rc=False)
    check(v.returncode != 0, "gfpipe accepts a gpg-signed commit with a changed message")


@case("git/unknown-signer-commit", security=True, needs=("git", "gpg"), posix=True)
def _(ctx):
    repo = Repo(ctx, ctx.tools.paths["gpg"], {"GNUPGHOME": str(ctx.gpg.home)})
    rev = repo.commit("f", ctx.fx.key("outsider").fpr)
    repo.git("config", "gpg.program", gfpipe_program(ctx))
    v = repo.git("verify-commit", "--raw", rev, check_rc=False)
    check(v.returncode != 0 and b"GOODSIG" not in v.stderr,
          f"a commit by a key outside the package verifies: {v.stderr.decode()[-300:]}")
    # git reads the status lines: it must learn why, not only that, it failed.
    check(b"NO_PUBKEY" in v.stderr or b"ERRSIG" in v.stderr,
          f"no ERRSIG or NO_PUBKEY for git: {v.stderr.decode()[-300:]}")
