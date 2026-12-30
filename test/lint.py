#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""rustfmt, clippy and rustdoc on the Rust models of a QEMU tree that has been built. rustfmt on test/fuzz/ too.

  test/lint.py [work directory]     (default ./work, where build.sh put QEMU; or a QEMU tree itself)

clippy gets each crate with the arguments ninja gives rustc, its default lints, and the ones QEMU
sets for its own crates (Cargo.toml's workspace.lints, clippy.toml). rustdoc gets the same, for the
lints of comments: a link to nothing, a tag left open. Any finding is a failure. A crate links with
QEMU's, so clippy and rustdoc have to be of the rustc that built the tree.
Exits 0 when there is nothing to report, 1 on a finding or a crate that does not compile, 2 when it
could not look.
"""
import concurrent.futures
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile

try:
    import tomllib
except ImportError:
    print("lint.py: this wants Python 3.11", file=sys.stderr)
    sys.exit(2)


def die(why):
    print(f"lint.py: {why}", file=sys.stderr)
    sys.exit(2)


def output(*cmd, **kw):
    try:
        return subprocess.run(cmd, check=True, stdout=subprocess.PIPE, text=True, **kw).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        die(e)


def release(version):
    """The N of `rustc 1.N.P (...)`, `rustdoc 1.N.P (...)` or `clippy 0.1.N (...)`."""
    m = re.match(r"(?:rustc|rustdoc) 1\.(\d+)\.|clippy 0\.1\.(\d+)", version)
    return m and (m[1] or m[2])


def qemu_lints(cargo_toml, for_rustdoc=False):
    """QEMU's lints as arguments, lowest priority first, as cargo passes them: rustdoc's, or the rest."""
    lints = []
    for tool, group in tomllib.loads(cargo_toml.read_text())["workspace"]["lints"].items():
        for name, level in group.items():
            if (tool == "rustdoc") != for_rustdoc:
                continue
            prio = 0
            if isinstance(level, dict):
                lints += [(prio, f"--check-cfg={cfg}") for cfg in level.get("check-cfg", [])]
                prio, level = level.get("priority", 0), level["level"]
            lints.append((prio, f"--{level}={'' if tool == 'rust' else tool + '::'}{name}"))
    if not lints:
        die(f"no lints in {cargo_toml} for {'rustdoc' if for_rustdoc else 'clippy'}")
    return [arg for _, arg in sorted(lints, key=lambda x: x[0])]


def crates(build):
    """Each model's crate: its name and what ninja runs rustc with."""
    out = {}
    for line in output("ninja", "-C", str(build), "-t", "commands", "qemu-system-aarch64").splitlines():
        if "libairoha_" not in line or "--crate-name" not in line:
            continue
        args = shlex.split(line)
        rustc = next((i for i, a in enumerate(args) if os.path.basename(a) == "rustc"), None)
        if rustc is None:
            die(f"no rustc in: {line[:200]}")
        args = args[rustc + 1:]
        name = args[args.index("--crate-name") + 1]
        if name.startswith("airoha_"):
            out[name] = args
    return out


def without(args, valued, alone):
    """`args` without the options in `valued`, each with its value after a space or a =, and in `alone`."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a in valued:
            skip = True
        elif a not in alone and not a.startswith(tuple(v + "=" for v in valued)):
            out.append(a)
    return out


def main():
    here = pathlib.Path(__file__).resolve().parent
    qemu = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else here.parent / "work").resolve()
    if not (qemu / "build/build.ninja").exists():
        qemu = qemu / "qemu"
    build = qemu / "build"
    if not (build / "build.ninja").exists():
        die(f"no build in {qemu}: run build.sh first")
    clippy, rustc = output("clippy-driver", "--version"), output("rustc", "--version")
    # rustup has a stand-in for a rustfmt it has not installed, which exits 1 as a finding does
    output("rustfmt", "--version")
    for tool in clippy, output("rustdoc", "--version"):
        if release(tool) != release(rustc) or not release(tool):
            die(f"{tool.strip()} is not of {rustc.strip()}")

    models = qemu / "rust/hw/airoha"
    sources = sorted(str(p) for p in models.rglob("*.rs"))
    found = crates(build)
    # the tree has a copy of the models, and ninja puts qemu_io.rs beside what bindgen makes: a second one
    ours = here.parent / "rust/hw/airoha"
    copies = {p.relative_to(ours): models / p.relative_to(ours) for p in ours.rglob("*.rs")}
    made = [(ours / os.path.basename(a), build / a) for args in found.values() for a in args
            if "/structured/" in a and a.endswith(".rs")]
    for a, b in [(ours / p, b) for p, b in copies.items()] + made:
        if not b.exists() or a.read_bytes() != b.read_bytes():
            die(f"{b} is not {a}: run build.sh again")
    if len(copies) != len(sources):
        die(f"{models} has files that {ours} does not: run build.sh again")
    roots = [p for p in sources if os.path.basename(p) == "lib.rs" or os.path.dirname(p) == str(models)]
    if len(found) != len(roots) or not roots:
        die(f"{len(roots)} crates in {models}, and ninja builds {sorted(found)}")
    fuzz = sorted((here / "fuzz").glob("*.rs"))
    # the checkout's files, for QEMU's rustfmt.toml wants a nightly rustfmt, and with no settings of a folder above it
    rc = subprocess.run(["rustfmt", "--check", "--edition", "2021", "--config-path", os.devnull,
                         *(str(ours / p) for p in sorted(copies)), *(str(p) for p in fuzz)]).returncode
    if rc not in (0, 1):
        die(f"rustfmt ended with {rc}")
    bad = rc == 1
    print("rustfmt:", "see above" if bad else f"clean ({len(copies) + len(fuzz)} files)")

    lints = ["-Dwarnings", *qemu_lints(qemu / "Cargo.toml"), "--cap-lints=forbid"]
    if int(release(clippy)) < 92:  # 1.85 takes the names in `(a[0], b) = ...` for new ones; 1.92 does not
        lints.append("-Aclippy::shadow_unrelated")
    doc_lints = ["-Dwarnings", *qemu_lints(qemu / "Cargo.toml", for_rustdoc=True), "--document-private-items"]
    env = {**os.environ, "CLIPPY_CONF_DIR": str(qemu)}
    with tempfile.TemporaryDirectory() as tmp, concurrent.futures.ThreadPoolExecutor(4) as pool:
        def check(job):
            tool, name = job
            # a later --out-dir or --emit does not replace an earlier one
            if tool == "clippy":
                args = without(found[name], ("-o", "--out-dir", "--emit", "--cap-lints"), ())
                cmd = ["clippy-driver", *args, *lints, "--emit=metadata", f"--out-dir={tmp}"]
            else:  # it needs nothing of code generation, and has no -g or -l
                args = without(found[name], ("-o", "--out-dir", "--emit", "--cap-lints", "-C", "-l"), ("-g",))
                args = [a for a in args if not a.startswith(("-C", "-l"))]
                cmd = ["rustdoc", *args, *doc_lints, f"--out-dir={tmp}/{name}.doc"]
            return subprocess.run(cmd, cwd=build, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        jobs = [(tool, name) for tool in ("clippy", "rustdoc") for name in found]
        for (tool, name), r in zip(jobs, pool.map(check, jobs), strict=True):
            if r.returncode != 0 or r.stdout:
                bad = True
                print(r.stdout, end="", flush=True)
            if r.returncode not in (0, 1):
                die(f"{tool} ended with {r.returncode} on {name}")
            print(f"{tool} {name}:", "see above" if r.returncode != 0 or r.stdout else "clean")
    return bad


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, KeyError, ValueError) as e:  # the last two: a Cargo.toml that is not as expected
        die(repr(e))
