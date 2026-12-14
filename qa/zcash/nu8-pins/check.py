#!/usr/bin/env python3
"""NU8 consensus pin audit (case-72, case-176).

zcashd-compat must link the same consensus code as Zakura (decision D-6). This script
compares the consensus crates in zcashd-compat's Cargo.lock with those in Zakura's
Cargo.lock at ZAKURA_COMMIT, and exits 1 on any difference:

- every Common crate (source git+https://github.com/zakura-core/common, or a zakura-*
  crate from crates.io, where Common publishes its releases) must come from the same
  Common commit, or from crates.io with the same checksum, in both locks, and every
  crate that either lock takes from
  Common must resolve from Common with the same (version, commit) in both locks (whenever
  present in both);
- each crate in AUDITED that Common's crates depend on must resolve to the same set of
  (version, source, checksum) in both locks.

Only crates that Common's crates reach count, so zcashd-compat's own dependencies (for
example librustzcash's older secp256k1) do not fail the audit.

Move ZAKURA_COMMIT and ZAKURA_LOCK_SHA256 when zcashd-compat moves to a new Zakura release.
"""
import argparse
import hashlib
import http.client
import re
import sys
import time
import tomllib
import urllib.error
import urllib.request

# Zakura with Mainnet NU8 and ZIP 317 revision 3 (zakura-core/zakura#3002), Common 7.0.0-rc.1.
ZAKURA_COMMIT = "5ccb8cc8038e1c86d5c621ca030e88461daf5fce"
ZAKURA_LOCK_SHA256 = "375135efd0c9549715f513c7bc135a6c832a5f7999a5dbe4e66ea3b14ab85b2b"
ZAKURA_LOCK_URL = "https://raw.githubusercontent.com/zakura-core/zakura/{}/Cargo.lock"

CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
COMMON_SOURCE_RE = re.compile(
    r"^git\+https://github\.com/zakura-core/common(?:\.git)?(?:\?[^#]*)?#.+"
)
AUDITED = ("zpq-blake2-160", "blake2b_simd", "blake2s_simd", "secp256k1-sys")


def load(text):
    """Returns the packages of a Cargo.lock as a list of dicts."""
    return tomllib.loads(text)["package"]


def is_common(package):
    """Whether a package comes from Common's git repository or is a published zakura-* crate."""
    source = package.get("source") or ""
    return bool(COMMON_SOURCE_RE.match(source)) or (
        source == CRATES_IO and package.get("name", "").startswith("zakura-"))


def common_commit(package):
    """The commit of a git source, which Cargo.lock writes after '#', or "crates.io"."""
    if package["source"] == CRATES_IO:
        return "crates.io"
    return package["source"].rsplit("#", 1)[1]


def common_entry(package):
    """Normalized (version, origin) for a package expected to come from Common.

    A crates.io release is identified by its checksum, as a git source is by its commit.
    """
    if is_common(package):
        origin = common_commit(package)
        if origin == "crates.io":
            origin += ":" + (package.get("checksum") or "")
        return (package["version"], "common:" + origin)
    return (package["version"], package.get("source") or "<path>")


def fetch_zakura_lock(url, expected_sha256, attempts=3, backoff=2.0,
                      opener=urllib.request.urlopen, sleeper=time.sleep):
    """Downloads Zakura's Cargo.lock with retries and verifies its SHA-256 digest."""
    last_error = None
    for attempt in range(1, attempts + 1):
        try:
            with opener(url, timeout=60) as r:
                data = r.read()
            break
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError) as err:
            last_error = err
            if attempt == attempts:
                raise
            sleeper(backoff * attempt)
    else:
        raise last_error

    actual = hashlib.sha256(data).hexdigest()
    if actual != expected_sha256:
        raise ValueError(
            "Zakura Cargo.lock SHA-256 mismatch: got {}, expected {}".format(
                actual, expected_sha256))
    return data.decode("utf-8")


def resolve(packages, spec):
    """Returns the package that a Cargo.lock dependency string names.

    The string is "name", "name version" or "name version (source)".
    """
    parts = spec.split(" ", 2)
    candidates = [p for p in packages if p["name"] == parts[0]]
    if len(parts) > 1:
        candidates = [p for p in candidates if p["version"] == parts[1]]
    if len(parts) > 2:
        source = parts[2].strip("()")
        candidates = [p for p in candidates if p.get("source") == source]
    if len(candidates) != 1:
        raise ValueError("Cargo.lock dependency {!r} matches {} packages".format(spec, len(candidates)))
    return candidates[0]


def common_closure(packages):
    """Returns every package that Common's crates reach, Common's crates included."""
    seen = {}
    stack = [p for p in packages if is_common(p)]
    while stack:
        p = stack.pop()
        key = (p["name"], p["version"], p.get("source"))
        if key in seen:
            continue
        seen[key] = p
        stack.extend(resolve(packages, d) for d in p.get("dependencies", []))
    return list(seen.values())


def audit(zcashd, zakura):
    """Returns the differences between two parsed lockfiles, as lines of text."""
    problems = []

    zcashd_common = [p for p in zcashd if is_common(p)]
    zakura_common = [p for p in zakura if is_common(p)]
    if not zcashd_common:
        problems.append("zcashd-compat's Cargo.lock has no Common crate")
    if not zakura_common:
        problems.append("Zakura's Cargo.lock has no Common crate")
    zcashd_commits = {common_commit(p) for p in zcashd_common}
    zakura_commits = {common_commit(p) for p in zakura_common}
    if zcashd_commits != zakura_commits:
        problems.append("Common commit: zcashd-compat {} != Zakura {}".format(
            sorted(zcashd_commits), sorted(zakura_commits)))

    common_names = {p["name"] for p in zcashd_common} | {p["name"] for p in zakura_common}
    for name in sorted(common_names):
        ours_pkgs = [p for p in zcashd if p["name"] == name]
        theirs_pkgs = [p for p in zakura if p["name"] == name]
        if ours_pkgs and theirs_pkgs:
            ours = {common_entry(p) for p in ours_pkgs}
            theirs = {common_entry(p) for p in theirs_pkgs}
            if ours != theirs:
                problems.append("{}: zcashd-compat {} != Zakura {}".format(
                    name, sorted(ours), sorted(theirs)))
            elif any(not is_common(p) for p in ours_pkgs + theirs_pkgs):
                problems.append("{}: non-Common package in both locks {}".format(
                    name, sorted(ours)))
        else:
            for label, pkgs in (("zcashd-compat", ours_pkgs), ("Zakura", theirs_pkgs)):
                non_common = [p for p in pkgs if not is_common(p)]
                if non_common:
                    problems.append("{}: {} has non-Common package(s) {}".format(
                        name, label, sorted(common_entry(p) for p in non_common)))

    zcashd_reach = common_closure(zcashd)
    zakura_reach = common_closure(zakura)
    for name in AUDITED:
        ours = {(p["version"], p.get("source") or "", p.get("checksum") or "")
                for p in zcashd_reach if p["name"] == name}
        theirs = {(p["version"], p.get("source") or "", p.get("checksum") or "")
                  for p in zakura_reach if p["name"] == name}
        if not ours and not theirs:
            problems.append("{}: Common reaches it in neither lock".format(name))
        elif ours != theirs:
            problems.append("{}: zcashd-compat {} != Zakura {}".format(name, sorted(ours), sorted(theirs)))
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--zcashd-lock", default="Cargo.lock",
                        help="zcashd-compat's Cargo.lock (default: ./Cargo.lock)")
    parser.add_argument("--zakura-lock",
                        help="Zakura's Cargo.lock at ZAKURA_COMMIT (default: download it)")
    args = parser.parse_args()

    with open(args.zcashd_lock, "rb") as f:
        zcashd = load(f.read().decode("utf-8"))
    if args.zakura_lock:
        with open(args.zakura_lock, "rb") as f:
            zakura_text = f.read().decode("utf-8")
    else:
        zakura_text = fetch_zakura_lock(
            ZAKURA_LOCK_URL.format(ZAKURA_COMMIT), ZAKURA_LOCK_SHA256)
    zakura = load(zakura_text)

    problems = audit(zcashd, zakura)
    if problems:
        print("NU8 pin audit against Zakura {} FAILED:".format(ZAKURA_COMMIT))
        for line in problems:
            print("  " + line)
        return 1
    commit = common_commit(next(p for p in zcashd if is_common(p)))
    print("NU8 pin audit against Zakura {}: Common {}, {} match.".format(
        ZAKURA_COMMIT, commit, ", ".join(AUDITED)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
