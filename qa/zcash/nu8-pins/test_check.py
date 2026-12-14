#!/usr/bin/env python3
"""Tests for check.py: each kind of pin drift must fail the audit."""
import hashlib
import io
import unittest
import urllib.error

from check import audit, fetch_zakura_lock, is_common, load

COMMON = "git+https://github.com/zakura-core/common.git?rev={0}#{0}"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"


def lock(commit="aaaa", zpq="0.4.0-rc.2", extra="", transparent_source=None,
         zpq_source=REGISTRY, zpq_checksum="default", common_source=None, common_checksum="c"):
    """A Cargo.lock with two Common crates and the four audited crypto crates."""
    common_url = COMMON.format(commit) if common_source is None else common_source
    p_checksum_line = 'checksum = "{}-p"\n'.format(common_checksum) if common_url == REGISTRY else ""
    t_src = common_url if transparent_source is None else transparent_source
    t_source_line = 'source = "{}"\n'.format(t_src) if t_src else ""
    if t_src == REGISTRY:
        t_source_line += 'checksum = "{}-t"\n'.format(common_checksum)
    zpq_source_line = 'source = "{}"\n'.format(zpq_source) if zpq_source else ""
    if zpq_checksum == "default":
        zpq_checksum = "z-{}".format(zpq) if zpq_source == REGISTRY else None
    zpq_checksum_line = 'checksum = "{}"\n'.format(zpq_checksum) if zpq_checksum is not None else ""
    return load("""
version = 4

[[package]]
name = "zakura-primitives"
version = "0.28.0"
source = "{common}"
{p_checksum}dependencies = ["zakura-transparent 7.0.0-alpha.5"]

[[package]]
name = "zakura-transparent"
version = "7.0.0-alpha.5"
{t_source}dependencies = ["zpq-blake2-160", "blake2b_simd", "blake2s_simd", "secp256k1-sys 0.14.1"]

[[package]]
name = "zpq-blake2-160"
version = "{zpq}"
{zpq_source}{zpq_checksum}
[[package]]
name = "blake2b_simd"
version = "1.0.4"
source = "{registry}"
checksum = "b"

[[package]]
name = "blake2s_simd"
version = "1.0.4"
source = "{registry}"
checksum = "s"

[[package]]
name = "secp256k1-sys"
version = "0.14.1"
source = "{registry}"
checksum = "k14"
{extra}""".format(
        common=common_url,
        p_checksum=p_checksum_line,
        t_source=t_source_line,
        registry=REGISTRY,
        zpq=zpq,
        zpq_source=zpq_source_line,
        zpq_checksum=zpq_checksum_line,
        extra=extra,
    ))


class CheckTest(unittest.TestCase):
    def test_identical_locks_pass(self):
        self.assertEqual(audit(lock(), lock()), [])

    def test_common_from_crates_io_with_the_same_checksums_passes(self):
        self.assertEqual(audit(lock(common_source=REGISTRY), lock(common_source=REGISTRY)), [])

    def test_common_from_crates_io_with_another_checksum_fails(self):
        problems = audit(lock(common_source=REGISTRY, common_checksum="x"), lock(common_source=REGISTRY))
        self.assertTrue(any("zakura-primitives" in p for p in problems), problems)

    def test_another_common_commit_fails(self):
        self.assertTrue(audit(lock(commit="bbbb"), lock()))

    def test_another_bonsai_version_fails(self):
        self.assertTrue(audit(lock(zpq="0.4.0-rc.1"), lock()))

    def test_a_dependency_outside_common_does_not_count(self):
        own = """
[[package]]
name = "librustzcash"
version = "0.2.0"
dependencies = ["secp256k1-sys 0.10.1"]

[[package]]
name = "secp256k1-sys"
version = "0.10.1"
source = "{}"
checksum = "k10"
""".format(REGISTRY)
        self.assertEqual(audit(lock(extra=own), lock()), [])

    def test_is_common_anchored(self):
        for valid in (
            "git+https://github.com/zakura-core/common.git?rev=aaaa#aaaa",
            "git+https://github.com/zakura-core/common.git#aaaa",
            "git+https://github.com/zakura-core/common?rev=aaaa#aaaa",
            "git+https://github.com/zakura-core/common#aaaa",
        ):
            self.assertTrue(is_common({"source": valid}), valid)
        for invalid in (
            "git+https://github.com/zakura-core/common-fork.git?rev=aaaa#aaaa",
            "git+https://github.com/attacker/common.git?from=zakura-core/common#aaaa",
            "git+https://github.com/zakura-core/common.git",
            REGISTRY,
            "",
            None,
        ):
            pkg = {} if invalid is None else {"source": invalid}
            self.assertFalse(is_common(pkg), repr(invalid))

    def test_common_crate_from_registry_fails(self):
        problems = audit(lock(transparent_source=REGISTRY), lock())
        self.assertTrue(any("zakura-transparent" in p for p in problems), problems)

    def test_common_crate_from_fork_url_fails(self):
        for fork in (
            "git+https://github.com/attacker/common.git?rev=aaaa#aaaa",
            "git+https://github.com/zakura-core/common-fork.git?rev=aaaa#aaaa",
        ):
            problems = audit(lock(transparent_source=fork), lock())
            self.assertTrue(any("zakura-transparent" in p for p in problems), (fork, problems))

    def test_common_crate_as_path_dependency_fails(self):
        problems = audit(lock(transparent_source=""), lock())
        self.assertTrue(any("zakura-transparent" in p for p in problems), problems)

    def test_zakura_common_crate_mismatch_in_reverse_direction_fails(self):
        problems = audit(lock(), lock(transparent_source=REGISTRY))
        self.assertTrue(any("zakura-transparent" in p for p in problems), problems)

    def test_duplicate_common_crate_fails(self):
        dup = """
[[package]]
name = "zakura-transparent"
version = "7.0.0-alpha.4"
source = "{}"
""".format(REGISTRY)
        problems = audit(lock(extra=dup), lock())
        self.assertTrue(any("zakura-transparent" in p for p in problems), problems)

    def test_audited_crate_git_override_same_version_fails(self):
        git_a = "git+https://github.com/zakura-core/bonsai.git?rev=1111#1111"
        git_b = "git+https://github.com/zakura-core/bonsai.git?rev=2222#2222"
        problems = audit(
            lock(zpq_source=git_a, zpq_checksum=None),
            lock(zpq_source=git_b, zpq_checksum=None),
        )
        self.assertTrue(any("zpq-blake2-160" in p for p in problems), problems)

    def test_audited_crate_path_override_same_version_fails(self):
        problems = audit(lock(zpq_source="", zpq_checksum=None), lock())
        self.assertTrue(any("zpq-blake2-160" in p for p in problems), problems)

    def test_audited_crate_mixed_none_and_str_checksums_no_typeerror(self):
        # One lock reaches both a registry copy (with checksum) and a git/path copy
        # (without checksum); sorting the diff must not raise TypeError.
        extra = """
[[package]]
name = "zakura-extra"
version = "0.1.0"
source = "{common}"
dependencies = ["zpq-blake2-160 0.4.0-rc.2 ({git})"]

[[package]]
name = "zpq-blake2-160"
version = "0.4.0-rc.2"
source = "{git}"
""".format(
            common=COMMON.format("aaaa"),
            git="git+https://github.com/zakura-core/bonsai.git?rev=1111#1111",
        )
        ours = load("""
version = 4

[[package]]
name = "zakura-primitives"
version = "0.28.0"
source = "{common}"
dependencies = ["zakura-transparent 7.0.0-alpha.5"]

[[package]]
name = "zakura-transparent"
version = "7.0.0-alpha.5"
source = "{common}"
dependencies = [
    "zpq-blake2-160 0.4.0-rc.2 ({registry})",
    "blake2b_simd",
    "blake2s_simd",
    "secp256k1-sys 0.14.1",
]

[[package]]
name = "zpq-blake2-160"
version = "0.4.0-rc.2"
source = "{registry}"
checksum = "z-0.4.0-rc.2"

[[package]]
name = "blake2b_simd"
version = "1.0.4"
source = "{registry}"
checksum = "b"

[[package]]
name = "blake2s_simd"
version = "1.0.4"
source = "{registry}"
checksum = "s"

[[package]]
name = "secp256k1-sys"
version = "0.14.1"
source = "{registry}"
checksum = "k14"
{extra}""".format(common=COMMON.format("aaaa"), registry=REGISTRY, extra=extra))
        problems = audit(ours, lock())
        self.assertTrue(any("zpq-blake2-160" in p for p in problems), problems)

    def test_fetch_zakura_lock_retries_and_verifies_sha256(self):
        payload = b'version = 4\n'
        digest = hashlib.sha256(payload).hexdigest()
        calls = []
        sleeps = []

        def flaky_opener(url, timeout=60):
            calls.append(url)
            if len(calls) < 3:
                raise urllib.error.URLError("transient")
            return io.BytesIO(payload)

        text = fetch_zakura_lock(
            "https://example.invalid/Cargo.lock",
            digest,
            attempts=3,
            backoff=1.0,
            opener=flaky_opener,
            sleeper=sleeps.append,
        )
        self.assertEqual(text, payload.decode("utf-8"))
        self.assertEqual(len(calls), 3)
        self.assertEqual(sleeps, [1.0, 2.0])

    def test_fetch_zakura_lock_sha256_mismatch_raises(self):
        payload = b'version = 4\n'
        with self.assertRaises(ValueError):
            fetch_zakura_lock(
                "https://example.invalid/Cargo.lock",
                "0" * 64,
                opener=lambda url, timeout=60: io.BytesIO(payload),
                sleeper=lambda _: None,
            )

    def test_fetch_zakura_lock_exhausts_retries(self):
        calls = []

        def always_fail(url, timeout=60):
            calls.append(url)
            raise urllib.error.URLError("down")

        with self.assertRaises(urllib.error.URLError):
            fetch_zakura_lock(
                "https://example.invalid/Cargo.lock",
                "0" * 64,
                attempts=3,
                backoff=0.5,
                opener=always_fail,
                sleeper=lambda _: None,
            )
        self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main()
