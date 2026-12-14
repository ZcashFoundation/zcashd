#!/usr/bin/env python3
"""Tests for compare.py, with NU7 and NU8 rows: in particular, a dump that leaves values out must
not pass."""
import os
import tempfile
import unittest

from compare import compare, load


def dump(*records):
    """A dump with the given (scenario, quantity, key, height, value) records, as load() returns it."""
    recs = {}
    for scenario, quantity, key, height, value in records:
        recs.setdefault((scenario, quantity, key), {})[height] = value
    return recs


class CompareTest(unittest.TestCase):
    def test_identical_dumps_match(self):
        a = dump(("s", "expected_bits", "", 1, "0x1"), ("s", "branch_id", "", 0, "0xa"))
        self.assertEqual(compare(a, a), ([], []))

    def test_a_series_only_one_side_has_differs(self):
        diffs, _ = compare({}, dump(("s", "expected_bits", "", 1, "0x1")))
        self.assertEqual(len(diffs), 1)

    def test_a_height_only_one_side_has_differs(self):
        a = dump(("s", "expected_bits", "", 1, "0x1"))
        b = dump(("s", "expected_bits", "", 1, "0x1"), ("s", "expected_bits", "", 2, "0x2"))
        diffs, _ = compare(a, b)
        self.assertEqual(len(diffs), 1)

    def test_change_points_must_start_at_the_same_height(self):
        diffs, _ = compare(dump(("s", "branch_id", "", 5, "0xa")), dump(("s", "branch_id", "", 0, "0xa")))
        self.assertEqual(len(diffs), 1)

    def test_adjacent_funding_stream_ranges_are_one_range(self):
        a = dump(("s", "funding_stream_ranges", "Deferred", None, "2976000..3396000,3536500..4497948"))
        b = dump(("s", "funding_stream_ranges", "Deferred", None, "2976000..3396000,3536500..4465026,4465026..4497948"))
        self.assertEqual(compare(a, b), ([], []))
        c = dump(("s", "funding_stream_ranges", "Deferred", None, "2976000..3396000,3536500..4465026,4465027..4497948"))
        diffs, _ = compare(a, c)
        self.assertEqual(len(diffs), 1)

    def test_duplicate_records_are_refused(self):
        record = '{"scenario": "s", "quantity": "expected_bits", "key": "", "height": 1, "value": "0x1"}\n'
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as f:
            f.write(record + record.replace("0x1", "0x2"))
        try:
            with self.assertRaises(SystemExit):
                load(f.name)
        finally:
            os.unlink(f.name)

    def test_missing_against_a_height_without_a_record_differs(self):
        a = dump(("s", "tx_version_allowed", "v4", 1, "MISSING:x"), ("s", "tx_version_allowed", "v4", 2, "MISSING:x"))
        b = dump(("s", "tx_version_allowed", "v4", 1, "true"))
        diffs, notes = compare(a, b)
        self.assertEqual((len(diffs), len(notes)), (1, 1))

    def test_no_value_stands_for_a_missing_record(self):
        a = dump(("s", "expected_bits", "", 1, "0x1"), ("s", "expected_bits", "", 2, "ABSENT"))
        b = dump(("s", "expected_bits", "", 1, "0x1"))
        diffs, _ = compare(a, b)
        self.assertEqual(len(diffs), 1)

    def test_err_differs_even_when_both_sides_report_it(self):
        failed = dump(("s", "SCENARIO", "", None, "ERR:could not build"))
        diffs, _ = compare(failed, failed)
        self.assertEqual(len(diffs), 1)

    def test_missing_differs_for_other_quantities(self):
        a = dump(("s", "expected_bits", "", 1, "MISSING:no such function"))
        b = dump(("s", "expected_bits", "", 1, "0x1"))
        diffs, notes = compare(a, b)
        self.assertEqual((len(diffs), len(notes)), (1, 0))

    def test_missing_is_noted_not_counted(self):
        a = dump(("s", "tx_version_allowed", "v4", 1, "MISSING:no such function"))
        b = dump(("s", "tx_version_allowed", "v4", 1, "true"))
        diffs, notes = compare(a, b)
        self.assertEqual((len(diffs), len(notes)), (0, 1))

    def test_a_scenario_one_side_cannot_build_is_one_difference(self):
        a = dump(("testnet-B1", "SCENARIO", "", None, "ERR:no NU8 upgrade"))
        b = dump(("testnet-B1", "branch_id", "", 4479990, "0x77190ad9"),
                 ("testnet-B1", "lockbox_value", "1", 4479990, "0"),
                 ("testnet-B1", "nsm_reissuance_numerator", "", None, "1375"))
        diffs, _ = compare(a, b)
        self.assertEqual(len(diffs), 1)
        self.assertIn("3 series not compared", diffs[0])

    def test_a_failed_scenario_leaves_the_others_compared(self):
        a = dump(("testnet-B1", "SCENARIO", "", None, "ERR:no NU8 upgrade"),
                 ("regtest-R", "branch_id", "", 290, "0x77190ad9"))
        b = dump(("testnet-B1", "branch_id", "", 4479990, "0x77190ad9"),
                 ("regtest-R", "branch_id", "", 290, "0x77190ad9"), ("regtest-R", "branch_id", "", 300, "0x42e13092"))
        diffs, _ = compare(a, b)
        self.assertEqual(len(diffs), 2)
        self.assertTrue(any("regtest-R branch_id" in d for d in diffs))

    def test_a_missing_nu8_branch_id_change_differs(self):
        a = dump(("regtest-R", "branch_id", "", 290, "0x77190ad9"))
        b = dump(("regtest-R", "branch_id", "", 290, "0x77190ad9"), ("regtest-R", "branch_id", "", 300, "0x42e13092"))
        diffs, _ = compare(a, b)
        self.assertEqual(len(diffs), 1)
        self.assertIn("h=300: zcashd=0x77190ad9 zakura=0x42e13092", diffs[0])

    def test_lockbox_values_compare_per_lockbox(self):
        a = dump(("testnet-B1", "lockbox_value", "0", 4479990, "6249999"),
                 ("testnet-B1", "lockbox_value", "1", 4479990, "0"))
        b = dump(("testnet-B1", "lockbox_value", "0", 4479990, "6249999"),
                 ("testnet-B1", "lockbox_value", "1", 4479990, "0"), ("testnet-B1", "lockbox_value", "1", 4480000, "4166666"))
        diffs, _ = compare(a, b)
        self.assertEqual(len(diffs), 1)
        self.assertIn("lockbox_value [1]", diffs[0])

    def test_missing_v7_version_rule_is_noted_not_counted(self):
        a = dump(("testnet-real", "tx_version_allowed", "v7", 4726000, "true"))
        b = dump(("testnet-real", "tx_version_allowed", "v7", 4726000, "MISSING:no public function"))
        self.assertEqual(tuple(map(len, compare(a, b))), (0, 1))

    def test_missing_v7_coinbase_delta_differs(self):
        a = dump(("testnet-real", "v7_coinbase_delta", "10", 4726000, "MISSING:no v7 coinbase"))
        b = dump(("testnet-real", "v7_coinbase_delta", "10", 4726000, "26041660"))
        self.assertEqual(tuple(map(len, compare(a, b))), (1, 0))

    def test_quantity_err_differs_even_when_both_sides_report_it(self):
        failed = dump(("s", "expected_bits", "", 1, "ERR:context too short"))
        diffs, notes = compare(failed, failed)
        self.assertEqual((len(diffs), len(notes)), (1, 0))
        self.assertIn("ERR:context too short", diffs[0])

    def test_err_against_missing_on_tx_version_allowed_differs(self):
        a = dump(("s", "tx_version_allowed", "v7", 1, "ERR:failed"))
        b = dump(("s", "tx_version_allowed", "v7", 1, "MISSING:no public function"))
        self.assertEqual(tuple(map(len, compare(a, b))), (1, 0))
        self.assertEqual(tuple(map(len, compare(b, a))), (1, 0))

    def test_a_scenario_zakura_cannot_build_is_one_difference(self):
        a = dump(("testnet-B1", "branch_id", "", 4479990, "0x77190ad9"),
                 ("testnet-B1", "lockbox_value", "1", 4479990, "0"))
        b = dump(("testnet-B1", "SCENARIO", "", None, "ERR:unsupported network"))
        diffs, notes = compare(a, b)
        self.assertEqual((len(diffs), len(notes)), (1, 0))
        self.assertIn("zakura ERR:unsupported network", diffs[0])
        self.assertIn("2 series not compared", diffs[0])

    def test_scenario_err_at_non_null_height_formats_error_value(self):
        a = dump(("s", "SCENARIO", "", 1, "ERR:bad height"))
        b = dump(("s", "branch_id", "", 1, "0x42e13092"))
        diffs, _ = compare(a, b)
        self.assertEqual(len(diffs), 1)
        self.assertIn("zcashd ERR:bad height", diffs[0])
        self.assertNotIn("None", diffs[0])


if __name__ == "__main__":
    unittest.main()
