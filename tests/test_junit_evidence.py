"""Use tiny in-memory unittest cases to check the report's outcome semantics."""

import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import xml.etree.ElementTree as ET

from tools.run_tests import JUnitResult


class JUnitEvidenceTests(unittest.TestCase):
    def report(self, suite):
        result = unittest.TextTestRunner(stream=io.StringIO(), resultclass=JUnitResult).run(suite)
        with TemporaryDirectory() as output:
            path = Path(output) / "evidence.xml"
            result.write_junit(path)
            report = ET.parse(path).getroot()
            with self.assertRaises(FileExistsError):
                result.write_junit(path)
        return result, report

    def test_explicit_and_unexpected_outcomes(self):
        class Fixture(unittest.TestCase):
            def test_pass(self):
                pass

            @unittest.skip("example skip")
            def test_skip(self):
                pass

            @unittest.expectedFailure
            def test_expected_failure(self):
                self.fail("synthetic message should stay out of XML")

            @unittest.expectedFailure
            def test_unexpected_success(self):
                pass

            def test_error(self):
                raise ValueError("synthetic error message should stay out of XML")

        result, report = self.report(unittest.defaultTestLoader.loadTestsFromTestCase(Fixture))
        statuses = {row.get("name"): [child.tag for child in row] for row in report}
        self.assertEqual(statuses, {
            "test_pass": [], "test_skip": ["skipped"], "test_expected_failure": ["skipped"],
            "test_unexpected_success": ["failure"], "test_error": ["error"],
        })
        self.assertTrue(result.has_passing_test)
        self.assertFalse(result.wasSuccessful())
        self.assertNotIn("message should stay out", ET.tostring(report, encoding="unicode"))

    def test_the_parent_keeps_the_strongest_subtest_outcome(self):
        class Fixture(unittest.TestCase):
            def test_mixed(self):
                with self.subTest(case="skip"):
                    self.skipTest("synthetic subtest")
                with self.subTest(case="fail"):
                    self.fail("synthetic subtest failure")
                with self.subTest(case="error"):
                    raise ValueError("synthetic subtest error")

            def test_partial_skip(self):
                with self.subTest(case="passes"):
                    self.assertTrue(True)
                with self.subTest(case="skips"):
                    self.skipTest("synthetic subtest")

        result, report = self.report(unittest.defaultTestLoader.loadTestsFromTestCase(Fixture))
        self.assertEqual({row.get("name"): row[0].tag for row in report}, {
            "test_mixed": "error", "test_partial_skip": "skipped",
        })
        self.assertEqual(report.attrib, {"name": "unittest", "tests": "2",
                                         "failures": "0", "errors": "1", "skipped": "1"})
        self.assertFalse(result.has_passing_test)

    def test_setup_error_has_a_record_even_without_a_started_test(self):
        class Fixture(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                raise RuntimeError("synthetic setup error")

            def test_not_reached(self):
                pass

        result, report = self.report(unittest.defaultTestLoader.loadTestsFromTestCase(Fixture))
        self.assertEqual(result.testsRun, 0)
        self.assertEqual(report.get("errors"), "1")
        self.assertEqual(report.get("tests"), "1")
        self.assertEqual(report[0][0].tag, "error")
        self.assertFalse(result.has_passing_test)

    def test_empty_and_all_skipped_suites_supply_no_passing_evidence(self):
        class Fixture(unittest.TestCase):
            @unittest.skip("synthetic skip")
            def test_skip(self):
                pass

        for suite, count in ((unittest.TestSuite(), "0"), (unittest.TestSuite([Fixture("test_skip")]), "1")):
            with self.subTest(count=count):
                result, report = self.report(suite)
                self.assertEqual(report.get("tests"), count)
                self.assertEqual(report.get("skipped"), count)
                self.assertFalse(result.has_passing_test)
