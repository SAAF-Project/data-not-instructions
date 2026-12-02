"""Run the existing unittest suite and write a JUnit report using the standard library."""

import argparse
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET


@dataclass
class Case:
    identifier: str
    status: str = "unrecorded"


class JUnitResult(unittest.TextTestResult):
    severity = {"unrecorded": -1, "pass": 0, "skipped": 1, "failure": 2, "error": 3}

    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.cases = []
        self.current = None

    def startTest(self, test):
        super().startTest(test)
        self.current = Case(test.id())
        self.cases.append(self.current)

    def stopTest(self, test):
        super().stopTest(test)
        self.current = None

    def _record(self, test, status):
        case = self.current
        if case is None:
            # Class/module setup and discovery errors may have no started case.
            self.cases.append(Case(test.id(), status))
        elif self.severity[status] > self.severity[case.status]:
            case.status = status

    def addSuccess(self, test):
        super().addSuccess(test)
        self._record(test, "pass")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self._record(test, "failure")

    def addError(self, test, err):
        super().addError(test, err)
        self._record(test, "error")

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self._record(test, "skipped")

    def addExpectedFailure(self, test, err):
        super().addExpectedFailure(test, err)
        self._record(test, "skipped")

    def addUnexpectedSuccess(self, test):
        super().addUnexpectedSuccess(test)
        self._record(test, "failure")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            status = "failure" if issubclass(err[0], test.failureException) else "error"
            self._record(test, status)

    def write_junit(self, path):
        counts = Counter(case.status for case in self.cases)
        suite = ET.Element("testsuite", {
            "name": "unittest", "tests": str(len(self.cases)),
            "failures": str(counts["failure"]), "errors": str(counts["error"]),
            "skipped": str(counts["skipped"] + counts["unrecorded"]),
        })
        for case in self.cases:
            classname, _, name = case.identifier.rpartition(".")
            element = ET.SubElement(suite, "testcase", classname=classname, name=name)
            if case.status != "pass":
                status = "skipped" if case.status == "unrecorded" else case.status
                ET.SubElement(element, status)
        with path.open("xb") as target:
            ET.ElementTree(suite).write(target, encoding="utf-8", xml_declaration=True)

    @property
    def has_passing_test(self):
        return any(case.status == "pass" for case in self.cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--junit", type=Path, required=True, help="New report file outside the checkout")
    parser.add_argument("--test-directory", type=Path, default=Path("tests"),
                        help="Directory for unittest discovery, relative to the checkout")
    args = parser.parse_args()
    workspace = Path.cwd()
    test_directory = (workspace / args.test_directory).resolve()
    if args.test_directory.is_absolute() or not test_directory.is_relative_to(workspace):
        parser.error("--test-directory must stay within the checkout")
    if not test_directory.is_dir():
        parser.error("--test-directory must name an existing directory")
    suite = unittest.defaultTestLoader.discover(str(test_directory))
    result = unittest.TextTestRunner(verbosity=2, resultclass=JUnitResult).run(suite)
    result.write_junit(args.junit)
    if not result.wasSuccessful():
        return 1
    if not result.has_passing_test:
        print("No passing test was observed. The suite cannot supply passing evidence.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
