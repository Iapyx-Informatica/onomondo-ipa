#!/usr/bin/env python3
# Copyright (c) 2026 Onomondo ApS & sysmocom - s.f.m.c. GmbH & Iapyx Informatica Ltda. All rights reserved.
# SPDX-License-Identifier: AGPL-3.0-only
#
# Writes the test results of a CI run as a Markdown table, one row per build configuration, for the run's summary
# page ($GITHUB_STEP_SUMMARY).
#
# Usage: junit_summary.py <artifact dir>
#
# <artifact dir> holds the artifacts of the build-and-test jobs, one subdirectory per artifact:
#   junit-<configuration>/junit.xml       the ctest results, present whenever the tests ran
#   test-log-<configuration>/build.log    present only when the job failed
# A configuration with a build log but no results stopped before its tests ran, and its row says why.  One with
# both ran its tests, and if they passed, the job failed on compiler warnings.

import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def read_junit(path):
    """Counts and failed test names of one ctest JUnit file."""
    suite = ET.parse(path).getroot()
    cases = suite.findall("testcase")
    # ctest writes a test it could not start (a missing executable, say) as status="notrun" with a <skipped>
    # element, but counts it as a failure and fails the run: count it the way ctest does.  What is left under
    # <skipped> is a test that was meant to be skipped (DISABLED, SKIP_RETURN_CODE).
    failed = [c.get("name") for c in cases
              if c.find("failure") is not None or c.get("status") in ("fail", "notrun")]
    skipped = [c.get("name") for c in cases if c.find("skipped") is not None and c.get("name") not in failed]
    time = sum(float(c.get("time") or 0) for c in cases)
    return {"tests": len(cases), "failed": failed, "skipped": len(skipped), "time": time}


def stop_reason(build_log):
    """Why a configuration that has a build log but no results never got to its tests."""
    text = build_log.read_text(errors="replace")
    if "error:" in text or "Error " in text:
        return "build failed"
    if "warning:" in text:
        return "compiler warnings"
    return "stopped before the tests"


def main():
    root = Path(sys.argv[1])
    configs = {}
    for d in sorted(root.iterdir()) if root.is_dir() else []:
        for prefix in ("junit-", "test-log-"):
            if d.name.startswith(prefix):
                configs.setdefault(d.name[len(prefix):], {})[prefix] = d

    out = ["## Test results", ""]
    if not configs:
        out.append("No configuration produced any results.")
        print("\n".join(out))
        return

    out += ["| Configuration | Result | Tests | Passed | Failed | Skipped | Time |",
            "|---|---|--:|--:|--:|--:|--:|"]
    failures = []
    total = {"tests": 0, "passed": 0, "failed": 0}
    for name, dirs in sorted(configs.items()):
        junit = dirs.get("junit-", Path("/nonexistent")) / "junit.xml"
        if junit.is_file():
            r = read_junit(junit)
            passed = r["tests"] - len(r["failed"]) - r["skipped"]
            # The tests still run when the build warns, but the warnings fail the job: say so, or a red job would
            # show a green row.
            build_log = dirs.get("test-log-", Path("/nonexistent")) / "build.log"
            if r["failed"]:
                mark = "❌ failed"
            elif build_log.is_file() and "warning:" in build_log.read_text(errors="replace"):
                mark = "⚠️ passed, compiler warnings"
            else:
                mark = "✅ passed"
            out.append(f"| {name} | {mark} | {r['tests']} | {passed} | {len(r['failed'])} | {r['skipped']} "
                       f"| {r['time']:.1f} s |")
            total["tests"] += r["tests"]
            total["passed"] += passed
            total["failed"] += len(r["failed"])
            if r["failed"]:
                failures.append((name, r["failed"]))
        else:
            build_log = dirs.get("test-log-", Path("/nonexistent")) / "build.log"
            reason = stop_reason(build_log) if build_log.is_file() else "no results"
            out.append(f"| {name} | ⚠️ {reason} | – | – | – | – | – |")

    out += ["", f"**{total['passed']} of {total['tests']} test runs passed** across {len(configs)} configuration{'s' if len(configs) != 1 else ''}."]
    for name, names in failures:
        out += ["", f"Failed in **{name}**: " + ", ".join(f"`{n}`" for n in names)]
    print("\n".join(out))


if __name__ == "__main__":
    main()
