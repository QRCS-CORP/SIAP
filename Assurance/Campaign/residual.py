"""/* 2025-2026 Quantum Resistant Cryptographic Solutions Corporation
 * All Rights Reserved.
 *
 * NOTICE:
 * This software and all accompanying materials are the exclusive property of
 * Quantum Resistant Cryptographic Solutions Corporation (QRCS). The intellectual
 * and technical concepts contained herein are proprietary to QRCS and are
 * protected under applicable Canadian, U.S., and international copyright,
 * patent, and trade secret laws.
 *
 * CRYPTOGRAPHIC ALGORITHMS AND IMPLEMENTATIONS:
 * - This software includes implementations of cryptographic primitives and
 *   algorithms that are standardized or in the public domain, such as AES
 *   and SHA-3, which are not proprietary to QRCS.
 * - This software also includes cryptographic primitives, constructions, and
 *   algorithms designed by QRCS, including but not limited to RCS, SCB, CSX, QMAC, and
 *   related components, which are proprietary to QRCS.
 * - All source code, implementations, protocol compositions, optimizations,
 *   parameter selections, and engineering work contained in this software are
 *   original works of QRCS and are protected under this license.
 *
 * LICENSE AND USE RESTRICTIONS:
 * - This software is licensed under the Quantum Resistant Cryptographic Solutions
 *   Public Research and Evaluation License (QRCS-PREL), 2025-2026.
 * - Permission is granted solely for non-commercial evaluation, academic research,
 *   cryptographic analysis, interoperability testing, and feasibility assessment.
 * - Commercial use, production deployment, commercial redistribution, or
 *   integration into products or services is strictly prohibited without a
 *   separate written license agreement executed with QRCS.
 * - Licensing and authorized distribution are solely at the discretion of QRCS.
 *
 * EXPERIMENTAL CRYPTOGRAPHY NOTICE:
 * Portions of this software may include experimental, novel, or evolving
 * cryptographic designs. Use of this software is entirely at the user's risk.
 *
 * DISCLAIMER:
 * THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE, SECURITY, OR NON-INFRINGEMENT. QRCS DISCLAIMS ALL
 * LIABILITY FOR ANY DIRECT, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
 * ARISING FROM THE USE OR MISUSE OF THIS SOFTWARE.
 *
 * FULL LICENSE:
 * This software is subject to the Quantum Resistant Cryptographic Solutions
 * Public Research and Evaluation License (QRCS-PREL), 2025-2026. The complete license terms
 * are provided in the accompanying LICENSE file or at https://www.qrcscorp.ca.
 *
 * Written by: John G. Underhill
 * Contact: contact@qrcscorp.ca
 */"""

DESCRIPTION = "Check an inert SIAP job contract or a separately retained package."

import argparse
import hashlib
import json
from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
REGISTER = ROOT / "Assurance/campaign.json"
REGISTER_SHA256 = "f1ba353d0d66f9e3a4f30334031f817b2ea4c57271011bc19afa58f0b34dd7b9"
FREEZE = "20d01417ccf7cbff0237058258b8b43e34537383ebaf7740c33af5b8d6b63f3f"


def require(condition, message):
    """Reject partial, duplicate or inconsistent inputs without changing them."""
    if not condition:
        raise ValueError(message)


def digest(path):
    """Return the digest of the exact bytes of a regular file."""
    require(path.is_file() and not path.is_symlink(), "Expected regular file " + path.name)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(pairs):
    """Disallow ambiguous JSON objects with duplicate field names."""
    result = dict(pairs)
    require(len(result) == len(pairs), "Duplicate JSON field")
    return result


def read_json(path):
    """Read a UTF-8 JSON record, rejecting non-standard numeric literals."""
    def invalid(_):
        raise ValueError("Non-finite JSON literal")

    with path.open(encoding="utf-8") as stream:
        return json.load(stream, object_pairs_hook=unique, parse_constant=invalid)


def contract(name, minutes):
    """Check the original frozen objects and select one job without resolving a command."""
    require(digest(REGISTER) == REGISTER_SHA256, "Review the changed campaign before reuse")
    data = read_json(REGISTER)
    plan = data["residual_execution_manifest"]
    expected = plan.pop("sha256")
    canonical = json.dumps(plan, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    require(hashlib.sha256(canonical.encode()).hexdigest() == expected == FREEZE, "Freeze mismatch")
    require(plan["frozen"] and not plan["dispatch_authorized"] and not plan["dispatched"]
            and plan["workflow"] is None and plan["private_jobs"] == plan["ready_jobs"] == 0
            and plan["resource_budget"]["authorized_runner_minutes"] == 0, "Invalid hold")
    require(data["acceptance"]["engineering_audit"] == "closed"
            and data["acceptance"]["disposition"] == "scoped_accepted"
            and data["reconciliation"]["codeql_receipts"]["review_status"] == "pending",
            "Decision changed")
    for path, value in plan["inputs_sha256"].items():
        require(digest(ROOT / path) == value, "Frozen input changed " + path)
    completed = data["execution_results"]
    require(completed["status"] == "complete" and completed["public_run_id"] == plan["prior_run_id"]
            and completed["manifest_sha256"] == plan["prior_manifest_sha256"], "Prior plan mismatch")
    jobs = plan["jobs"]
    names = {row["job_id"] for row in jobs}
    require(len(names) == len(jobs) == plan["job_count"] == 6 and name in names, "Invalid selection")
    require(sum(row["resource_limits"]["timeout_minutes"] for row in jobs)
            == plan["resource_budget"]["maximum_runner_minutes"], "Budget mismatch")
    labels = [label for row in jobs for label in row["test_ids"]]
    prior = {label for row in data["jobs"] for label in row["test_ids"]}
    require(len(set(labels)) == len(labels) and prior.isdisjoint(labels), "Duplicate observation")
    job = next(row for row in jobs if row["job_id"] == name)
    limits = job["resource_limits"]
    require(job["command"] is None and job["execution_status"] == "blocked"
            and job["run_id"] is None and job["actual_job_id"] is None, "Job no longer staged")
    require(job["baseline"] == plan["baseline"] and job["profiles"] == [256, 512]
            and job["runner"] == "ubuntu-24.04" and job["architecture"] == "x86_64",
            "Baseline mismatch")
    require(limits["timeout_minutes"] == minutes and limits["maximum_attempts"] == 1
            and limits["artifact_retention_days"] == 30, "Resource mismatch")
    ledger = read_json(ROOT / "Assurance/hosted.json")
    return job, {row["id"] for row in ledger["runs"]}, {row["job_id"] for row in ledger["jobs"]}


def review_bundle(folder, job, prior, prior_jobs):
    """Check a job's flat, already retained evidence directory. Never assign a verdict."""
    name = job["job_id"]
    require(folder.is_dir() and not folder.is_symlink(), "Evidence directory unavailable")
    expected = {Path(p).name for p in job["artifact_paths"]}
    require({p.name for p in folder.iterdir()} == expected, "Missing or unregistered files")
    require(all(p.is_file() and not p.is_symlink() for p in folder.iterdir()), "Invalid file type")
    listed = set()
    for line in (folder / "SHA256SUMS").read_text(encoding="ascii").splitlines():
        item = re.fullmatch(r"([0-9a-f]{64})  ([a-z0-9.-]+)", line)
        require(item is not None, "Invalid SHA256SUMS entry")
        value, member = item.groups()
        require(member in expected and member not in listed, "Duplicate or unexpected member")
        require(digest(folder / member) == value, "Member digest mismatch " + member)
        listed.add(member)
    require(listed == expected - {"SHA256SUMS"}, "Incomplete evidence digests")
    for member in sorted(listed):
        if member.endswith(".json"):
            payload = read_json(folder / member)
            require(isinstance(payload, (list, dict)) and payload, "Missing record " + member)
    require((folder / "transcript.log").stat().st_size > 0, "Empty transcript")
    info = read_json(folder / "provenance.json")
    require(type(info["attempt"]) is int and info["repository"] == "QRCS-CORP/SIAP" and info["manifest_sha256"] == FREEZE
            and info["job_id"] == name and info["baseline"] == job["baseline"]
            and info["profiles"] == job["profiles"] and info["attempt"] == 1,
            "Incorrect provenance")
    require(all(type(info[k]) is int and info[k] > 0 for k in ("run_id", "actual_job_id"))
            and info["run_id"] not in prior and info["actual_job_id"] not in prior_jobs, "Missing or historical run identity")
    require(info["runner"] == job["runner"] and info["architecture"] == job["architecture"],
            "Runner mismatch")
    for tool, pin in job["tool_version"].items():
        actual = info["tool_version"][tool]
        require(isinstance(actual, str) and actual.strip() and (pin is None or actual == pin),
                "Missing or incompatible version for " + tool)
    disposition = read_json(folder / "disposition.json")
    require(disposition["job_id"] == name and disposition["property_ids"] == job["property_ids"]
            and disposition["test_ids"] == job["test_ids"], "Evidence attribution mismatch")
    require(isinstance(disposition["profiles"], dict) and set(disposition["profiles"]) == {"256", "512"}
            and all(disposition["profiles"].values()), "Missing profile dispositions")


def main():
    """Read one frozen contract, optionally checking a retained evidence directory."""
    parser = argparse.ArgumentParser(description=DESCRIPTION)
    parser.add_argument("job")
    parser.add_argument("minutes", type=int)
    parser.add_argument("--bundle", type=Path, help="Unpacked evidence/<job> directory")
    args = parser.parse_args()
    job, prior, prior_jobs = contract(args.job, args.minutes)
    if args.bundle is not None:
        review_bundle(args.bundle, job, prior, prior_jobs)
    print(json.dumps({"job_id": job["job_id"], "execution_status": "blocked",
                      "contract_sha256": FREEZE, "bundle_checked": args.bundle is not None,
                      "analytical_disposition": None, "dispatch_authorized": False}))


if __name__ == "__main__":
    main()
