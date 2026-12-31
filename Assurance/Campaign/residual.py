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

DESCRIPTION = "Check SIAP readiness and custody records without authorizing execution."

import argparse
import hashlib
import os
import json
from pathlib import Path
import re
from zipfile import ZipFile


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
    original = data["execution_manifest"].copy()
    fingerprint = original.pop("sha256")
    prior_json = json.dumps([original, data["jobs"]], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    require(hashlib.sha256(prior_json.encode()).hexdigest() == fingerprint == plan["prior_manifest_sha256"],
            "Prior execution manifest mismatch")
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
    files = [path for row in jobs for path in row["artifact_paths"]]
    require(len(files) == len(set(files)) and all(
            Path(p).parent == Path("evidence") / row["job_id"] for row in jobs for p in row["artifact_paths"]),
            "Invalid artifact assignment")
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


# Verified production counts from the two retained PA-02 packages. The framing export
# supplies each denominator. Only the record driver contributes hits for siap.c.
# Each tuple holds total lines, total branch outcomes, covered lines, covered outcomes.
RETAINED = {
    "SIAP/logger.c": (183, 78, 0, 0),
    "SIAP/server.c": (368, 158, 0, 0),
    "SIAP/siap.c": (151, 50, 94, 18),
    "Server/appsrv.c": (426, 198, 4, 3),
}

# Coordinate fingerprints exclude hit counts. The server mapping differs by profile.
COORDINATES = {
    "SIAP/logger.c": "91a85eb44bd51d51eb9428260ec797fe16c0104b7f31af4bbcf705eb1cb5941a",
    "SIAP/server.c@256": "02ccba42cd40b0a021f533771ec22eb298413e6526a3111811c9b1c0c4fa64a0",
    "SIAP/server.c@512": "ab930a312b2e3427262d1a9cb319d6367bdd1cab59a6839ca7bdb609df17c4ce",
    "SIAP/siap.c": "a5edfce9105559898b50afe458d8d9d7d9cfce871884295f6ca1c7bdb84d988e",
    "Server/appsrv.c": "75bfcb72e82fad36ed147a14b0a839c24bc1d8b04775d83d340ed28e1a29087f",
}


def coordinates(unit):
    """Fingerprint source locations and mapping flags independently of measured hits."""
    segments = [v[:2] + v[3:] for v in unit["segments"]]
    edges = [v[:4] + v[6:] for v in unit["branches"]]
    layout = json.dumps([segments, edges], separators=(",", ":"))
    return hashlib.sha256(layout.encode()).hexdigest()


def production_counts(profile, export):
    """Account once for each file. Keep ambiguous overlaps and mapping changes unresolved."""
    require(export["version"] == "2.0.1" and len(export["data"]) == 1, "Unknown coverage layout")
    counts = dict(RETAINED)
    seen = set()
    unresolved = []
    for unit in export["data"][0]["files"]:
        path = unit["filename"]
        if "/Source/" not in path:
            continue
        name = path.rsplit("/Source/", 1)[1]
        if name not in counts:
            continue
        require(name not in seen, "Duplicate coverage for " + name)
        seen.add(name)
        mapping = COORDINATES.get(name, COORDINATES.get(name + "@" + profile))
        lines, branches, old_lines, old_edges = counts[name]
        summary = unit["summary"]
        totals = (summary["lines"]["count"], summary["branches"]["count"])
        new_lines = summary["lines"]["covered"]
        new_edges = summary["branches"]["covered"]
        if mapping != coordinates(unit) or totals != (lines, branches):
            unresolved.append(name + " mapping differs")
            continue
        require(0 <= new_lines <= lines and 0 <= new_edges <= branches, "Invalid coverage count")
        if (old_lines and new_lines) or (old_edges and new_edges):
            unresolved.append(name + " needs location-level reconciliation")
            continue
        counts[name] = (lines, branches, old_lines + new_lines, old_edges + new_edges)
    require("SIAP/server.c" in seen, "Authentication coverage absent")
    result = {"retained_artifact": {"256": 18278791659, "512": 18278452277}[profile],
              "unresolved": unresolved, "lines": None, "branches": None,
              "targets_met": None, "analytical_disposition": "pending"}
    if not unresolved:
        lines, branches, covered, taken = map(sum, zip(*counts.values()))
        result.update(lines={"covered": covered, "count": lines},
                      branches={"covered": taken, "count": branches},
                      targets_met=(covered * 100 >= lines * 95 and taken * 100 >= branches * 90))
    return result


def save_record(folder, name, record):
    """Write a new record once, refusing to replace an earlier observation."""
    with (folder / name).open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2, allow_nan=False)
        stream.write("\n")


def check_identity(info, job, prior, prior_jobs):
    """Check attribution without assigning analytical acceptance."""
    require(type(info["attempt"]) is int and info["repository"] == "QRCS-CORP/SIAP"
            and info["manifest_sha256"] == FREEZE and info["job_id"] == job["job_id"]
            and info["baseline"] == job["baseline"] and info["profiles"] == job["profiles"]
            and info["attempt"] == 1, "Incorrect provenance")
    require(all(type(info[k]) is int and info[k] > 0 for k in ("run_id", "actual_job_id"))
            and info["run_id"] not in prior and info["actual_job_id"] not in prior_jobs,
            "Missing or historical run identity")
    require(info["runner"] == job["runner"] and info["architecture"] == job["architecture"],
            "Runner mismatch")
    for tool, pin in job["tool_version"].items():
        actual = info["tool_version"][tool]
        require(isinstance(actual, str) and actual.strip() and (pin is None or actual == pin),
                "Missing or incompatible version for " + tool)


def seal_observation(job, prior, prior_jobs, metadata):
    """Package completed state or progression observations only. Never run a command."""
    name = job["job_id"]
    require(name in ("integration", "bounded"), "No product capture for this job")
    folder = ROOT / "evidence" / name
    require(folder.is_dir() and not folder.is_symlink() and not folder.parent.is_symlink(),
            "Missing capture directory")
    expected = {Path(p).name for p in job["artifact_paths"]}
    produced = {"provenance.json", "disposition.json", "SHA256SUMS"}
    if name == "integration":
        produced.update(("coverage-feasible.json", "exclusions.json"))
    require({p.name for p in folder.iterdir()} == expected - produced and
            all(p.is_file() and not p.is_symlink() for p in folder.iterdir()), "Unclean capture")
    env = os.environ
    require(env["GITHUB_ACTIONS"] == "true" and env["GITHUB_REPOSITORY"] == "QRCS-CORP/SIAP"
            and env["GITHUB_REF"] == "refs/heads/main" and env["GITHUB_JOB"] == name
            and env["RUNNER_OS"] == "Linux" and env["RUNNER_ARCH"] == "X64", "Wrong context")
    host = read_json(metadata)
    run_id = int(env["GITHUB_RUN_ID"])
    attempt = int(env["GITHUB_RUN_ATTEMPT"])
    require(host["name"] == "SIAP / " + name and host["head_sha"] == env["GITHUB_SHA"]
            and host["run_id"] == run_id and host["run_attempt"] == attempt
            and job["runner"] in host["labels"], "Hosted job mismatch")
    require(host["html_url"] == f"https://github.com/QRCS-CORP/SIAP/actions/runs/{run_id}/job/{host['id']}",
            "Job URL mismatch")
    info = {"repository": env["GITHUB_REPOSITORY"], "manifest_sha256": FREEZE, "job_id": name,
            "baseline": job["baseline"], "profiles": job["profiles"], "run_id": run_id,
            "actual_job_id": host["id"], "attempt": attempt, "workflow_revision": env["GITHUB_SHA"],
            "runner": job["runner"], "architecture": "x86_64", "image": env["ImageVersion"],
            "tool_version": read_json(metadata.with_name("versions.json")),
            "template_sha256": digest(Path(__file__).with_suffix(".yml"))}
    check_identity(info, job, prior, prior_jobs)
    require((folder / "transcript.log").stat().st_size > 0, "Empty transcript")
    if name == "integration":
        states = read_json(folder / "state.json")
        raw = read_json(folder / "coverage-raw.json")
        require(set(states) == set(raw) == {"256", "512"}, "Profile missing")
        coverage = {}
        for p in ("256", "512"):
            require(states[p].splitlines().count("SIAP RCS-" + p + " tree-state contract") == 1
                    and [s for s in states[p].splitlines() if s.startswith("[")] ==
                    ["[PASS] AT-03/SR-08 Tree rejection preserved both records and cleared the token."],
                    "Missing exact state observation")
            coverage[p] = production_counts(p, raw[p])
        save_record(folder, "coverage-feasible.json", coverage)
        save_record(folder, "exclusions.json", {"excluded": [], "basis": "All four production units retained",
                                               "review": "pending"})
    else:
        results = read_json(folder / "verdicts.json")
        require(set(results) == {"256", "512"}, "Bounded profiles incomplete")
        source = Path(__file__).with_name("progression.c").read_text(encoding="utf-8")
        labels = re.findall(r'__CPROVER_assert\([^\n]*,\s*"([^"]+)"\);', source)
        require(len(labels) == len(set(labels)) == 15, "Proof label mismatch")
        for rows in results.values():
            outcomes = [entry for row in rows for entry in row.get("result", [])]
            actual = [entry["description"] for entry in outcomes]
            require([row["cProverStatus"].upper() for row in rows if "cProverStatus" in row] == ["SUCCESS"]
                    and all(entry["status"].upper() == "SUCCESS" for entry in outcomes)
                    and all(actual.count(label) == 1 for label in labels), "Incomplete progression result")
    disposition = {key: info[key] for key in ("job_id", "run_id", "actual_job_id", "attempt", "manifest_sha256")}
    disposition.update(property_ids=job["property_ids"], test_ids=job["test_ids"],
                       profiles={p: {"observation": "tree-state" if name == "integration" else "single-step",
                                     "review": "pending"} for p in ("256", "512")})
    save_record(folder, "provenance.json", info)
    save_record(folder, "disposition.json", disposition)
    with (folder / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as stream:
        for member in sorted(expected - {"SHA256SUMS"}):
            stream.write(digest(folder / member) + "  " + member + "\n")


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
    check_identity(info, job, prior, prior_jobs)
    disposition = read_json(folder / "disposition.json")
    require(disposition["job_id"] == name and disposition["property_ids"] == job["property_ids"]
            and disposition["test_ids"] == job["test_ids"], "Evidence attribution mismatch")
    require(isinstance(disposition["profiles"], dict) and set(disposition["profiles"]) == {"256", "512"}
            and all(disposition["profiles"].values()), "Missing profile dispositions")
    for key in ("run_id", "actual_job_id", "attempt", "manifest_sha256"):
        require(disposition[key] == info[key] and type(disposition[key]) is type(info[key]),
                "Different disposition identity for " + key)
    for record in disposition["profiles"].values():
        require(isinstance(record, dict) and isinstance(record.get("review"), str)
                and record["review"].strip(), "Missing profile review status")


def archive_identity(archive, folder, expected_hash, expected_size):
    """Match independently supplied archive metadata and each unpacked member without extraction."""
    require(expected_size > 0 and archive.stat().st_size == expected_size
            and digest(archive) == expected_hash, "Original archive mismatch")
    expected = {p.name: p for p in folder.iterdir()}
    with ZipFile(archive) as package:
        members = package.infolist()
        require(len(members) == len(expected) and {m.filename for m in members} == set(expected),
                "Unexpected archive inventory")
        for member in members:
            path = expected[member.filename]
            require(member.file_size == path.stat().st_size, "Archive member size mismatch")
            with package.open(member) as stream:
                require(hashlib.file_digest(stream, "sha256").hexdigest() == digest(path),
                        "Archive member mismatch")


def main():
    """Keep contract inspection, capture and post-retention verification distinct."""
    parser = argparse.ArgumentParser(description=DESCRIPTION)
    parser.add_argument("job")
    parser.add_argument("minutes", type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bundle", type=Path, help="Retained unpacked directory")
    mode.add_argument("--seal-observation", type=Path, help="Hosted job identity for completed outputs")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--sha256")
    parser.add_argument("--bytes", type=int, dest="size")
    args = parser.parse_args()
    if any(v is not None for v in (args.archive, args.sha256, args.size)):
        if not (args.bundle and args.archive and args.sha256 and args.size):
            parser.error("Archive review requires the bundle, ZIP, SHA-256 and byte count together")
    job, prior, prior_jobs = contract(args.job, args.minutes)
    folder = args.bundle
    if args.seal_observation:
        seal_observation(job, prior, prior_jobs, args.seal_observation)
        folder = ROOT / "evidence" / args.job
    if folder is not None:
        review_bundle(folder, job, prior, prior_jobs)
    if args.archive:
        archive_identity(args.archive, folder, args.sha256, args.size)
    print(json.dumps({"job_id": job["job_id"], "frozen_execution_status": job["execution_status"],
                      "contract_sha256": FREEZE, "bundle_checked": folder is not None,
                      "archive_matched": bool(args.archive), "analytical_disposition": None,
                      "dispatch_authorized": False}))


if __name__ == "__main__":
    main()
