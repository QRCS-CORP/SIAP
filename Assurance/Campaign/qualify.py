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

"""Run one public SIAP observation from the frozen register on a hosted Linux worker."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
QSC = ROOT / "_deps/QSC"
REPORT = ROOT / "evidence"


def digest(path):
    """Hash the original file bytes."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, reason):
    """Stop on any precondition or result mismatch."""
    if not ok:
        raise RuntimeError(reason)


def frozen_job(job_id):
    """Verify the single canonical job set, immutable inputs and selected observation."""
    register = json.loads((HERE.parent / "campaign.json").read_text())
    header = register["execution_manifest"].copy()
    expected = header.pop("sha256")
    jobs = register["jobs"]
    body = json.dumps([header, jobs], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    require(hashlib.sha256(body.encode()).hexdigest() == expected, "Manifest digest mismatch")
    require(header["scope"] == "QRCS-CORP/SIAP" and header["frozen"], "Unexpected campaign")
    for name, value in header["inputs"].items():
        require(digest(ROOT / name) == value, "Input mismatch " + name)
    selected = [job for job in jobs if job["job_id"] == job_id]
    require(len(selected) == 1, "Unknown or duplicate job")
    job = selected[0]
    require(job["execution_status"] == "planned" and job["run_id"] is None, "Job already recorded")
    require(job["command"] == "python3 Assurance/Campaign/qualify.py " + job_id, "Command mismatch")
    return header, job, expected


def output(*args):
    """Read a required version or revision without shell interpretation."""
    return subprocess.check_output(args, text=True, cwd=ROOT).strip()


def command(args, path, cwd=ROOT, env=None, limit=240, check=True):
    """Save the command and output before reporting the exit code."""
    print(shlex.join(map(str, args)), flush=True)
    with path.open("wb") as log:
        result = subprocess.run(args, cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT,
                                check=False, timeout=limit)
    print(path.read_text(errors="replace"), end="", flush=True)
    print(f"{path.name} returned {result.returncode}", flush=True)
    if check:
        require(result.returncode == 0, f"{path.name} returned {result.returncode}")
    return result.returncode


def qualify(header, job, fingerprint):
    """Build only the pinned library and the requested standalone observations."""
    require(os.environ.get("GITHUB_REPOSITORY") == header["scope"] and
            os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch" and
            os.environ.get("GITHUB_REF") == "refs/heads/main" and
            os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "Manual public hosted execution only")
    require(platform.machine() == "x86_64" and platform.system() == "Linux", "Unexpected platform")
    require(output("git", "rev-parse", "HEAD:Source") == header["source_tree"], "Source tree mismatch")
    require(output("git", "-C", QSC, "rev-parse", "HEAD") == job["baseline"]["qsc"], "QSC mismatch")
    compiler = output("clang-18", "--version")
    require("clang version 18.1.3" in compiler, "Unexpected compiler")
    llvm = output("llvm-cov-18", "--version")
    require("18.1.3" in llvm and "18.1.3" in output("llvm-profdata-18", "merge", "--version"),
            "Unexpected LLVM")
    REPORT.mkdir(exist_ok=True)
    provenance = {"manifest_sha256": fingerprint, "job": job, "compiler": compiler, "llvm": llvm,
                  "image": os.environ.get("ImageVersion"), "system": platform.platform(),
                  "runner": os.environ.get("RUNNER_NAME"), "source": output("git", "rev-parse", "HEAD"),
                  "run_id": os.environ["GITHUB_RUN_ID"], "attempt": os.environ["GITHUB_RUN_ATTEMPT"],
                  "cmake": output("cmake", "--version"), "ninja": output("ninja", "--version"),
                  "cpu": output("lscpu")}
    (REPORT / "provenance.json").write_text(json.dumps(provenance, indent=2) + "\n")
    profile = job["profile"]
    threaded = job["job_id"] == "logger"
    flags = ["-fno-omit-frame-pointer", "-fprofile-instr-generate", "-fcoverage-mapping",
             "-fsanitize=thread" if threaded else "-fsanitize=address,undefined",
             "-fno-sanitize-recover=all"]
    with tempfile.TemporaryDirectory(prefix="siap-", dir=os.environ["RUNNER_TEMP"]) as staging:
        stage = Path(staging)
        build = stage / "build"
        command(["cmake", "-S", ROOT, "-B", build, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release",
                 "-DCMAKE_C_COMPILER=clang-18", "-DCMAKE_C_FLAGS=" + " ".join(flags),
                 "-DBUILD_TESTING=OFF", "-DSIAP_BUILD_SERVER=OFF", f"-DQSC_ROOT={QSC}",
                 f"-DSIAP_PROFILE={profile}"], REPORT / "configure.log")
        command(["cmake", "--build", build, "--target", "siap", "--verbose", "--parallel", "2"],
                REPORT / "library.log", limit=480)

        results = {}

        def retain():
            """Retain observations independently even if a later build or export fails."""
            pending = REPORT / ".observations.tmp"
            pending.write_text(json.dumps(results, indent=2) + "\n")
            pending.replace(REPORT / "observations.json")

        def observe(name, production):
            """Compile one isolated driver and require every named verdict exactly once."""
            expected = job["expected"][name]
            binary = stage / name
            work = stage / (name + "-home")
            work.mkdir(mode=0o700)
            args = ["clang-18", "-std=gnu11", "-DNDEBUG", "-O3", "-Wall", "-Wextra", "-Wpedantic",
                    "-Werror", "-pthread", "-I", ROOT / "Source/SIAP", "-I", QSC / "Source/QSC", *flags]
            if profile == 512:
                args.append("-DSIAP_EXTENDED_ENCRYPTION")
            args.extend([HERE / (name + ".c"), build / "libsiap.a", build / "libsiap_qsc.a",
                         "-Wl,--gc-sections", "-lm", "-o", binary])
            command(args, REPORT / (name + "-build.log"))
            raw = REPORT / (name + ".profraw")
            env = dict(os.environ, HOME=str(work), LLVM_PROFILE_FILE=str(raw), TZ="UTC")
            if threaded:
                env["TSAN_OPTIONS"] = "halt_on_error=1"
            else:
                env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
                env["UBSAN_OPTIONS"] = "halt_on_error=1"
            log = REPORT / (name + ".log")
            entry = {"binary_sha256": digest(binary), "state": "started"}
            results[name] = entry
            retain()
            code = command([binary], log, cwd=work, env=env,
                           limit=job["resource_limits"]["driver_seconds"], check=False)
            lines = log.read_text().splitlines()
            verdicts = [s for s in lines if s.startswith(("[PASS]", "[FAIL]", "[SKIP]"))]
            passed = code == 0 and verdicts == expected
            entry.update(state="pass" if passed else "fail", exit_code=code, verdicts=verdicts)
            retain()
            require(passed, "Exit or verdict mismatch " + name)
            profile_data = REPORT / (name + ".profdata")
            command(["llvm-profdata-18", "merge", "-sparse", raw, "-o", profile_data],
                    REPORT / (name + "-merge.log"))
            coverage = REPORT / (name + "-coverage.json")
            with coverage.open("wb") as stream:
                subprocess.run(["llvm-cov-18", "export", binary, "-instr-profile=" + str(profile_data),
                                "-ignore-filename-regex=(_deps/QSC|Assurance/Campaign/[^/]+[.]c$)"],
                               stdout=stream, check=True, timeout=90)
            files = json.loads(coverage.read_text())["data"][0]["files"]
            require(any(row["filename"].endswith(production) and row["summary"]["lines"]["covered"] > 0
                        for row in files), "Missing production coverage for " + production)
            entry["coverage_sha256"] = digest(coverage)
            retain()

        if threaded:
            observe("logger_overlap", "/Source/SIAP/logger.c")
        else:
            observe("records", "/Source/SIAP/siap.c")
            observe("framing", "/Source/Server/appsrv.c")


if __name__ == "__main__":
    require(len(sys.argv) == 2, "Expected a frozen job ID")
    qualify(*frozen_job(sys.argv[1]))
