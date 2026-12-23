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

"""Isolated POSIX SIAP Server application regression. Pass the executable path."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def invoke(binary, home, lines):
    return subprocess.run([str(binary)], input=lines, text=True,
                          capture_output=True, env={**os.environ, "HOME": str(home)},
                          timeout=60, check=False)


def snapshot(store):
    return tuple((store / name).read_bytes()
                 for name in ("srvkey.skey", "user.db", "devkey.skey"))


def test_invalid_identity(binary, home, store):
    """Reject an invalid identifier without publishing any credential."""
    result = invoke(binary, home, "invalid\ninvalid\ninvalid\n")
    check(result.returncode != 0, "invalid identity was accepted")
    check(not any((store / name).exists()
                  for name in ("srvkey.skey", "user.db", "devkey.skey", "pending")),
          "invalid identity published records")
    print("[PASS] Invalid identifier rejected without record publication.")


def test_enrollment(binary, home, store):
    """Generate a credential using the complete identifier and checked APIs."""
    result = invoke(binary, home, "000102030405060708090A0B0C0D0E0F\n")
    check(result.returncode == 0, "valid identity enrollment failed")
    match = re.search(r"The user passphrase has been generated: ([^\r\n]+)", result.stdout)
    check(match is not None, "successful enrollment omitted passphrase")
    check(all(snapshot(store)), "published credential is empty")
    check(not (store / "pending").exists(), "completed enrollment left pending marker")
    print("[PASS] Valid identifier enrollment publishes all credential records.")
    return match.group(1)


def test_authentication(binary, home, store, passphrase):
    """Reject a wrong passphrase and authenticate with the complete correct input."""
    before = snapshot(store)
    path = store / "devkey.skey"
    bad = invoke(binary, home, f"{path}\nwrong-passphrase\n")
    check(bad.returncode != 0 and snapshot(store) == before,
          "wrong passphrase changed credential state or authenticated")
    good = invoke(binary, home, f"{path}\n{passphrase}\n")
    check(good.returncode == 0, "correct passphrase authentication failed")
    after = snapshot(store)
    check(after[0] == before[0] and after[1] != before[1] and after[2] != before[2],
          "successful verification failed to advance both records")
    check(not (store / "pending").exists(), "completed authentication left pending marker")
    print("[PASS] Wrong passphrase leaves records unchanged; correct input advances both records.")


def test_record_lengths(binary, home, store, passphrase):
    """Reject truncated and oversized media records without updating verifier state."""
    before = snapshot(store)
    path = store / "devkey.skey"
    try:
        path.write_bytes(before[2][:-1])
        result = invoke(binary, home, f"{path}\n{passphrase}\n")
        check(result.returncode != 0 and (store / "user.db").read_bytes() == before[1],
              "truncated record was accepted or verifier changed")
        path.write_bytes(before[2] + b"\x00")
        result = invoke(binary, home, f"{path}\n{passphrase}\n")
        check(result.returncode != 0 and (store / "user.db").read_bytes() == before[1],
              "oversized record was accepted or verifier changed")
    finally:
        path.write_bytes(before[2])
    print("[PASS] Truncated and oversized credential records are rejected.")


def test_pending_state(binary, home, store):
    """Refuse a detected interrupted publication without modifying credentials."""
    before = snapshot(store)
    marker = store / "pending"
    marker.write_text("1", encoding="ascii")
    try:
        result = invoke(binary, home, "")
        check(result.returncode != 0 and snapshot(store) == before and marker.exists(),
              "detected interrupted publication was not retained and rejected")
    finally:
        marker.unlink()
    print("[PASS] Pending publication is refused without credential mutation.")


def test_incomplete_enrollment(binary, home, store):
    """Do not recreate a server key over an existing orphaned verifier."""
    key = store / "srvkey.skey"
    original = key.read_bytes()
    before = (store / "user.db").read_bytes()
    key.unlink()
    try:
        result = invoke(binary, home, "000102030405060708090A0B0C0D0E0F\n")
        check(result.returncode != 0 and not key.exists()
              and (store / "user.db").read_bytes() == before,
              "partial enrollment was overwritten")
    finally:
        key.write_bytes(original)
    print("[PASS] Incomplete enrollment is rejected without overwriting records.")


def test_interrupted_write(binary, home, store, passphrase):
    """A real denied device write leaves the marker and blocks subsequent operations."""
    device = store / "devkey.skey"
    marker = store / "pending"
    device.chmod(0o400)
    try:
        result = invoke(binary, home, f"{device}\n{passphrase}\n")
        check(result.returncode != 0 and marker.exists(),
              "denied device write did not retain the pending publication marker")
        after = snapshot(store)
        again = invoke(binary, home, "")
        check(again.returncode != 0 and snapshot(store) == after and marker.exists(),
              "subsequent use was not refused after the failed device write")
    finally:
        device.chmod(0o600)
    print("[PASS] Denied device write preserves marker and blocks subsequent operations.")


def main():
    """Execute individually named scenarios in a disposable home directory."""
    binary = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="siap-server-test-") as directory:
        home = Path(directory)
        store = home / "Documents" / "SIAP"
        print("SIAP Server isolated evaluation regression")
        test_invalid_identity(binary, home, store)
        passphrase = test_enrollment(binary, home, store)
        test_authentication(binary, home, store, passphrase)
        test_record_lengths(binary, home, store, passphrase)
        test_pending_state(binary, home, store)
        test_incomplete_enrollment(binary, home, store)
        if os.geteuid() == 0:
            print("[SKIP] Denied device write requires a non-root POSIX user.")
        else:
            test_interrupted_write(binary, home, store, passphrase)
    print("Summary: 6/6 Server scenario groups passed (denied write skipped)." if os.geteuid() == 0
          else "Summary: 7/7 Server scenario groups passed.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"[FAIL] Server qualification: {exc}", file=sys.stderr)
        sys.exit(1)
