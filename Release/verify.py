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

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys


def collect(root):
    """Hash regular files under root, refusing links or unlisted special entries."""
    def fail(error):
        raise error

    files = {}
    for directory, dirs, names in os.walk(root, onerror=fail):
        for name in dirs + names:
            item = Path(directory) / name
            if item.is_symlink() or getattr(item, "is_junction", lambda: False)():
                raise ValueError(f"Link in distribution: {item}")
            if name in names:
                if not item.is_file():
                    raise ValueError(f"Non-regular entry: {item}")
                path = item.relative_to(root).as_posix()
                files[path] = sha256(item.read_bytes()).hexdigest()
    return files


def verify(root, expected):
    """Compare canonical file lists before trusting any path named by the inventory."""
    sums = "Release/SHA256SUMS.txt"
    files = collect(root)
    digest = files.pop(sums)
    if expected and expected != digest:
        raise ValueError("Inventory digest differs from the supplied SHA-256")
    data = (root / sums).read_bytes()
    entries = {}
    for line in data.decode("utf-8").splitlines():
        if not re.fullmatch(r"[0-9a-f]{64}  .+", line) or line[66:] in entries:
            raise ValueError("Malformed or duplicate inventory entry")
        entries[line[66:]] = line[:64]
    errors = []
    for name in sorted(files.keys() | entries.keys()):
        if name not in entries:
            errors.append(f"Extra: {name}")
        elif name not in files:
            errors.append(f"Missing: {name}")
        elif entries[name] != files[name]:
            errors.append(f"Changed: {name}")
    if errors:
        raise ValueError("\n".join(errors))
    lines = {key: f"{files[key]}  {key}\n".encode("utf-8") for key in sorted(files)}
    if data != b"".join(lines.values()):
        raise ValueError("Inventory is not in canonical order or encoding")
    payload = [line for name, line in lines.items() if not name.startswith("Release/")]
    record = json.loads((root / "Release/manifest.json").read_bytes())
    if (record["inventory_entries"] != len(files)
            or record["payload_entries"] != len(payload)
            or record["payload_sha256"] != sha256(b"".join(payload)).hexdigest()):
        raise ValueError("Source inventory identity or file counts differ")
    print(f'{record["version"]} verified {len(files)} files plus the inventory')
    print(f"Inventory SHA-256 {digest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify an extracted QRCS source distribution.")
    parser.add_argument("--sha256", help="Expected inventory digest from an independent record")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1],
                        help="Root of a clean source extraction")
    args = parser.parse_args()
    try:
        verify(args.root.resolve(strict=True), args.sha256)
    except (KeyError, OSError, ValueError, TypeError) as error:
        print(f"Verification failed: {error}", file=sys.stderr)
        sys.exit(1)
