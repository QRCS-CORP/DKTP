# DKTP source inventory

**DKTP-source-2026.12.29.3** · Public research and evaluation edition · QRCS Corporation

[Manifest](manifest.json) · [SHA-256 inventory](SHA256SUMS.txt) · [SPDX 2.3 bill of materials](sbom.spdx.json) · [Verification utility](verify.py) · [Evidence catalogue](../Assurance/README.md)

This revision records the native protocol, test harness, published documentation and assurance evidence together. The date identifies the source snapshot. The final number distinguishes revisions on the same day. The public package contains no commercial SDK.

## Verify a clean extraction

Start from a trusted commit containing this inventory. Run the commands in a local clone with Python 3.9 or later, Git and tar. Use an empty output directory outside the checkout. The archive preserves repository bytes, including line endings. A working directory can contain Git metadata, generated files or local conversions.

```sh
rev=$(git rev-parse HEAD)
out=$(mktemp -d)
git -c core.autocrlf=false archive --format=tar "$rev" > "$out.tar"
tar -xf "$out.tar" -C "$out"
python3 -I -B "$out/Release/verify.py" --root "$out"
```

The tool checks every regular file, including hidden files. It rejects extra, missing or changed files, duplicate entries, malformed lists and symbolic links. The inventory covers itself indirectly through the trusted commit. For a separately received extraction, use a trusted copy of the verifier and supply `--sha256` with the inventory digest obtained independently from the trusted revision.

```sh
digest=$(git show "$rev:Release/SHA256SUMS.txt" | sha256sum | cut -d' ' -f1)
python3 -I -B Release/verify.py --root "$out" --sha256 "$digest"
```

The inventory contains every file except `Release/SHA256SUMS.txt`. Each line holds a lowercase SHA-256 digest, two spaces, a repository-relative path and LF. Paths use UTF-8 and sort by Unicode code point. The manifest also identifies the payload by hashing those same lines outside `Release/`. This keeps generated inventory metadata out of its own identifier. A matching digest establishes byte integrity relative to the reference. Publisher authentication requires a trusted source of that reference.

## Offline build

Prepare the [QSC checkout](https://github.com/QRCS-CORP/QSC/tree/022145f53b96213353856b753f03fdccd5ca6945/Source/QSC) and the [toolchain](../README.md) before disconnecting. Set `QSC_SOURCE_DIR` to the absolute path of its `Source/QSC` directory. Retain the dependency’s Git metadata for the revision and cleanliness checks. Build outside the verified source tree.

```sh
build=$(mktemp -d)
cmake -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR" -P "$out/scripts/verify-qsc.cmake"
cmake -S "$out/Tests" -B "$build/core" -DCMAKE_BUILD_TYPE=Release \
  -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR" -DDKTP_TEST_PROFILE=DILITHIUM_KYBER
cmake --build "$build/core" --parallel 2
ctest --test-dir "$build/core" --no-tests=error --output-on-failure
python3 -I -B "$out/Release/verify.py"
```

Use the Tests entry point above for the pinned build. The top-level CMake integration tracks QSC master and requires separate provenance. Use disposable credentials and loopback only. Remove the test archive, extraction and temporary build directories after evaluation.

## Compatibility and changes

The [manifest](manifest.json) lists the four source repair commits in order. The [audited snapshot](https://github.com/QRCS-CORP/DKTP/tree/894eed4bc2163364b3d0cea212e1de3e5427f355) aligns the manuals and reference with the repaired native implementation. This snapshot records the [functional source review and conditional exchange derivation](../Assurance/Components/DKTP/Analysis/README.md#native-source-and-paper-correspondence). The [campaign register](../Assurance/campaign.json) includes the scoped manual assessment and the [key-exchange theory](../Assurance/Components/DKTP/Formal/Tamarin/DKTP_KEX.spthy). SR-12 receives scoped credit for the listed comparison and diagnostic contracts. The owner approved three guard descriptions and six existing alias exceptions under SR-15. The [native parser](../Assurance/Components/DKTP/Analysis/README.md#dktp-key-exchange-theory) passed. Proof execution remains deferred. All original results and the residual execution manifest are unchanged. The [earlier snapshot](https://github.com/QRCS-CORP/DKTP/tree/abeafa03f1b9fd91912205aaa23e1c16ab777806) added the separate process fixture and manual workflow. Both remain unexecuted. The only production changes are three guard comments. The parser workflow stays on the isolated branch. Tests, dependency selection and build settings remain unchanged. Earlier [staging metadata](https://github.com/QRCS-CORP/DKTP/tree/47892be038c125136ff1e5289b71de796a471f18/Release) remains available at its historical revision. Its file list belongs to the staging process. Use the new inventory for this snapshot.

Both peers require the same wire configuration and RCS round policy. Record the exact dependency revision, architecture and build options. Changes to any of these require a fresh applicability review. Keep compatible previous binaries and libraries together. Before reverting software, confirm compatibility with the **current** credential pair. Never restore stale credential secrets to roll a deployment back. When peer agreement is uncertain, coordinate trusted recovery or reprovisioning.

## Distribution and support

[License.txt](../License.txt) contains the QRCS-PREL evaluation terms. The [security policy](../.github/SECURITY.md) provides the private reporting channel and maintenance scope. Retained documentation assets carry their original notices. The historical staging notice describes the earlier archive.

This engineering snapshot is unsigned. A signed distribution requires a separately authenticated manifest and owner authorization.
