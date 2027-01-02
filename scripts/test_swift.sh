#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")/../sdks/swift"
archive=../../build/lib/libzdb.a
if [[ ! -s $archive ]]; then
    echo "Build the native library with scripts/build.sh bindings first." >&2
    exit 1
fi
mkdir -p .build
log=.build/test-output.log
options=(--cache-path "$PWD/.build/cache" --config-path "$PWD/.build/config" --security-path "$PWD/.build/security")
swift test "${options[@]}" --enable-swift-testing --disable-xctest 2>&1 | tee "$log"
finished() { grep -Eq 'Test run with [1-9][0-9]* tests .*passed' "$log"; }
if finished; then exit 0; fi

# Some macOS Command Line Tools builds link the suite but never invoke
# Swift Testing. Use the generated runner with the CLT runtime on its path.
clt=/Library/Developer/CommandLineTools/Library/Developer
frameworks="$clt/Frameworks"
bin=$(swift build "${options[@]}" --show-bin-path)
runner="$bin/ZDBPackageTests.derived/runner.swift"
if [[ ! -d "$frameworks/Testing.framework" || ! -f "$runner" ]]; then
    echo "Swift Testing did not report any completed tests." >&2
    exit 1
fi
swiftc -parse-as-library -module-name ZDBPackageTests -F "$frameworks" \
    -Xlinker -rpath -Xlinker "$frameworks" -Xlinker -rpath -Xlinker "$clt/usr/lib" \
    "$runner" "$bin"/ZDBTests.build/*.swift.o "$bin"/ZDB.build/*.swift.o \
    "$bin"/CZDB.build/*.o "$archive" -o "$bin/hemefox-run-tests"
"$bin/hemefox-run-tests" --testing-library swift-testing 2>&1 | tee -a "$log"
finished
