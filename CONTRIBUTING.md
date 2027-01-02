# Contributing to Hemefox

Use Git, Clang 16 or newer, Blood 0.0.28 and Node.js 22.18 or newer. Run these commands from the checkout root. If you need the compiler, `export PATH="$(scripts/setup_blood.sh):$PATH"` installs a verified copy for the current shell.

## Build and run the engine

```sh
blood check --all-errors
blood lint
BLOOD_NO_VERDICT_CACHE=1 blood test --release --timeout 600 --slowest 10
BLOOD_NO_VERDICT_CACHE=1 blood test --guard --timeout 600 --slowest 10
scripts/build.sh all
build/bin/hemefox-bench --all --smoke --json --server-bin="$PWD/build/bin/hemefox" > build/smoke.log
node bench/compare/check_workloads.mjs --all build/smoke.log
```

Use `scripts/build.sh server` to build just the server. `BLOOD_CPU=generic scripts/build.sh tools` builds portable server and benchmark executables. The [benchmark guide](docs/BENCHMARKS.md) covers repeated measurements, error checks and how to reproduce a recorded build.

Keep storage, planning and policy code in `core/` independent of the host. Use the supplied I/O and clock interfaces so tests can run those operations in simulation. The POSIX implementation lives in `core_posix/`. For changes to writes or recovery, exercise reopen and failure paths. For access policies, cover denied and allowed operations with ordinary users. Run ordering and pagination tests with the same policy enabled.

## Check the clients

Build the server and bindings with `scripts/build.sh all` before running integration tests.

```sh
npm --prefix sdks/typescript install --no-audit --no-fund
npm --prefix sdks/react install --no-audit --no-fund --legacy-peer-deps
npm --prefix sdks/typescript run prepublishOnly
npm --prefix sdks/react run prepublishOnly
node --test sdks/typescript/test/*.test.ts
node --test sdks/react/test/*.test.ts
node --test cli/zdb.test.mjs
```

On macOS, run `scripts/test_swift.sh`. For Kotlin, use Java 17, Gradle 8.10.2 and Clang. The C smoke test uses the public header and static library from the same build as the Java Native Interface tests.

```sh
clang -O2 -Wall -Wextra -Werror \
  -Ibuild/include -Isdks/kotlin/src/test/c/jni_stub \
  sdks/kotlin/src/main/c/zdb_jni.c sdks/kotlin/src/test/c/zdb_jni_test.c \
  build/lib/libzdb.a -lpthread -ldl -lm -o build/jni-test
build/jni-test
(cd sdks/kotlin && gradle compileZdbJni test)
```

## Check the documentation

Edit the Markdown references in `docs/`. The generator writes `docs/specs/` and fills the marked benchmark tables in the READMEs, home page and guide from the committed JSON. Edit the rest of `docs/index.html` and `docs/docs.html` directly. Regenerate the Studio bundle after changing `server/studio.html`, `server/studio.css` or `server/studio.js`.

```sh
node scripts/gen_studio_assets.mjs --check
node scripts/build_docs.mjs
node scripts/build_docs.mjs --check
CI=true node --test docs/snippets/verify_docs.test.ts docs/snippets/guide.test.mjs
node --test bench/compare/*.test.mjs bench/cloud/*.test.mjs scripts/check_bench_regression.test.mjs
```

Keep changes focused, include tests for the behavior you changed and list the commands you ran in the pull request. Report security issues [privately](SECURITY.md). Contributions are licensed under the [Apache License 2.0](LICENSE).
