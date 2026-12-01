#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer functional checks of the readpe tools (built by mayhem/build.sh
# with upstream's normal flags into mayhem/out/test). Upstream's own tests/run.sh only checks exit
# codes, so each check here asserts a concrete value the tool must print for
# tests/samples/helloworld.exe (header fields, hashes cross-checked against coreutils, RVA<->offset
# conversions, disassembly, imports).
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}


BIN="$SRC/mayhem/out/test/bin"
SAMPLE="$SRC/tests/samples/helloworld.exe"
for t in readpe pehash pescan pesec pedis pestr pepack peldd peres rva2ofs ofs2rva; do
  [ -x "$BIN/$t" ] || { echo "missing $BIN/$t — run mayhem/build.sh first" >&2; emit_ctrf readpe-known-answer 0 1; exit 1; }
done
# Run from a scratch dir: upstream's ./pev.conf points plugins_dir at the in-tree build dir.
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
cd "$work"

passed=0; failed=0
# expect <name> <expected substring> -- <cmd...>   (whitespace runs in the output are squeezed)
expect() {
  local name="$1" want="$2"; shift 3
  local got; got="$("$@" 2>&1 | tr -s ' \t' ' ')"
  if printf '%s\n' "$got" | grep -qF -- "$want"; then
    passed=$((passed+1)); echo "PASS $name"
  else
    failed=$((failed+1)); echo "FAIL $name: expected '$want'"; printf '%s\n' "$got" | head -20
  fi
}

md5="$(md5sum "$SAMPLE" | cut -d' ' -f1)"
sha256="$(sha256sum "$SAMPLE" | cut -d' ' -f1)"

expect readpe-machine     "Machine: 0x8664 IMAGE_FILE_MACHINE_AMD64" -- "$BIN/readpe" -H "$SAMPLE"
expect readpe-nsections   "Number of sections: 10"                   -- "$BIN/readpe" -H "$SAMPLE"
expect readpe-pe-offset   "PE header offset: 0x80"                   -- "$BIN/readpe" -H "$SAMPLE"
expect readpe-section     "Name: .rdata"                             -- "$BIN/readpe" -S "$SAMPLE"
expect readpe-imports     "KERNEL32.dll"                             -- "$BIN/readpe" -i "$SAMPLE"
expect pehash-md5         "md5: $md5"                                -- "$BIN/pehash" "$SAMPLE"
expect pehash-sha256      "sha256: $sha256"                          -- "$BIN/pehash" "$SAMPLE"
expect pehash-imphash     "imphash: b0a7afa39910489440caebf317bd64b9" -- "$BIN/pehash" "$SAMPLE"
expect pescan-entrypoint  "entrypoint: normal - va: 0x1550 - raw: 0x950" -- "$BIN/pescan" -v "$SAMPLE"
expect pescan-tls         "TLS directory: found - 1 function(s)"     -- "$BIN/pescan" -v "$SAMPLE"
expect pesec-aslr         "ASLR: yes"                                -- "$BIN/pesec" "$SAMPLE"
expect pesec-cfg          "CFG: no"                                  -- "$BIN/pesec" "$SAMPLE"
expect pedis-entrypoint   "950: 48 83 ec 28 sub rsp, 0x28"           -- "$BIN/pedis" -e "$SAMPLE"
expect pestr-section      "0x188 [none] .text"                       -- "$BIN/pestr" -s -o "$SAMPLE"
expect pepack-none        "packer: no packer found"                  -- "$BIN/pepack" "$SAMPLE"
expect peldd-msvcrt       "msvcrt.dll"                               -- "$BIN/peldd" "$SAMPLE"
expect peres-empty        "Total Data Entry: 0"                      -- "$BIN/peres" -s "$SAMPLE"
expect rva2ofs            "0x400"                                    -- "$BIN/rva2ofs" 0x1000 "$SAMPLE"
expect ofs2rva            "0x1000"                                   -- "$BIN/ofs2rva" 0x400 "$SAMPLE"

cd "$SRC"
emit_ctrf readpe-known-answer "$passed" "$failed"
