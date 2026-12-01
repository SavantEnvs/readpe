#!/usr/bin/env bash
#
# mayhem/build.sh — build readpe's fuzz targets and its functional-test build.
#
#   1) test build  : upstream Makefiles, NORMAL flags      -> mayhem/out/test/{bin,lib,share}
#   2) AFL build   : upstream Makefiles, afl-clang-fast +
#                    ASan/UBSan + DWARF 3 (CLI targets)    -> mayhem/out/afl/{bin,lib,share}
#   3) libFuzzer   : libpe sources compiled directly with
#                    ASan/UBSan + SanCov + DWARF 3         -> mayhem/out/fuzz_libpe{,-standalone}
#
# Builds 1 and 2 share upstream's in-tree build dirs (lib/libpe/build, src/build; gitignored by
# upstream's `*/build/*`), so each starts with `make clean` and ends with `make install` into its
# own prefix. The prefix is baked into the tools (PLUGINSDIR, SHAREDIR) and into an rpath for
# libpe.so, so the installed tools find their output plugins, userdb.txt and libpe on their own.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

# UBSan relaxation (the only one): libpe reads every PE structure in place from an mmap()ed file at
# file-controlled offsets, so misaligned loads (benign on x86-64) fire on nearly every input and
# would bury real findings. ASan and every other UBSan check stay on and halting.
UBSAN_RELAX="-fno-sanitize=alignment"

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"

# make_install <prefix> <cc> <cflags> <ldflags>
make_install() {
  local prefix="$1" cc="$2" cflags="$3" ldflags="$4"
  make clean >/dev/null
  rm -rf "$prefix"
  make -j"$MAYHEM_JOBS" CC="$cc" prefix="$prefix" CFLAGS="$cflags" \
       LDFLAGS="$ldflags -Wl,-rpath,$prefix/lib"
  make install CC="$cc" prefix="$prefix" CFLAGS="$cflags" \
       LDFLAGS="$ldflags -Wl,-rpath,$prefix/lib"
}

# 1) Functional-test build: upstream's normal flags (+ optional coverage), no sanitizers.
make_install "$OUT/test" "$CC" "$COVERAGE_FLAGS" "$COVERAGE_FLAGS"

# 2) AFL-instrumented, sanitized CLI tools (the file-input Mayhem targets). The lsan_off object is
#    linked into every tool; libpe.so gets the same instrumentation.
#    Output plugins: upstream dlopen()s its output formatters from PLUGINSDIR at startup. Under
#    Mayhem every tool that does so failed the startup smoketest (0 edges, "does not seem to use the
#    file input") while pestr, which loads none, fuzzed. So the AFL tools get upstream's text plugin
#    linked in statically (mayhem/harnesses/static_text_plugin.c registers it before main) and the
#    AFL prefix's plugins directory is left EMPTY: plugins_load_all() loads nothing, returns 0, and
#    output_init() finds the text format. Only the tools link it (not libpe.so), hence the two makes.
#    -mno-daz-ftz: upstream links with -ffast-math, which makes clang link gcc's crtfastmath.o as
#    the binary's FIRST compile unit — a DWARF-5 CU, failing the DWARF <= 3 rule (SPEC §6.2 item 10).
AFL_PREFIX="$OUT/afl"
AFL_CFLAGS="$SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS"
AFL_LDFLAGS="$SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -mno-daz-ftz $OUT/lsan_off-afl.o -Wl,-rpath,$AFL_PREFIX/lib"
afl-clang-fast $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$OUT/lsan_off-afl.o"
afl-clang-fast $AFL_CFLAGS -O2 -std=c99 -D_GNU_SOURCE -Ilib/libpe/include -Iinclude \
  -c mayhem/harnesses/static_text_plugin.c -o "$OUT/static_text_plugin-afl.o"
make clean >/dev/null
rm -rf "$AFL_PREFIX"
export AFL_QUIET=1
make -C lib/libpe -j"$MAYHEM_JOBS" CC=afl-clang-fast prefix="$AFL_PREFIX" CFLAGS="$AFL_CFLAGS" LDFLAGS="$AFL_LDFLAGS"
make -C src -j"$MAYHEM_JOBS" CC=afl-clang-fast prefix="$AFL_PREFIX" CFLAGS="$AFL_CFLAGS" \
  LDFLAGS="$AFL_LDFLAGS $OUT/static_text_plugin-afl.o" \
  readpe rva2ofs ofs2rva pehash pesec pescan pepack pestr pedis peres peldd
make -C lib/libpe install CC=afl-clang-fast prefix="$AFL_PREFIX" CFLAGS="$AFL_CFLAGS" LDFLAGS="$AFL_LDFLAGS"
# `make install` also installs the plugin .so files, so build them (plain $CC) and delete them after.
make -C src plugins CC="$CC" prefix="$AFL_PREFIX" CFLAGS="$DEBUG_FLAGS"
make -C src install CC="$CC" prefix="$AFL_PREFIX" CFLAGS="$DEBUG_FLAGS"
rm -f "$AFL_PREFIX"/lib/pev/plugins/*
unset AFL_QUIET
make clean >/dev/null
# Mayhem runs the targets with cwd=/mayhem, where upstream's ./pev.conf sets
# plugins_dir=src/build/plugins. `make clean` removes that dir, and a missing plugins dir makes
# every plugin-loading tool exit before it opens the input (the 0-edge runs). Recreate it EMPTY,
# so the tools behave the same from /mayhem as from any other cwd (static text plugin only).
mkdir -p src/build/plugins

# 3) libFuzzer harness over the libpe public API, libpe compiled in with SanCov.
LIBPE_SRCS=(lib/libpe/*.c lib/libpe/libfuzzy/*.c)
FUZZ_CFLAGS="$SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 -std=gnu99 -D_GNU_SOURCE -Ilib/libpe/include"
objdir="$OUT/fuzz-obj"
rm -rf "$objdir"; mkdir -p "$objdir"
objs=()
for s in "${LIBPE_SRCS[@]}" mayhem/harnesses/fuzz_libpe.c mayhem/lsan_off.c; do
  o="$objdir/$(echo "$s" | tr '/' '_').o"
  $CC $FUZZ_CFLAGS -c "$s" -o "$o"
  objs+=("$o")
done
$CC $SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${objs[@]}" -lssl -lcrypto -lm -o "$OUT/fuzz_libpe"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$objdir/standalone_main.o"
$CC $SANITIZER_FLAGS $UBSAN_RELAX $DEBUG_FLAGS "$objdir/standalone_main.o" "${objs[@]}" -lssl -lcrypto -lm \
    -o "$OUT/fuzz_libpe-standalone"

ls -l "$OUT"/fuzz_libpe "$OUT"/fuzz_libpe-standalone "$OUT"/afl/bin "$OUT"/test/bin
