#!/usr/bin/env sh
#
# Runs every test in this directory and reports one line each.
#
# Same convention and same runner shape as fogproject's tests/run-all.sh:
# standalone scripts, exit 0 for pass and non-zero for fail, no framework and
# no database needed. Kept as a separate copy rather than shared because this
# repository is fetched on its own (bin/fetch-plugins.sh) and cannot assume a
# fogproject checkout is anywhere nearby.
#
# PARALLEL, REPORTED IN NAME ORDER
#
# The tests run up to $FOG_TEST_JOBS at once (default: nproc), each in its own
# php process, through a self-call (`--one`) under xargs -P -- the same
# mechanism as fogproject's runner. A test that uses a database does so only
# with FOG_TEST_DSN set, and names its database per run, so there is no
# database chain here.
#
# Unlike fogproject's runner, a worker prints nothing. Each one writes its
# test's output and exit status to the results directory, and the parent
# prints every result afterwards in name order, in the same format as the
# serial runner did. So the CI log reads the same whatever order the tests
# finished in.
#
# FOG_TEST_JOBS=1 runs the tests one at a time, for when a failure looks like
# two tests interfering with each other.
#
# There is no *.test.sh arm here yet; add one from fogproject's copy if a
# shell test ever lands.
#
# Usage: sh tests/run-all.sh
# Exit status 0 = every test passed, 1 = at least one failed.

# Internal: one test, run by a worker. Writes the test's output and exit
# status to the results directory and prints nothing.
#
# The test path comes LAST because xargs appends it.
if [ "$1" = '--one' ]; then
    results=$2
    t=$3
    name=$(basename "$t")

    # Captured rather than streamed, so a passing test contributes one line
    # and a failing one gets its output replayed in full, which is when it is
    # actually wanted. </dev/null: a test that reads stdin must not eat the
    # list xargs is reading.
    php "$t" >"$results/$name.out" 2>&1 </dev/null
    echo "$?" >"$results/$name.rc"
    exit 0
fi

testdir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
self="$testdir/run-all.sh"

jobs=${FOG_TEST_JOBS:-$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 1)}
# Anything but a positive whole number runs serially. GNU xargs reads -P 0 as
# "no limit", which is not what a 0 here would mean.
case $jobs in
    '' | *[!0-9]* | 0) jobs=1 ;;
esac

results=$(mktemp -d) || exit 1
trap 'rm -rf "$results"' EXIT
trap 'exit 1' INT TERM

# Every test, in name order (the glob sorts). `[ -f ]` drops the unexpanded
# pattern when there are no tests.
set --
for t in "$testdir"/*.test.php; do
    [ -f "$t" ] && set -- "$@" "$t"
done

# NUL-separated, because xargs otherwise splits on blanks and reads quotes.
# Guarded rather than `xargs -r`, which is not POSIX: with no tests, xargs
# would still run one worker with no test path.
if [ $# -gt 0 ]; then
    printf '%s\000' "$@" | xargs -0 -n 1 -P "$jobs" sh "$self" --one "$results"
fi

# Report in name order. A test with no recorded status never finished -- a
# worker that died, or a runner that was interrupted -- and counts as a
# failure rather than vanishing from the totals.
pass=0
fail=0
failed=''

for t in "$@"; do
    name=$(basename "$t")
    status=$(cat "$results/$name.rc" 2>/dev/null)

    if [ "$status" = 0 ]; then
        pass=$((pass + 1))
        printf 'ok    %s\n' "$name"
    else
        fail=$((fail + 1))
        failed="$failed $name"
        printf 'FAIL  %s (exit %s)\n' "$name" "${status:-none}"
        # Through $(...), as the serial runner did, so trailing blank lines
        # are dropped the same way and the replayed output is identical.
        out=$(cat "$results/$name.out" 2>/dev/null)
        printf '%s\n' "$out" | sed 's/^/      /'
    fi
done

printf '\n%d passed, %d failed\n' "$pass" "$fail"

if [ $fail -gt 0 ]; then
    printf 'failed:%s\n' "$failed" >&2
    exit 1
fi

exit 0
