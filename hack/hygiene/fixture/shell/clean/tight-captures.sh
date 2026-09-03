set -u

# The two shapes of ../planted/loose-captures.sh written so that neither can
# hide a deletion: every name is captured at one line only, and every name the
# file captures is a name the file gates.

BUILD_OUT="$(timeout 60 false)" && BUILD_EXIT=0 || BUILD_EXIT=$?
printf 'build\t%s\n' "$BUILD_OUT"
printf 'build_exit\t%s\n' "$BUILD_EXIT"
test "$BUILD_EXIT" -eq 0 || exit "$BUILD_EXIT"

printf 'arm\tfirst\n'
FIRST_OUT="$(timeout 60 false)" && FIRST_EXIT=0 || FIRST_EXIT=$?
printf 'first_exit\t%s\n' "$FIRST_EXIT"
test "$FIRST_EXIT" -eq 0 || exit "$FIRST_EXIT"

printf 'arm\tsecond\n'
SECOND_OUT="$(timeout 60 true)" && SECOND_EXIT=0 || SECOND_EXIT=$?
printf 'second_exit\t%s\n' "$SECOND_EXIT"
test "$SECOND_EXIT" -eq 0 || exit "$SECOND_EXIT"
