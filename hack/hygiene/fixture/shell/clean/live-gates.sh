set -u

# The three shapes of `../planted/dead-gates.sh` written so that every gate can
# fire, plus a pipeline whose head status is read past the tail. The census
# reports nothing here and counts four gates, so a census that answers zero
# gates on this tree has stopped looking, and the four is what says it looked.

printf 'shape\ta name a real command can give a failing value to\n'
timeout 60 false && CONST_EXIT=0 || CONST_EXIT=$?
printf 'const_exit\t%s\n' "$CONST_EXIT"
test "$CONST_EXIT" -eq 0 || exit "$CONST_EXIT"

printf 'shape\ta capture taken before anything is printed\n'
SWALLOWED_OUT="$(timeout 60 false)" && SWALLOWED_EXIT=0 || SWALLOWED_EXIT=$?
printf 'swallowed\t%s\n' "$SWALLOWED_OUT"
printf 'swallowed_exit\t%s\n' "$SWALLOWED_EXIT"
test "$SWALLOWED_EXIT" -eq 0 || exit "$SWALLOWED_EXIT"

printf 'shape\ta capture arm behind a command that can fail\n'
timeout 60 false && UNREACHED_EXIT=0 || UNREACHED_EXIT=$?
printf 'unreached_exit\t%s\n' "$UNREACHED_EXIT"
test "$UNREACHED_EXIT" -eq 0 || exit "$UNREACHED_EXIT"

printf 'shape\ta pipeline head read past its tail\n'
timeout 60 false | grep -c 'nothing'
PIPED_EXIT="${PIPESTATUS[0]}"
printf 'piped_exit\t%s\n' "$PIPED_EXIT"
test "$PIPED_EXIT" -eq 0 || exit "$PIPED_EXIT"
