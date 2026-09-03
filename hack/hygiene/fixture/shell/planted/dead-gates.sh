set -u

# Text whose gate census is known by construction: three gates stand here and
# none of the three can fire. `agent-hyg-dead-gates-selftest.sh` reads this
# tree and compares what the census counts against the three this file holds,
# and the clean tree beside it holds the same three shapes where every gate
# can fire. A rule that stops holding moves one of the numbers, and the move
# names which rule fell.

printf 'shape\ta name that only ever holds a literal zero\n'
CONST_EXIT=0
printf 'const_exit\t%s\n' "$CONST_EXIT"
test "$CONST_EXIT" -eq 0 || exit "$CONST_EXIT"

printf 'shape\ta capture that reads the printf standing in front of the work\n'
printf 'swallowed\t%s\n' "$(timeout 60 false)"
SWALLOWED_EXIT=$?
printf 'swallowed_exit\t%s\n' "$SWALLOWED_EXIT"
test "$SWALLOWED_EXIT" -eq 0 || exit "$SWALLOWED_EXIT"

printf 'shape\ta capture arm behind a command that cannot fail\n'
printf 'unreachable\n' && UNREACHED_EXIT=0 || UNREACHED_EXIT=$?
printf 'unreached_exit\t%s\n' "$UNREACHED_EXIT"
test "$UNREACHED_EXIT" -eq 0 || exit "$UNREACHED_EXIT"
