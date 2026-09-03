set -u

# Text whose capture census is known by construction: one name is captured at
# two separate lines, and one name is captured in a file that gates another
# name and never reads it. Both are defects a successful run cannot show, so
# only a judge that reads the text can name them.

BUILD_OUT="$(timeout 60 false)" && BUILD_EXIT=0 || BUILD_EXIT=$?
printf 'build\t%s\n' "$BUILD_OUT"
printf 'build_exit\t%s\n' "$BUILD_EXIT"
test "$BUILD_EXIT" -eq 0 || exit "$BUILD_EXIT"

printf 'arm\tfirst\n'
ARM_OUT="$(timeout 60 false)" && ARM_EXIT=0 || ARM_EXIT=$?
printf 'arm_exit\t%s\n' "$ARM_EXIT"

printf 'arm\tsecond\n'
ARM_OUT="$(timeout 60 true)" && ARM_EXIT=0 || ARM_EXIT=$?
printf 'arm_exit\t%s\n' "$ARM_EXIT"
