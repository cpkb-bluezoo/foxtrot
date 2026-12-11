#!/bin/sh
# Copyright (C) 2026 Chris Burdess <dog@gnu.org>
#
# This file is part of foxtrot.
#
# foxtrot is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# foxtrot is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public
# License along with this program.  If not, see
# <https://www.gnu.org/licenses/>.

# The fuzz driver must go on making new inputs whatever -seed it is given: a
# fuzz run that repeats one input finds nothing, and looks the same as a run
# that passes.  Used by "make check".

input=check-driver.input
crash=check-driver.crash
trap 'rm -f "$input" "$crash"' 0
printf 'one input to mutate' > "$input" || exit 99

status=0
for seed in 0 1 2 3; do
  different=$(./check-driver -runs=10000 -seed=$seed -save="$crash" "$input") \
    || exit 1
  echo "-seed=$seed: $different different inputs in 10000 runs"
  test "$different" -gt 1000 || status=1
done
exit $status
