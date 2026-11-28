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

# The library's text for people can be translated: extract the messages as
# "make dist" does, translate each to itself marked "T:", and have
# translation-check ask the library for them.  Needs xgettext, msgfmt and a
# UTF-8 locale other than C (set GF_LOCALE to choose it).

srcdir=${srcdir:-.}
builddir=${builddir:-.}

[ -n "$GF_NO_INTEROP" ] && exit 77
XGETTEXT=${XGETTEXT_PROG:-xgettext}
MSGFMT=${MSGFMT_PROG:-msgfmt}
command -v "$XGETTEXT" >/dev/null 2>&1 || exit 77
command -v "$MSGFMT" >/dev/null 2>&1 || exit 77
locale=${GF_LOCALE:-$(locale -a 2>/dev/null | grep -i '\.utf-*8$' \
  | grep -v -i -e '^c\.' -e '^posix\.' | head -n 1)}
if [ -z "$locale" ]; then
  echo "no UTF-8 locale other than C; skipping"
  exit 77
fi

dir=$(mktemp -d "${TMPDIR:-/tmp}/foxtrot-translation.XXXXXX") || exit 99
trap 'rm -rf "$dir"' EXIT HUP INT TERM

"$XGETTEXT" --keyword=_ --keyword=N_ --no-wrap --from-code=UTF-8 \
  -D "$srcdir/.." -f "$srcdir/../po/POTFILES.in" -o "$dir/foxtrot.pot" \
  || exit 99
awk 'BEGIN { print "msgid \"\""
             print "msgstr \"Content-Type: text/plain; charset=UTF-8\\n\"" }
     /^msgid "[^"]/ { text = substr ($0, 8, length ($0) - 8)
                   print ""
                   print "msgid \"" text "\""
                   print "msgstr \"T:" text "\"" }' \
  "$dir/foxtrot.pot" > "$dir/xx.po" || exit 99
mkdir -p "$dir/xx/LC_MESSAGES" || exit 99
"$MSGFMT" -o "$dir/xx/LC_MESSAGES/foxtrot.mo" "$dir/xx.po" || exit 99

LC_ALL=$locale LANGUAGE=xx "$builddir/translation-check" "$dir"
