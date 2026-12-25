##
## Copyright (C) 2026 Chris Burdess <dog@gnu.org>
##
## This file is part of foxtrot.
##
## foxtrot is free software: you can redistribute it and/or modify it
## under the terms of the GNU General Public License as published
## by the Free Software Foundation, either version 3 of the License, or
## (at your option) any later version.
##
## foxtrot is distributed in the hope that it will be useful, but
## WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
## General Public License for more details.
##
## You should have received a copy of the GNU General Public
## License along with this program.  If not, see
## <https://www.gnu.org/licenses/>.

AM_CPPFLAGS = -I$(top_srcdir)/include
AM_CFLAGS = $(STD_CFLAGS) $(WARN_CFLAGS)
LDADD = $(top_builddir)/src/libfoxtrot.la

UNIT_TESTS = test-wire test-packet test-ident test-key test-kexinit test-policy test-conn test-conn-attack test-auth test-chan test-sftp test-session test-cert test-knownhosts test-sk test-x509 test-authkeys test-krl test-certsign test-agent test-fips

# These also call libgcrypt, to check the library from outside, so they need
# it whatever the backend.  test-start is about libgcrypt's own start.
if HAVE_LIBGCRYPT
UNIT_TESTS += test-kex test-keyfile test-keyfmt
endif
if CRYPTO_GCRYPT
UNIT_TESTS += test-start
endif

TESTS = $(UNIT_TESTS)
check_PROGRAMS = $(UNIT_TESTS)

EXTRA_DIST = tst-util.h tst-pair.h tst-resign.h vectors-packet.h gen-packet-vectors.py \
  vectors-key.h gen-key-vectors.py \
  vectors-kex.h gen-kex-vectors.py \
  vectors-cert.h gen-cert-vectors.py \
  vectors-knownhosts.h gen-knownhosts-vectors.py \
  vectors-sk.h gen-sk-vectors.py \
  vectors-skfile.h gen-skfile-vectors.py \
  vectors-keyfile.h gen-keyfile-vectors.py \
  vectors-x509.h vectors-x509-strict.h gen-x509-vectors.py gen-x509-strict-vectors.py \
  vectors-krl.h gen-krl-vectors.py \
  vectors-keyfmt.h gen-keyfmt-vectors.py \
  vectors-agent.h gen-agent-vectors.py vecnotice.py

# Calls libgcrypt's KEM interface directly to check the hybrid methods'
# composition from outside.
# Watches libgcrypt to see that the library does not start it.
test_start_CFLAGS = $(AM_CFLAGS) $(LIBGCRYPT_CFLAGS)
test_start_LDADD = $(LDADD) $(LIBGCRYPT_LIBS)
test_kex_CFLAGS = $(AM_CFLAGS) $(LIBGCRYPT_CFLAGS)
test_kex_LDADD = $(LDADD) $(LIBGCRYPT_LIBS)
test_keyfile_CFLAGS = $(AM_CFLAGS) $(LIBGCRYPT_CFLAGS)
test_keyfmt_CFLAGS = $(AM_CFLAGS) $(LIBGCRYPT_CFLAGS)
test_keyfmt_LDADD = $(LDADD) $(LIBGCRYPT_LIBS)
test_keyfile_LDADD = $(LDADD) $(LIBGCRYPT_LIBS)
