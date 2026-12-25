dnl Process this file with autoconf to produce a configure script.
dnl
dnl Copyright (C) 2026 Chris Burdess <dog@gnu.org>
dnl
dnl This file is part of foxtrot.
dnl
dnl foxtrot is free software: you can redistribute it and/or modify it
dnl under the terms of the GNU General Public License as published
dnl by the Free Software Foundation, either version 3 of the License, or
dnl (at your option) any later version.
dnl
dnl foxtrot is distributed in the hope that it will be useful, but
dnl WITHOUT ANY WARRANTY; without even the implied warranty of
dnl MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
dnl General Public License for more details.
dnl
dnl You should have received a copy of the GNU General Public
dnl License along with this program.  If not, see
dnl <https://www.gnu.org/licenses/>.

AC_PREREQ([2.71])
AC_INIT([foxtrot], [0.0.2], [dog@gnu.org], [foxtrot],
        [https://github.com/cpkb-bluezoo/foxtrot])
AC_CONFIG_SRCDIR([src/wire.c])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_MACRO_DIRS([m4])
AC_CONFIG_HEADERS([config.h])

dnl "gnu" strictness (the default) has automake itself refuse a
dnl "make dist" that is missing README,
dnl INSTALL, NEWS, AUTHORS, ChangeLog or COPYING.
AM_INIT_AUTOMAKE([1.16 -Wall -Werror subdir-objects
                  color-tests parallel-tests])
AM_SILENT_RULES([yes])

AC_PROG_CC
AC_USE_SYSTEM_EXTENSIONS

dnl foxtrot is written in ISO C99 and is built with -std=c99 so that
dnl nothing newer sneaks in.  Fail early if the compiler cannot do it.
AC_MSG_CHECKING([whether $CC supports -std=c99])
gf_save_CFLAGS=$CFLAGS
CFLAGS="$CFLAGS -std=c99"
AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[
#if !defined __STDC_VERSION__ || __STDC_VERSION__ != 199901L
# error not C99
#endif
]])],
  [AC_MSG_RESULT([yes])],
  [AC_MSG_RESULT([no])
   AC_MSG_ERROR([a C99 compiler is required])])
CFLAGS=$gf_save_CFLAGS
STD_CFLAGS=-std=c99
AC_SUBST([STD_CFLAGS])
AM_PROG_AR
LT_INIT([win32-dll])

dnl Libtool interface versioning: current:revision:age.  Bump per the
dnl libtool manual before each release.
LIBFOXTROT_LTVERSION=1:0:0
AC_SUBST([LIBFOXTROT_LTVERSION])

dnl Message translation with GNU gettext.  The library is a plain
dnl consumer of the system gettext (glibc or an installed libintl).
AM_GNU_GETTEXT([external])
AM_GNU_GETTEXT_VERSION([0.21])

PKG_PROG_PKG_CONFIG

dnl AWS-LC is one library for both backends.  Its pkg-config file is called
dnl libcrypto, as OpenSSL's is, so PKG_CONFIG_PATH has to name AWS-LC's
dnl first.  The declarations checked are ones OpenSSL does not have, so that
dnl it is never taken for it.
AC_DEFUN([GF_FIND_AWSLC],
  [AS_IF([test "x$gf_found_awslc" != xyes],
     [PKG_CHECK_MODULES([AWSLC], [libcrypto], [],
        [AC_MSG_ERROR([AWS-LC not found (its libcrypto.pc must be on PKG_CONFIG_PATH)])])
      gf_save_CPPFLAGS=$CPPFLAGS
      CPPFLAGS="$CPPFLAGS $AWSLC_CFLAGS"
      AC_CHECK_DECLS([AWSLC_API_VERSION, NID_MLKEM768,
                      EVP_PKEY_CTX_kem_set_params,
                      RSA_new_private_key_large_e, ASN1_TIME_to_posix],
        [], [AC_MSG_ERROR([the libcrypto found is not a recent AWS-LC, with ML-KEM])],
        [[#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>]])
      CPPFLAGS=$gf_save_CPPFLAGS
      dnl A static libcrypto of AWS-LC wants the thread library.
      gf_save_LIBS=$LIBS
      AC_SEARCH_LIBS([pthread_create], [pthread])
      gf_awslc_libs="$AWSLC_LIBS $LIBS"
      LIBS=$gf_save_LIBS
      gf_found_awslc=yes])])

dnl The crypto backend.  We never implement a cipher, hash, KEM or signature
dnl scheme ourselves: everything asked of a crypto library is named in
dnl src/backend.h, and one file implements that for one library.
AC_ARG_WITH([crypto],
  [AS_HELP_STRING([--with-crypto=LIB],
     [crypto library: gcrypt or awslc @<:@default=gcrypt@:>@])],
  [], [with_crypto=gcrypt])

dnl libgcrypt's floor.  1.12.0 is the first release whose ML-KEM is the final
dnl FIPS 203 (the hybrid key exchange mlkem768x25519-sha256 does not
dnl interoperate with the draft in 1.11); but 1.12.4 is the floor, because
dnl earlier versions abort the process in gcry_pk_verify on some Ed25519
dnl public keys a peer can send (fixed in 1.12.3), and do not check the
dnl peer's point in ECDH (1.12.4).  src/be_gcrypt.c checks the same at run
dnl time.  With another backend libgcrypt is still looked for: some tests use
dnl it as a second implementation to check the library against.
PKG_CHECK_MODULES([LIBGCRYPT], [libgcrypt >= 1.12.4],
  [have_libgcrypt=yes], [have_libgcrypt=no])

AS_CASE([$with_crypto],
  [gcrypt],
    [AS_IF([test "x$have_libgcrypt" != xyes],
       [AC_MSG_ERROR([libgcrypt >= 1.12.4 is required])])
     AC_DEFINE([HAVE_SNTRUP761], [1],
       [Define if the crypto library has sntrup761])
     AC_DEFINE([HAVE_ARGON2], [1],
       [Define if the crypto library has Argon2])
     CRYPTO_CFLAGS=$LIBGCRYPT_CFLAGS
     CRYPTO_LIBS=$LIBGCRYPT_LIBS
     CRYPTO_PC_REQUIRES=libgcrypt],
  [awslc],
    [GF_FIND_AWSLC
     CRYPTO_CFLAGS=$AWSLC_CFLAGS
     CRYPTO_LIBS=$gf_awslc_libs
     CRYPTO_PC_REQUIRES=libcrypto],
  [AC_MSG_ERROR([unknown crypto backend '$with_crypto' (known: gcrypt, awslc)])])
dnl For the integration scripts, which ask a peer for algorithms by name.
HAVE_SNTRUP761=no
AS_IF([test "x$with_crypto" = xgcrypt], [HAVE_SNTRUP761=yes])
AC_SUBST([HAVE_SNTRUP761])
AC_SUBST([CRYPTO_CFLAGS])
AC_SUBST([CRYPTO_LIBS])
AC_SUBST([CRYPTO_PC_REQUIRES])
AM_CONDITIONAL([CRYPTO_GCRYPT], [test "x$with_crypto" = xgcrypt])
AM_CONDITIONAL([CRYPTO_AWSLC], [test "x$with_crypto" = xawslc])
AM_CONDITIONAL([HAVE_LIBGCRYPT], [test "x$have_libgcrypt" = xyes])

dnl The X.509 backend, for the host key and user key formats of RFC 6187
dnl (x509.h): chain parsing and validation.  Plain SSH keys and OpenSSH
dnl certificates need none; without one, X.509 keys are not available.
AC_ARG_WITH([x509],
  [AS_HELP_STRING([--with-x509=LIB],
     [library for X.509 keys (RFC 6187): gnutls, awslc or no
      @<:@default=awslc with --with-crypto=awslc, else gnutls if found@:>@])],
  [], [with_x509=default])
dnl The option's earlier form.
AC_ARG_WITH([gnutls],
  [AS_HELP_STRING([--without-gnutls], [the same as --with-x509=no])],
  [], [with_gnutls=unset])
AS_IF([test "x$with_x509" = xdefault],
  [AS_CASE([$with_gnutls],
     [no], [with_x509=no],
     [yes], [with_x509=gnutls],
     [AS_IF([test "x$with_crypto" = xawslc], [with_x509=awslc],
        [with_x509=check])])])
X509_CFLAGS=
X509_LIBS=
X509_PC_REQUIRES=
AS_CASE([$with_x509],
  [gnutls|check],
    [PKG_CHECK_MODULES([GNUTLS], [gnutls >= 3.8.0],
       [with_x509=gnutls
        X509_CFLAGS=$GNUTLS_CFLAGS
        X509_LIBS=$GNUTLS_LIBS
        X509_PC_REQUIRES=gnutls],
       [AS_IF([test "x$with_x509" = xgnutls],
          [AC_MSG_ERROR([GnuTLS >= 3.8.0 not found])])
        with_x509=no])],
  [awslc],
    [GF_FIND_AWSLC
     dnl With AWS-LC for both, the crypto backend has named it already.
     AS_IF([test "x$with_crypto" != xawslc],
       [X509_CFLAGS=$AWSLC_CFLAGS
        X509_LIBS=$gf_awslc_libs
        X509_PC_REQUIRES=libcrypto])],
  [no], [],
  [AC_MSG_ERROR([unknown X.509 backend '$with_x509' (known: gnutls, awslc, no)])])
AS_IF([test "x$with_x509" != xno],
  [AC_DEFINE([HAVE_X509], [1], [Define if there is an X.509 backend])])
AC_SUBST([X509_CFLAGS])
AC_SUBST([X509_LIBS])
AC_SUBST([X509_PC_REQUIRES])
AM_CONDITIONAL([X509_GNUTLS], [test "x$with_x509" = xgnutls])
AM_CONDITIONAL([X509_AWSLC], [test "x$with_x509" = xawslc])

dnl Warnings.  foxtrot is expected to build with zero warnings.
AC_ARG_ENABLE([warnings],
  [AS_HELP_STRING([--disable-warnings], [do not add extra compiler warnings])],
  [], [enable_warnings=yes])
WARN_CFLAGS=
AS_IF([test "x$enable_warnings" = xyes],
  [for flag in -Wall -Wextra -Wshadow -Wpointer-arith -Wstrict-prototypes \
               -Wmissing-prototypes -Wcast-qual -Wwrite-strings \
               -Wformat=2 -Wundef -pedantic; do
     GF_CHECK_CFLAG([$flag])
   done])

dnl glibc 2.43 and later make strchr, memchr and the like into macros that
dnl use _Generic, and clang with -pedantic reports that where we call them.
dnl Only where it does is that one warning turned off.  gcc with -pedantic
dnl still reports a C11 construct of our own.
AS_IF([test "x$enable_warnings" = xyes],
  [AC_MSG_CHECKING([whether calling strchr warns of a C11 extension])
   gf_save_CFLAGS=$CFLAGS
   gf_strchr_warns=no
   CFLAGS="$gf_save_CFLAGS $STD_CFLAGS -pedantic -Werror"
   AC_COMPILE_IFELSE(
     [AC_LANG_PROGRAM([[#include <string.h>]],
        [[return strchr ("", 0) == 0;]])],
     [],
     [CFLAGS="$CFLAGS -Wno-c11-extensions"
      AC_COMPILE_IFELSE(
        [AC_LANG_PROGRAM([[#include <string.h>]],
           [[return strchr ("", 0) == 0;]])],
        [gf_strchr_warns=yes
         WARN_CFLAGS="$WARN_CFLAGS -Wno-c11-extensions"])])
   CFLAGS=$gf_save_CFLAGS
   AC_MSG_RESULT([$gf_strchr_warns])])
AC_SUBST([WARN_CFLAGS])

AC_CONFIG_FILES([Makefile
                 src/Makefile
                 po/Makefile.in
                 doc/Makefile
                 tests/Makefile
                 fuzz/Makefile
                 examples/Makefile
                 integration/Makefile
                 foxtrot.pc])
AC_OUTPUT
