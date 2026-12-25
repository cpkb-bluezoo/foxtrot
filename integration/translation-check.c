/* Copyright (C) 2026 Chris Burdess <dog@gnu.org>

   This file is part of foxtrot.

   foxtrot is free software: you can redistribute it and/or modify it
   under the terms of the GNU General Public License as published
   by the Free Software Foundation, either version 3 of the License, or
   (at your option) any later version.

   foxtrot is distributed in the hope that it will be useful, but
   WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
   General Public License for more details.

   You should have received a copy of the GNU General Public
   License along with this program.  If not, see
   <https://www.gnu.org/licenses/>.  */

/* translation-check DIRECTORY: ask the library for reasons a person might
   read, with the catalogue under DIRECTORY in which translation.sh has
   marked every translation with "T:", and fail for one that comes back
   untranslated.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <locale.h>
#include <stdio.h>
#include <string.h>

#ifdef ENABLE_NLS
# include <libintl.h>

# include <foxtrot/crypto.h>
# include <foxtrot/key.h>
# include <foxtrot/status.h>
# include <foxtrot/x509.h>

# include "vectors-cert.h"
# ifdef HAVE_X509
#  include "vectors-x509.h"
# endif

# define NOW 1700000000u

static int failures;

static void
expect (const char *what, const char *text)
{
  int ok = text != NULL && strncmp (text, "T:", 2) == 0;

  printf ("%s %s: %s\n", ok ? "ok  " : "FAIL", what, text ? text : "(none)");
  if (!ok)
    failures++;
}

static size_t
unhex (const char *hex, uint8_t *out, size_t cap)
{
  size_t n = 0;
  unsigned int byte;

  while (n < cap && sscanf (hex + 2 * n, "%2x", &byte) == 1)
    out[n++] = (uint8_t) byte;
  return n;
}

static gf_key *
key_from_hex (const char *hex)
{
  static uint8_t blob[16384];
  gf_key *k = NULL;

  if (gf_key_from_blob (&k, blob, unhex (hex, blob, sizeof blob)) != GF_OK)
    return NULL;
  return k;
}

static void
certificate (const char *what, const char *hex, int type, uint64_t now)
{
  gf_key *k = key_from_hex (hex);
  const char *why = NULL;

  if (k != NULL)
    (void) gf_cert_check (k, type, now, &why);
  expect (what, why);
  gf_key_free (k);
}

# ifdef HAVE_X509
static void
chain (const char *what, const gf_x509_trust *t, const char *hex,
       const char *name, uint64_t now)
{
  gf_key *k = key_from_hex (hex);
  const char *why = NULL;

  if (k != NULL)
    (void) gf_x509_verify (t, k, GF_X509_SERVER, name, now, &why);
  expect (what, why);
  gf_key_free (k);
}

static void
chains (void)
{
  static uint8_t root[8192];
  gf_x509_trust *t = NULL;

  if (gf_x509_trust_new (&t) != GF_OK
      || gf_x509_trust_add_ca (t, root,
                               unhex (vec_x_root, root, sizeof root)) != GF_OK)
    {
      expect ("trust store", NULL);
      gf_x509_trust_free (t);
      return;
    }
  chain ("chain expired", t, vec_x_expired_blob, NULL, NOW);
  chain ("chain early", t, vec_x_p256_blob, NULL, 1500000000u);
  chain ("chain without signer", t, vec_x_p256_alone_blob, NULL, NOW);
  chain ("chain for another host", t, vec_x_p256_blob, "other.example.org",
         NOW);
  gf_x509_trust_require_ocsp (t, 1);
  chain ("chain without OCSP", t, vec_x_p256_blob, NULL, NOW);
  gf_x509_trust_free (t);
}
# endif

int
main (int argc, char **argv)
{
  const char *locale = setlocale (LC_ALL, "");

  if (argc != 2)
    return 99;
  if (locale == NULL || strcmp (locale, "C") == 0)
    {
      puts ("no locale to translate into; skipping");
      return 77;
    }
  if (gf_crypto_start (GF_CRYPTO_DEFAULT) != GF_OK)
    return 99;
  /* After the library has named its own directory.  */
  if (bindtextdomain ("foxtrot", argv[1]) == NULL)
    return 99;
  /* The control: if this one fails, the catalogue is not being read.  */
  expect ("status", gf_strerror (GF_ERR_AUTH));
  /* The vectors' certificates are signed with Ed25519, which the FIPS
     profile cannot check.  The messages are the same in either profile.  */
  if (gf_crypto_active_profile () != GF_CRYPTO_FIPS)
    {
      certificate ("certificate early", vec_ed_user_cert, GF_CERT_USER,
                   1500000000u);
      certificate ("certificate expired", vec_expired_cert, GF_CERT_USER, NOW);
      certificate ("certificate of the wrong type", vec_ed_user_cert,
                   GF_CERT_HOST, NOW);
      certificate ("certificate with an unknown option",
                   vec_unknown_critical_cert, GF_CERT_USER, NOW);
    }
# ifdef HAVE_X509
  chains ();
# endif
  return failures ? 1 : 0;
}

#else

int
main (void)
{
  puts ("built without translation; skipping");
  return 77;
}

#endif
