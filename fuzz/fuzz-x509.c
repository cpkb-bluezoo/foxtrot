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

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>
#include <string.h>

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>
#include <foxtrot/key.h>
#include <foxtrot/x509.h>

#include "fuzz-common.h"
#include "../tests/vectors-x509.h"

#ifdef HAVE_X509
static gf_x509_trust *trust, *strict;
#endif

int
LLVMFuzzerInitialize (int *argc, char ***argv)
{
  (void) argc;
  (void) argv;
  gf_crypto_start (GF_CRYPTO_DEFAULT);
#ifdef HAVE_X509
  {
    static uint8_t root[8192], inter[8192], crl[8192];

    if (gf_x509_trust_new (&trust) != GF_OK || gf_x509_trust_new (&strict) != GF_OK
        || gf_x509_trust_add_ca (trust, root, fuzz_unhex (vec_x_root, root, sizeof root)) != GF_OK
        || gf_x509_trust_add_ca (strict, root, fuzz_unhex (vec_x_root, root, sizeof root)) != GF_OK
        || gf_x509_trust_add_ca (strict, inter, fuzz_unhex (vec_x_inter, inter, sizeof inter)) != GF_OK
        || gf_x509_trust_add_crl (strict, crl, fuzz_unhex (vec_x_crl, crl, sizeof crl)) != GF_OK)
      abort ();
    gf_x509_trust_require_ocsp (strict, 1);
  }
#endif
  return 0;
}

/* An RFC 6187 blob (chain and OCSP responses) is parsed, checked against a
   trust store for both purposes, at several times, and its names read.  */
int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
#ifdef HAVE_X509
  gf_key *k = NULL;
  static const uint64_t times[] = { 1700000000, 0, 1500000000, 4000000000u };
  size_t i;

  if (gf_key_from_blob (&k, data, size) != GF_OK)
    return 0;
  if (gf_x509_chain_length (k) > 0)
    for (i = 0; i < 4; i++)
      {
        const char *why;

        (void) gf_x509_verify (trust, k, GF_X509_SERVER, "host.example.org", times[i], &why);
        (void) gf_x509_verify (trust, k, GF_X509_CLIENT, NULL, times[i], &why);
        (void) gf_x509_verify (strict, k, GF_X509_SERVER, NULL, times[i], &why);
      }
  if (gf_x509_chain_length (k) > 0)
    {
      char text[512];
      size_t pos = 0;
      int type;

      (void) gf_x509_subject (k, text, sizeof text);
      /* Once with little room, too.  */
      (void) gf_x509_subject (k, text, 1 + data[size - 1] % 64);
      while (gf_x509_san (k, &pos, &type, text, sizeof text) == 1)
        ;
    }
  gf_key_free (k);
#else
  (void) data;
  (void) size;
#endif
  return 0;
}
