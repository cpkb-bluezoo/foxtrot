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

/* The certificates of the test vectors have Ed25519 CAs, whose signatures the
   FIPS profile cannot check, so there such a certificate does not parse.  A
   test of something else has it signed again by another CA, with everything
   else as ssh-keygen wrote it.  */

#ifndef GF_TST_RESIGN_H
#define GF_TST_RESIGN_H

#include <foxtrot/key.h>
#include <foxtrot/status.h>
#include <foxtrot/wire.h>

#include "tst-util.h"

/* Where in the N bytes at B the signature key field of a certificate with an
   Ed25519 CA begins (a string of 51 bytes that begins with that name), or N
   if there is none.  */
static inline size_t
tst_ed25519_ca_at (const uint8_t *b, size_t n)
{
  static const uint8_t ed_ca[] = {
    0, 0, 0, 51, 0, 0, 0, 11,
    's', 's', 'h', '-', 'e', 'd', '2', '5', '5', '1', '9'
  };
  size_t at;

  for (at = 0; at + sizeof ed_ca <= n; at++)
    if (memcmp (b + at, ed_ca, sizeof ed_ca) == 0)
      return at;
  return n;
}

/* Put after the AT bytes of a certificate body at B (room for CAP) the
   signature key CA and its signature; returns the certificate's length.  */
static inline size_t
tst_cert_seal (uint8_t *b, size_t at, size_t cap, const gf_key *ca)
{
  uint8_t sig[GF_SIG_MAX];
  const enum gf_sigalg *alg;
  const uint8_t *cab;
  size_t cabl, nalg = 0, sl = 0;
  gf_writer w;

  alg = gf_key_sigalgs (ca, &nalg);
  CHECK (nalg > 0);
  cab = gf_key_blob (ca, &cabl);
  gf_writer_init (&w, b + at, cap - at);
  gf_wr_string (&w, cab, cabl);
  CHECK_EQ (gf_key_sign (ca, alg[0], b, at + w.len, sig, sizeof sig, &sl),
            GF_OK);
  gf_wr_string (&w, sig, sl);
  CHECK_EQ (gf_wr_status (&w), GF_OK);
  return at + w.len;
}

/* The certificate of N bytes at B (room for CAP), which an Ed25519 CA signed,
   signed again by CA; returns its new length.  That the original is refused
   is checked, so this is for the FIPS profile only.  Anything without such a
   CA is left alone.  */
static inline size_t
tst_resign (uint8_t *b, size_t n, size_t cap, const gf_key *ca)
{
  size_t at = tst_ed25519_ca_at (b, n);
  gf_key *k = NULL;

  if (at == n)
    return n;
  CHECK_EQ (gf_key_from_blob (&k, b, n), GF_ERR_UNSUPPORTED);
  CHECK (k == NULL);
  return tst_cert_seal (b, at, cap, ca);
}

/* A P-256 CA to stand in for the Ed25519 one, made when first wanted.  */
static gf_key *tst_ca;

static inline gf_key *
tst_fips_ca (void)
{
  if (tst_ca == NULL)
    CHECK_EQ (gf_key_generate (&tst_ca, GF_KEY_ECDSA_P256, 0), GF_OK);
  return tst_ca;
}

static inline void
tst_fips_ca_free (void)
{
  gf_key_free (tst_ca);
  tst_ca = NULL;
}

/* The key or certificate HEX in B (room for CAP); returns its length.  In
   FIPS a certificate from an Ed25519 CA comes out signed by tst_fips_ca.  */
static inline size_t
tst_cert_blob (const char *hex, uint8_t *b, size_t cap)
{
  size_t n = tst_unhex (hex, b, cap);

  return tst_fips () ? tst_resign (b, n, cap, tst_fips_ca ()) : n;
}
#endif
