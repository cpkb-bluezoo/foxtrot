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

#include "gettext.h"
#include "internal.h"

void
gf_wipe (void *secret, size_t len)
{
  volatile uint8_t *p = secret;

  while (len--)
    *p++ = 0;
}

int
gf_ct_equal (const void *a, const void *b, size_t n)
{
  const uint8_t *x = a, *y = b;
  uint8_t diff = 0;
  size_t i;

  for (i = 0; i < n; i++)
    diff |= x[i] ^ y[i];
  return diff == 0;
}

int
gf_crypto_start (enum gf_crypto_profile profile)
{
  if (profile != GF_CRYPTO_DEFAULT && profile != GF_CRYPTO_FIPS)
    return GF_ERR_INVAL;
  gfi_i18n_init ();
  /* The certificate checks are the X.509 library's, and a profile that made
     them outside FIPS would only look like one.  */
  if (profile == GF_CRYPTO_FIPS && !gfb_x509_fips ())
    return GF_ERR_UNSUPPORTED;
  return gfb_start (profile == GF_CRYPTO_FIPS);
}

enum gf_crypto_profile
gf_crypto_active_profile (void)
{
  if (gfb_ready () != GF_OK)
    return GF_CRYPTO_NONE;
  return gfb_fips () ? GF_CRYPTO_FIPS : GF_CRYPTO_DEFAULT;
}

#ifndef HAVE_X509
int
gfb_x509_fips (void)
{
  return 1;
}
#endif

int
gf_random (void *buf, size_t len)
{
  int r = gfb_ready ();

  return r == GF_OK ? gfb_random (buf, len) : r;
}

/* ------------------------------------------------------------------ */
/* Hashes                                                             */
/* ------------------------------------------------------------------ */

size_t
gf_hash_size (enum gf_hash alg)
{
  switch (alg)
    {
    case GF_HASH_SHA256: return 32;
    case GF_HASH_SHA384: return 48;
    case GF_HASH_SHA512: return 64;
    default:             return 0;
    }
}

int
gf_hash_compute (enum gf_hash alg, const void *data, size_t len,
                 uint8_t *out, size_t outlen)
{
  int r = gfb_ready ();

  if (r != GF_OK)
    return r;
  if (gf_hash_size (alg) == 0)
    return GF_ERR_UNSUPPORTED;
  if (outlen != gf_hash_size (alg) || (data == NULL && len > 0))
    return GF_ERR_INVAL;
  return gfb_hash (alg, data, len, out);
}

struct gf_hash_ctx
{
  gfb_md *md;
  enum gf_hash alg;
  int final;			/* digest holds the result.  */
  uint8_t digest[64];
};

int
gf_hash_new (gf_hash_ctx **out, enum gf_hash alg)
{
  gf_hash_ctx *h;
  int r = gfb_ready ();

  if (r != GF_OK)
    return r;
  if (out == NULL)
    return GF_ERR_INVAL;
  if (gf_hash_size (alg) == 0)
    return GF_ERR_UNSUPPORTED;
  h = calloc (1, sizeof *h);
  if (h == NULL)
    return GF_ERR_NOMEM;
  r = gfb_md_new (&h->md, alg);
  if (r != GF_OK)
    {
      free (h);
      return r;
    }
  h->alg = alg;
  *out = h;
  return GF_OK;
}

void
gf_hash_free (gf_hash_ctx *h)
{
  if (h == NULL)
    return;
  gfb_md_free (h->md);
  gf_wipe (h->digest, sizeof h->digest);
  free (h);
}

int
gf_hash_update (gf_hash_ctx *h, const void *data, size_t len)
{
  if (h == NULL || (data == NULL && len > 0))
    return GF_ERR_INVAL;
  if (h->final)
    return GF_ERR_STATE;
  if (len > 0)
    gfb_md_write (h->md, data, len);
  return GF_OK;
}

int
gf_hash_update_u32 (gf_hash_ctx *h, uint32_t v)
{
  uint8_t b[4];

  b[0] = (uint8_t) (v >> 24);
  b[1] = (uint8_t) (v >> 16);
  b[2] = (uint8_t) (v >> 8);
  b[3] = (uint8_t) v;
  return gf_hash_update (h, b, 4);
}

int
gf_hash_update_string (gf_hash_ctx *h, const void *data, size_t len)
{
  int r;

  if (len > UINT32_MAX)
    return GF_ERR_RANGE;
  r = gf_hash_update_u32 (h, (uint32_t) len);
  if (r == GF_OK)
    r = gf_hash_update (h, data, len);
  return r;
}

int
gf_hash_update_mpint (gf_hash_ctx *h, const void *data, size_t len)
{
  const uint8_t *p = data;
  static const uint8_t zero = 0;
  int r;

  if (h == NULL || (data == NULL && len > 0))
    return GF_ERR_INVAL;
  while (len > 0 && *p == 0)
    p++, len--;
  /* A magnitude with its top bit set needs a leading zero byte to stay
     positive (RFC 4251 section 5).  */
  if (len > 0 && (p[0] & 0x80))
    {
      if (len + 1 > UINT32_MAX)
        return GF_ERR_RANGE;
      r = gf_hash_update_u32 (h, (uint32_t) (len + 1));
      if (r == GF_OK)
        r = gf_hash_update (h, &zero, 1);
    }
  else
    r = gf_hash_update_u32 (h, (uint32_t) len);
  if (r == GF_OK)
    r = gf_hash_update (h, p, len);
  return r;
}

int
gf_hash_final (gf_hash_ctx *h, uint8_t *out, size_t outlen)
{
  if (h == NULL || out == NULL || outlen != gf_hash_size (h->alg))
    return GF_ERR_INVAL;
  if (!h->final)
    {
      int r = gfb_md_final (h->md, h->alg, h->digest);

      if (r != GF_OK)
        return r;
      h->final = 1;
    }
  memcpy (out, h->digest, outlen);
  return GF_OK;
}
