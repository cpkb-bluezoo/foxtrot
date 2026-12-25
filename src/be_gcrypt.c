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

/* The backend (backend.h) on libgcrypt.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>
#include <string.h>

#include <gcrypt.h>

#include "backend.h"

/* The oldest libgcrypt we run on.  1.12.0 has the final ML-KEM; but before
   1.12.3 a public key with an awkward Ed25519 point made gcry_pk_verify
   abort the process ("mulm_25519: different sizes"), which a peer can
   send, and before 1.12.4 ECDH did not check its peer's point.  Both
   are fatal for a network daemon, and an application cannot catch an
   abort.  */
#define GF_MIN_GCRYPT "1.12.4"

#if GFB_MLKEM768_EK != GCRY_KEM_MLKEM768_PUBKEY_LEN \
  || GFB_MLKEM768_DK != GCRY_KEM_MLKEM768_SECKEY_LEN \
  || GFB_MLKEM768_CT != GCRY_KEM_MLKEM768_CIPHER_LEN \
  || GFB_MLKEM1024_EK != GCRY_KEM_MLKEM1024_PUBKEY_LEN \
  || GFB_MLKEM1024_DK != GCRY_KEM_MLKEM1024_SECKEY_LEN \
  || GFB_MLKEM1024_CT != GCRY_KEM_MLKEM1024_CIPHER_LEN \
  || GFB_SNTRUP761_EK != GCRY_KEM_SNTRUP761_PUBKEY_LEN \
  || GFB_SNTRUP761_DK != GCRY_KEM_SNTRUP761_SECKEY_LEN \
  || GFB_SNTRUP761_CT != GCRY_KEM_SNTRUP761_CIPHER_LEN
# error backend.h and libgcrypt disagree about a KEM size
#endif

/* ------------------------------------------------------------------ */
/* Library                                                            */
/* ------------------------------------------------------------------ */

int
gfb_ready (void)
{
  if (!gcry_control (GCRYCTL_INITIALIZATION_FINISHED_P))
    return GF_ERR_NOT_STARTED;
  /* The version is checked here too: an application that initialized
     libgcrypt itself need not have asked for a new enough one, and an
     older one aborts the process on a peer's Ed25519 point, which is not
     something a caller can catch.  */
  return gcry_check_version (GF_MIN_GCRYPT) ? GF_OK : GF_ERR_CRYPTO;
}

int
gfb_fips (void)
{
  return gfb_ready () == GF_OK && gcry_fips_mode_active ();
}

int
gfb_start (int fips)
{
  int running = gcry_control (GCRYCTL_INITIALIZATION_FINISHED_P);

  /* FIPS mode can be asked for only before libgcrypt is initialized, and
     before the version check, which starts it.  */
  if (fips && !running)
    gcry_control (GCRYCTL_FORCE_FIPS_MODE, 0);
  if (!gcry_check_version (GF_MIN_GCRYPT))
    return GF_ERR_CRYPTO;
  if (!running)
    gcry_control (GCRYCTL_INITIALIZATION_FINISHED, 0);
  return fips && !gcry_fips_mode_active () ? GF_ERR_UNSUPPORTED : GF_OK;
}

int
gfb_random (void *buf, size_t len)
{
  gcry_randomize (buf, len, GCRY_STRONG_RANDOM);
  return GF_OK;
}

/* ------------------------------------------------------------------ */
/* Hashes                                                             */
/* ------------------------------------------------------------------ */

static int
hash_algo (enum gf_hash alg)
{
  switch (alg)
    {
    case GF_HASH_SHA256: return GCRY_MD_SHA256;
    case GF_HASH_SHA384: return GCRY_MD_SHA384;
    case GF_HASH_SHA512: return GCRY_MD_SHA512;
    default:             return 0;
    }
}

int
gfb_hash (enum gf_hash alg, const void *data, size_t len, uint8_t *out)
{
  gcry_md_hash_buffer (hash_algo (alg), out, data, len);
  return GF_OK;
}

int
gfb_sha1 (const void *data, size_t len, uint8_t out[GFB_SHA1_LEN])
{
  gcry_md_hash_buffer (GCRY_MD_SHA1, out, data, len);
  return GF_OK;
}

int
gfb_hmac_sha1 (const void *key, size_t keylen, const void *data, size_t len,
               uint8_t out[GFB_SHA1_LEN])
{
  gcry_mac_hd_t h;
  size_t n = GFB_SHA1_LEN;
  int r = GF_ERR_CRYPTO;

  if (gcry_mac_open (&h, GCRY_MAC_HMAC_SHA1, 0, NULL))
    return GF_ERR_CRYPTO;
  if (gcry_mac_setkey (h, key, keylen) == 0
      && gcry_mac_write (h, data, len) == 0
      && gcry_mac_read (h, out, &n) == 0 && n == GFB_SHA1_LEN)
    r = GF_OK;
  gcry_mac_close (h);
  return r;
}

/* A gfb_md is libgcrypt's own handle, so that there is no second object to
   allocate.  */
static gcry_md_hd_t
md_handle (gfb_md *m)
{
  return (gcry_md_hd_t) (void *) m;
}

int
gfb_md_new (gfb_md **out, enum gf_hash alg)
{
  gcry_md_hd_t h;

  if (gcry_md_open (&h, hash_algo (alg), GCRY_MD_FLAG_SECURE))
    return GF_ERR_CRYPTO;
  *out = (gfb_md *) (void *) h;
  return GF_OK;
}

void
gfb_md_write (gfb_md *m, const void *data, size_t len)
{
  gcry_md_write (md_handle (m), data, len);
}

int
gfb_md_final (gfb_md *m, enum gf_hash alg, uint8_t *out)
{
  gcry_md_final (md_handle (m));
  memcpy (out, gcry_md_read (md_handle (m), hash_algo (alg)),
          gf_hash_size (alg));
  return GF_OK;
}

void
gfb_md_free (gfb_md *m)
{
  if (m != NULL)
    gcry_md_close (md_handle (m));
}

/* ------------------------------------------------------------------ */
/* Packet ciphers                                                     */
/* ------------------------------------------------------------------ */

/* A gfb_chacha, likewise, is libgcrypt's handle.  */
static gcry_cipher_hd_t
chacha_handle (gfb_chacha *c)
{
  return (gcry_cipher_hd_t) (void *) c;
}

int
gfb_chacha_new (gfb_chacha **out, const uint8_t key[32],
                const uint8_t nonce[8])
{
  gcry_cipher_hd_t h;

  if (gcry_cipher_open (&h, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM,
                        GCRY_CIPHER_SECURE))
    return GF_ERR_CRYPTO;
  if (gcry_cipher_setkey (h, key, 32) || gcry_cipher_setiv (h, nonce, 8))
    {
      gcry_cipher_close (h);
      return GF_ERR_CRYPTO;
    }
  *out = (gfb_chacha *) (void *) h;
  return GF_OK;
}

int
gfb_chacha_xor (gfb_chacha *c, uint8_t *out, const uint8_t *in, size_t len)
{
  gcry_error_t e;

  /* libgcrypt works in place when there is no input.  */
  e = in == out
    ? gcry_cipher_encrypt (chacha_handle (c), out, len, NULL, 0)
    : gcry_cipher_encrypt (chacha_handle (c), out, len, in, len);
  return e ? GF_ERR_CRYPTO : GF_OK;
}

void
gfb_chacha_free (gfb_chacha *c)
{
  if (c != NULL)
    gcry_cipher_close (chacha_handle (c));
}

int
gfb_poly1305 (const uint8_t key[32], const uint8_t *data, size_t len,
              uint8_t tag[16])
{
  gcry_mac_hd_t m;
  size_t n = 16;
  int r = GF_ERR_CRYPTO;

  if (gcry_mac_open (&m, GCRY_MAC_POLY1305, GCRY_MAC_FLAG_SECURE, NULL))
    return GF_ERR_CRYPTO;
  if (gcry_mac_setkey (m, key, 32) == 0
      && gcry_mac_write (m, data, len) == 0
      && gcry_mac_read (m, tag, &n) == 0 && n == 16)
    r = GF_OK;
  gcry_mac_close (m);
  return r;
}

/* Give the context its nonce.  The protocol makes it (RFC 5647: a fixed
   field and a counter), and libgcrypt's FIPS mode will not take such a nonce
   with gcry_cipher_setiv to encrypt under: it wants to have made the IV
   itself.  So there the nonce is handed over as the fixed field of an IV it
   generates with nothing added, which gives the same bytes;
   gcry_cipher_geniv then says what it will use.  Returns nonzero on
   failure.  */
static int
gcm_nonce (gcry_cipher_hd_t h, const uint8_t iv[12], int seal)
{
  uint8_t used[12];

  if (!seal || !gcry_fips_mode_active ())
    return gcry_cipher_setiv (h, iv, 12) != 0;
  return gcry_cipher_setup_geniv (h, GCRY_CIPHER_GENIV_METHOD_CONCAT,
                                  iv, 12, used, 0)
    || gcry_cipher_geniv (h, used, sizeof used)
    || memcmp (used, iv, sizeof used) != 0;
}

static int
gcm_new (gcry_cipher_hd_t *h, const uint8_t *key, size_t keylen,
         const uint8_t iv[12], const uint8_t *aad, size_t aadlen, int seal)
{
  if (gcry_cipher_open (h, keylen == 16 ? GCRY_CIPHER_AES128
                                        : GCRY_CIPHER_AES256,
                        GCRY_CIPHER_MODE_GCM, GCRY_CIPHER_SECURE))
    return GF_ERR_CRYPTO;
  if (gcry_cipher_setkey (*h, key, keylen)
      || gcm_nonce (*h, iv, seal)
      || (aadlen > 0 && gcry_cipher_authenticate (*h, aad, aadlen)))
    {
      gcry_cipher_close (*h);
      return GF_ERR_CRYPTO;
    }
  return GF_OK;
}

int
gfb_gcm_seal (const uint8_t *key, size_t keylen, const uint8_t iv[12],
              const uint8_t *aad, size_t aadlen, uint8_t *buf, size_t len,
              uint8_t tag[16])
{
  gcry_cipher_hd_t h;
  int r = gcm_new (&h, key, keylen, iv, aad, aadlen, 1);

  if (r != GF_OK)
    return r;
  if (gcry_cipher_encrypt (h, buf, len, NULL, 0)
      || gcry_cipher_gettag (h, tag, 16))
    r = GF_ERR_CRYPTO;
  gcry_cipher_close (h);
  return r;
}

int
gfb_gcm_open (const uint8_t *key, size_t keylen, const uint8_t iv[12],
              const uint8_t *aad, size_t aadlen, uint8_t *buf, size_t len,
              const uint8_t tag[16])
{
  gcry_cipher_hd_t h;
  int r = gcm_new (&h, key, keylen, iv, aad, aadlen, 0);

  if (r != GF_OK)
    return r;
  if (gcry_cipher_decrypt (h, buf, len, NULL, 0)
      || gcry_cipher_checktag (h, tag, 16))
    r = GF_ERR_CRYPTO;
  gcry_cipher_close (h);
  return r;
}

/* ------------------------------------------------------------------ */
/* Key exchange                                                       */
/* ------------------------------------------------------------------ */

struct curve
{
  int algo;			/* gcry_kem algorithm.  */
  const char *name;		/* NIST curve name, NULL for X25519.  */
  size_t pub, sec, raw;		/* raw: what the KEM calls the secret.  */
};

static const struct curve *
curve_of (enum gfb_curve c)
{
  static const struct curve curves[] = {
    { GCRY_KEM_RAW_X25519, NULL, 32, 32, 32 },
    { GCRY_KEM_RAW_P256R1, "NIST P-256", 65, 32, 65 },
    { GCRY_KEM_RAW_P384R1, "NIST P-384", 97, 48, 97 }
  };

  return &curves[c - GFB_CURVE_X25519];
}

/* The shared secret from the KEM's raw output.  For the NIST curves
   libgcrypt returns the whole point (0x04 x y) and ECDH uses x alone
   (RFC 5656 section 4).  */
static int
ec_shared (const struct curve *cv, const uint8_t *raw, uint8_t *shared)
{
  if (cv->name == NULL)
    memcpy (shared, raw, 32);
  else
    {
      if (raw[0] != 0x04)
        return GF_ERR_CRYPTO;
      memcpy (shared, raw + 1, cv->sec);
    }
  return GF_OK;
}

int
gfb_ec_keypair (enum gfb_curve c, uint8_t *pub, uint8_t *sec)
{
  const struct curve *cv = curve_of (c);

  return gcry_kem_keypair (cv->algo, pub, cv->pub, sec, cv->sec)
    ? GF_ERR_CRYPTO : GF_OK;
}

int
gfb_ec_encap (enum gfb_curve c, const uint8_t *peer, uint8_t *pub,
              uint8_t *shared)
{
  const struct curve *cv = curve_of (c);
  uint8_t raw[97];
  int r = GF_ERR_CRYPTO;

  if (!gcry_kem_encap (cv->algo, peer, cv->pub, pub, cv->pub, raw, cv->raw,
                       NULL, 0))
    r = ec_shared (cv, raw, shared);
  gf_wipe (raw, sizeof raw);
  return r;
}

int
gfb_ec_decap (enum gfb_curve c, const uint8_t *sec, const uint8_t *peer,
              uint8_t *shared)
{
  const struct curve *cv = curve_of (c);
  uint8_t raw[97];
  int r = GF_ERR_CRYPTO;

  if (!gcry_kem_decap (cv->algo, sec, cv->sec, peer, cv->pub, raw, cv->raw,
                       NULL, 0))
    r = ec_shared (cv, raw, shared);
  gf_wipe (raw, sizeof raw);
  return r;
}

/* libgcrypt's ECDH does not check the peer's point itself.  */
int
gfb_ec_point_ok (enum gfb_curve c, const uint8_t *q)
{
  const struct curve *cv = curve_of (c);
  gcry_ctx_t ctx = NULL;
  gcry_mpi_t x = NULL, y = NULL, p = NULL;
  gcry_mpi_point_t pt = NULL;
  size_t n = (cv->pub - 1) / 2;
  int ok = 0;

  if (cv->name == NULL || q[0] != 0x04)
    return 0;
  if (gcry_mpi_ec_new (&ctx, NULL, cv->name))
    return 0;
  if (gcry_mpi_scan (&x, GCRYMPI_FMT_USG, q + 1, n, NULL))
    x = NULL;
  if (gcry_mpi_scan (&y, GCRYMPI_FMT_USG, q + 1 + n, n, NULL))
    y = NULL;
  p = gcry_mpi_ec_get_mpi ("p", ctx, 1);
  pt = gcry_mpi_point_new (0);
  if (x != NULL && y != NULL && p != NULL && pt != NULL
      && gcry_mpi_cmp (x, p) < 0 && gcry_mpi_cmp (y, p) < 0)
    {
      gcry_mpi_point_set (pt, x, y, GCRYMPI_CONST_ONE);
      ok = gcry_mpi_ec_curve_point (pt, ctx);
    }
  gcry_mpi_point_release (pt);
  gcry_mpi_release (x);
  gcry_mpi_release (y);
  gcry_mpi_release (p);
  gcry_ctx_release (ctx);
  return ok;
}

struct kem
{
  int algo;
  size_t ek, dk, ct;
};

static const struct kem *
kem_of (enum gfb_kem k)
{
  static const struct kem kems[] = {
    { GCRY_KEM_MLKEM768, GFB_MLKEM768_EK, GFB_MLKEM768_DK, GFB_MLKEM768_CT },
    { GCRY_KEM_MLKEM1024, GFB_MLKEM1024_EK, GFB_MLKEM1024_DK,
      GFB_MLKEM1024_CT },
    { GCRY_KEM_SNTRUP761, GFB_SNTRUP761_EK, GFB_SNTRUP761_DK,
      GFB_SNTRUP761_CT }
  };

  return &kems[k - GFB_MLKEM768];
}

int
gfb_kem_keypair (enum gfb_kem k, uint8_t *ek, uint8_t *dk)
{
  const struct kem *m = kem_of (k);

  return gcry_kem_keypair (m->algo, ek, m->ek, dk, m->dk)
    ? GF_ERR_CRYPTO : GF_OK;
}

int
gfb_kem_encap (enum gfb_kem k, const uint8_t *ek, uint8_t *ct, uint8_t *ss)
{
  const struct kem *m = kem_of (k);

  return gcry_kem_encap (m->algo, ek, m->ek, ct, m->ct, ss, GFB_KEM_SS,
                         NULL, 0)
    ? GF_ERR_CRYPTO : GF_OK;
}

int
gfb_kem_decap (enum gfb_kem k, const uint8_t *dk, const uint8_t *ct,
               uint8_t *ss)
{
  const struct kem *m = kem_of (k);

  return gcry_kem_decap (m->algo, dk, m->dk, ct, m->ct, ss, GFB_KEM_SS,
                         NULL, 0)
    ? GF_ERR_CRYPTO : GF_OK;
}

/* ------------------------------------------------------------------ */
/* Keys                                                               */
/* ------------------------------------------------------------------ */

struct gfb_pubkey
{
  gcry_sexp_t s;
  enum gf_keytype type;
};

struct gfb_privkey
{
  gcry_sexp_t s;
  enum gf_keytype type;
};

static const char *
curve_name (enum gf_keytype type)
{
  return type == GF_KEY_ECDSA_P256 ? "NIST P-256" : "NIST P-384";
}

static gcry_mpi_t
mpi_from (const uint8_t *data, size_t len)
{
  gcry_mpi_t m = NULL;

  if (gcry_mpi_scan (&m, GCRYMPI_FMT_USG, data, len, NULL))
    return NULL;
  return m;
}

/* The binary content of the token NAME inside S, copied to the CAP bytes at
   OUT.  */
static int
sexp_bytes (gcry_sexp_t s, const char *name, uint8_t *out, size_t cap,
            size_t *len)
{
  gcry_sexp_t t = gcry_sexp_find_token (s, name, 0);
  const char *d;
  int r = GF_ERR_CRYPTO;

  if (t == NULL)
    return r;
  d = gcry_sexp_nth_data (t, 1, len);
  if (d != NULL && *len > 0 && *len <= cap)
    {
      memcpy (out, d, *len);
      r = GF_OK;
    }
  gcry_sexp_release (t);
  return r;
}

static gcry_mpi_t
sexp_mpi (gcry_sexp_t s, const char *name)
{
  gcry_sexp_t t = gcry_sexp_find_token (s, name, 0);
  gcry_mpi_t m;

  if (t == NULL)
    return NULL;
  m = gcry_sexp_nth_mpi (t, 1, GCRYMPI_FMT_USG);
  gcry_sexp_release (t);
  return m;
}

/* The magnitude of M, without leading zeros, into the CAP bytes at OUT; with
   PAD nonzero, left-padded with zeros to PAD bytes.  */
static int
mpi_bytes (gcry_mpi_t m, size_t pad, uint8_t *out, size_t cap, size_t *len)
{
  size_t n = (gcry_mpi_get_nbits (m) + 7) / 8, total = n > pad ? n : pad;

  if (total > cap)
    return GF_ERR_CRYPTO;
  if (n > 0
      && gcry_mpi_print (GCRYMPI_FMT_USG, out + (total - n), n, NULL, m))
    return GF_ERR_CRYPTO;
  memset (out, 0, total - n);
  *len = total;
  return GF_OK;
}

static int
sexp_magnitude (gcry_sexp_t s, const char *name, size_t pad, uint8_t *out,
                size_t cap, size_t *len)
{
  gcry_mpi_t m = sexp_mpi (s, name);
  int r = m ? mpi_bytes (m, pad, out, cap, len) : GF_ERR_CRYPTO;

  gcry_mpi_release (m);
  return r;
}

int
gfb_pubkey_new (gfb_pubkey **out, enum gf_keytype type,
                const struct gfb_parts *parts)
{
  gfb_pubkey *k = calloc (1, sizeof *k);
  gcry_error_t err;

  if (k == NULL)
    return GF_ERR_NOMEM;
  k->type = type;
  if (type == GF_KEY_RSA)
    {
      gcry_mpi_t n = mpi_from (parts->n.data, parts->n.len);
      gcry_mpi_t e = mpi_from (parts->e.data, parts->e.len);

      err = n != NULL && e != NULL
        ? gcry_sexp_build (&k->s, NULL, "(public-key (rsa (n %m)(e %m)))", n, e)
        : GPG_ERR_ENOMEM;
      gcry_mpi_release (n);
      gcry_mpi_release (e);
    }
  else if (type == GF_KEY_ED25519)
    err = gcry_sexp_build (&k->s, NULL,
                           "(public-key (ecc (curve Ed25519)(flags eddsa)(q %b)))",
                           (int) parts->point.len, parts->point.data);
  else
    err = gcry_sexp_build (&k->s, NULL, "(public-key (ecc (curve %s)(q %b)))",
                           curve_name (type), (int) parts->point.len,
                           parts->point.data);
  if (err)
    {
      gfb_pubkey_free (k);
      return GF_ERR_CRYPTO;
    }
  *out = k;
  return GF_OK;
}

void
gfb_pubkey_free (gfb_pubkey *k)
{
  if (k == NULL)
    return;
  gcry_sexp_release (k->s);
  free (k);
}

static int
build_rsa (gcry_sexp_t *out, const struct gfb_parts *parts)
{
  gcry_mpi_t n = mpi_from (parts->n.data, parts->n.len);
  gcry_mpi_t e = mpi_from (parts->e.data, parts->e.len);
  gcry_mpi_t d = mpi_from (parts->d.data, parts->d.len);
  gcry_mpi_t p = mpi_from (parts->p.data, parts->p.len);
  gcry_mpi_t q = mpi_from (parts->q.data, parts->q.len);
  gcry_mpi_t u = gcry_mpi_new (0), lo, hi;
  int r = GF_ERR_NOMEM;

  if (n == NULL || e == NULL || d == NULL || p == NULL || q == NULL
      || u == NULL)
    goto done;
  /* libgcrypt wants p < q and u = p^-1 mod q.  */
  lo = gcry_mpi_cmp (p, q) > 0 ? q : p;
  hi = lo == p ? q : p;
  if (!gcry_mpi_invm (u, lo, hi))
    r = GF_ERR_ENCODING;
  else
    r = gcry_sexp_build (out, NULL,
                         "(private-key (rsa (n %m)(e %m)(d %m)(p %m)"
                         "(q %m)(u %m)))", n, e, d, lo, hi, u)
      ? GF_ERR_CRYPTO : GF_OK;
done:
  gcry_mpi_release (n);
  gcry_mpi_release (e);
  gcry_mpi_release (d);
  gcry_mpi_release (p);
  gcry_mpi_release (q);
  gcry_mpi_release (u);
  return r;
}

int
gfb_privkey_new (gfb_privkey **out, enum gf_keytype type,
                 const struct gfb_parts *parts)
{
  gfb_privkey *k = calloc (1, sizeof *k);
  int r;

  if (k == NULL)
    return GF_ERR_NOMEM;
  k->type = type;
  if (type == GF_KEY_RSA)
    r = build_rsa (&k->s, parts);
  else if (type == GF_KEY_ED25519)
    r = gcry_sexp_build (&k->s, NULL,
                         "(private-key (ecc (curve Ed25519)(flags eddsa)"
                         "(q %b)(d %b)))", (int) parts->point.len,
                         parts->point.data, (int) parts->d.len, parts->d.data)
      ? GF_ERR_CRYPTO : GF_OK;
  else
    {
      gcry_mpi_t d = mpi_from (parts->d.data, parts->d.len);

      if (d == NULL)
        r = GF_ERR_NOMEM;
      else
        r = gcry_sexp_build (&k->s, NULL,
                             "(private-key (ecc (curve %s)(q %b)(d %m)))",
                             curve_name (type), (int) parts->point.len,
                             parts->point.data, d)
          ? GF_ERR_CRYPTO : GF_OK;
      gcry_mpi_release (d);
    }
  if (r == GF_OK && type != GF_KEY_ED25519 && gcry_pk_testkey (k->s))
    r = GF_ERR_ENCODING;
  if (r != GF_OK)
    {
      gfb_privkey_free (k);
      return r;
    }
  *out = k;
  return GF_OK;
}

int
gfb_privkey_generate (gfb_privkey **out, enum gf_keytype type, unsigned bits)
{
  gcry_sexp_t spec = NULL, res = NULL;
  gcry_error_t err;
  gfb_privkey *k;

  if (type == GF_KEY_RSA)
    err = gcry_sexp_build (&spec, NULL, "(genkey (rsa (nbits %d)))",
                           (int) bits);
  else if (type == GF_KEY_ED25519)
    err = gcry_sexp_build (&spec, NULL,
                           "(genkey (ecc (curve Ed25519)(flags eddsa)))");
  else
    err = gcry_sexp_build (&spec, NULL, "(genkey (ecc (curve %s)))",
                           curve_name (type));
  if (err)
    return GF_ERR_CRYPTO;
  err = gcry_pk_genkey (&res, spec);
  gcry_sexp_release (spec);
  if (err)
    return GF_ERR_CRYPTO;
  k = calloc (1, sizeof *k);
  if (k == NULL)
    {
      gcry_sexp_release (res);
      return GF_ERR_NOMEM;
    }
  k->type = type;
  k->s = gcry_sexp_find_token (res, "private-key", 0);
  gcry_sexp_release (res);
  if (k->s == NULL)
    {
      free (k);
      return GF_ERR_CRYPTO;
    }
  *out = k;
  return GF_OK;
}

int
gfb_privkey_dup (gfb_privkey **out, const gfb_privkey *k)
{
  gfb_privkey *c = calloc (1, sizeof *c);

  if (c == NULL)
    return GF_ERR_NOMEM;
  c->type = k->type;
  c->s = gcry_sexp_find_token (k->s, "private-key", 0);
  if (c->s == NULL)
    {
      free (c);
      return GF_ERR_CRYPTO;
    }
  *out = c;
  return GF_OK;
}

void
gfb_privkey_free (gfb_privkey *k)
{
  if (k == NULL)
    return;
  gcry_sexp_release (k->s);
  free (k);
}

/* Where the next part of an export goes.  */
struct out
{
  uint8_t *p;
  size_t left;
};

static void
took (struct out *o, gf_slice *part, size_t n)
{
  part->data = o->p;
  part->len = n;
  o->p += n;
  o->left -= n;
}

static int
export_bytes (struct out *o, gf_slice *part, gcry_sexp_t s, const char *name)
{
  size_t n;
  int r = sexp_bytes (s, name, o->p, o->left, &n);

  if (r == GF_OK)
    took (o, part, n);
  return r;
}

static int
export_mpi (struct out *o, gf_slice *part, gcry_mpi_t m)
{
  size_t n;
  int r = m ? mpi_bytes (m, 0, o->p, o->left, &n) : GF_ERR_CRYPTO;

  if (r == GF_OK)
    took (o, part, n);
  return r;
}

int
gfb_privkey_export (const gfb_privkey *k, struct gfb_parts *parts,
                    uint8_t *buf, size_t cap)
{
  struct out o;
  int r;

  o.p = buf;
  o.left = cap;
  memset (parts, 0, sizeof *parts);
  if (k->type == GF_KEY_ED25519)
    {
      r = export_bytes (&o, &parts->point, k->s, "q");
      if (r == GF_OK)
        r = export_bytes (&o, &parts->d, k->s, "d");
    }
  else if (k->type == GF_KEY_RSA)
    {
      gcry_mpi_t n = sexp_mpi (k->s, "n"), e = sexp_mpi (k->s, "e");
      gcry_mpi_t d = sexp_mpi (k->s, "d"), p = sexp_mpi (k->s, "p");
      gcry_mpi_t q = sexp_mpi (k->s, "q"), iq = gcry_mpi_new (0);

      r = n && e && d && p && q && iq && gcry_mpi_invm (iq, q, p)
        ? GF_OK : GF_ERR_CRYPTO;
      if (r == GF_OK)
        r = export_mpi (&o, &parts->n, n);
      if (r == GF_OK)
        r = export_mpi (&o, &parts->e, e);
      if (r == GF_OK)
        r = export_mpi (&o, &parts->d, d);
      if (r == GF_OK)
        r = export_mpi (&o, &parts->p, p);
      if (r == GF_OK)
        r = export_mpi (&o, &parts->q, q);
      if (r == GF_OK)
        r = export_mpi (&o, &parts->iqmp, iq);
      gcry_mpi_release (n);
      gcry_mpi_release (e);
      gcry_mpi_release (d);
      gcry_mpi_release (p);
      gcry_mpi_release (q);
      gcry_mpi_release (iq);
    }
  else
    {
      gcry_mpi_t d = sexp_mpi (k->s, "d");

      r = export_bytes (&o, &parts->point, k->s, "q");
      if (r == GF_OK)
        r = export_mpi (&o, &parts->d, d);
      gcry_mpi_release (d);
    }
  return r;
}

int
gfb_ed25519_public (const uint8_t seed[32], uint8_t pk[32])
{
  gcry_sexp_t s = NULL, pub = NULL;
  gcry_ctx_t ctx = NULL;
  size_t n;
  int r = GF_ERR_CRYPTO;

  if (gcry_sexp_build (&s, NULL,
                       "(private-key (ecc (curve Ed25519)(flags eddsa)(d %b)))",
                       32, seed) == 0
      && gcry_mpi_ec_new (&ctx, s, NULL) == 0
      && gcry_pubkey_get_sexp (&pub, GCRY_PK_GET_PUBKEY, ctx) == 0
      && sexp_bytes (pub, "q", pk, 32, &n) == GF_OK && n == 32)
    r = GF_OK;
  gcry_sexp_release (pub);
  gcry_ctx_release (ctx);
  gcry_sexp_release (s);
  return r;
}

/* ------------------------------------------------------------------ */
/* Signatures                                                         */
/* ------------------------------------------------------------------ */

static const char *
hash_name (enum gf_hash alg)
{
  return alg == GF_HASH_SHA512 ? "sha512"
    : alg == GF_HASH_SHA384 ? "sha384" : "sha256";
}

int
gfb_sign_ed25519 (const gfb_privkey *k, const uint8_t *msg, size_t len,
                  uint8_t sig[64])
{
  gcry_sexp_t d = NULL, s = NULL;
  size_t rl, sl;
  int r = GF_ERR_CRYPTO;

  if (gcry_sexp_build (&d, NULL,
                       "(data (flags eddsa)(hash-algo sha512)(value %b))",
                       (int) len, msg))
    return r;
  if (gcry_pk_sign (&s, d, k->s) == 0
      && sexp_bytes (s, "r", sig, 32, &rl) == GF_OK && rl == 32
      && sexp_bytes (s, "s", sig + 32, 32, &sl) == GF_OK && sl == 32)
    r = GF_OK;
  gcry_sexp_release (d);
  gcry_sexp_release (s);
  return r;
}

/* With RFC 6979's deterministic nonce.  */
int
gfb_sign_ecdsa (const gfb_privkey *k, enum gf_hash alg,
                const uint8_t *digest, uint8_t r[48], size_t *rlen,
                uint8_t s[48], size_t *slen)
{
  gcry_sexp_t d = NULL, sig = NULL;
  int rc = GF_ERR_CRYPTO;

  if (gcry_sexp_build (&d, NULL, "(data (flags rfc6979)(hash %s %b))",
                       hash_name (alg), (int) gf_hash_size (alg), digest))
    return rc;
  if (gcry_pk_sign (&sig, d, k->s) == 0
      && sexp_magnitude (sig, "r", 0, r, 48, rlen) == GF_OK
      && sexp_magnitude (sig, "s", 0, s, 48, slen) == GF_OK)
    rc = GF_OK;
  gcry_sexp_release (d);
  gcry_sexp_release (sig);
  return rc;
}

int
gfb_sign_rsa (const gfb_privkey *k, enum gf_hash alg, const uint8_t *digest,
              uint8_t *sig, size_t siglen)
{
  gcry_sexp_t d = NULL, s = NULL;
  size_t n;
  int r = GF_ERR_CRYPTO;

  if (gcry_sexp_build (&d, NULL, "(data (flags pkcs1)(hash %s %b))",
                       hash_name (alg), (int) gf_hash_size (alg), digest))
    return r;
  if (gcry_pk_sign (&s, d, k->s) == 0
      && sexp_magnitude (s, "s", siglen, sig, siglen, &n) == GF_OK
      && n == siglen)
    r = GF_OK;
  gcry_sexp_release (d);
  gcry_sexp_release (s);
  return r;
}

/* Verify SIG over DATA with K, releasing both.  */
static int
verify (const gfb_pubkey *k, gcry_sexp_t sig, gcry_sexp_t data)
{
  int r = GF_ERR_CRYPTO;

  if (sig != NULL && data != NULL)
    r = gcry_pk_verify (sig, data, k->s) ? GF_ERR_HOSTKEY : GF_OK;
  gcry_sexp_release (sig);
  gcry_sexp_release (data);
  return r;
}

int
gfb_verify_ed25519 (const gfb_pubkey *k, const uint8_t *msg, size_t len,
                    const uint8_t sig[64])
{
  gcry_sexp_t s = NULL, d = NULL;

  if (gcry_sexp_build (&s, NULL, "(sig-val (eddsa (r %b)(s %b)))",
                       32, sig, 32, sig + 32))
    s = NULL;
  if (gcry_sexp_build (&d, NULL,
                       "(data (flags eddsa)(hash-algo sha512)(value %b))",
                       (int) len, msg))
    d = NULL;
  return verify (k, s, d);
}

int
gfb_verify_ecdsa (const gfb_pubkey *k, enum gf_hash alg,
                  const uint8_t *digest, gf_slice r, gf_slice s)
{
  gcry_sexp_t sig = NULL, d = NULL;
  gcry_mpi_t rm = mpi_from (r.data, r.len), sm = mpi_from (s.data, s.len);

  if (rm == NULL || sm == NULL
      || gcry_sexp_build (&sig, NULL, "(sig-val (ecdsa (r %m)(s %m)))",
                          rm, sm))
    sig = NULL;
  gcry_mpi_release (rm);
  gcry_mpi_release (sm);
  if (gcry_sexp_build (&d, NULL, "(data (flags rfc6979)(hash %s %b))",
                       hash_name (alg), (int) gf_hash_size (alg), digest))
    d = NULL;
  return verify (k, sig, d);
}

int
gfb_verify_rsa (const gfb_pubkey *k, enum gf_hash alg, const uint8_t *digest,
                const uint8_t *sig, size_t siglen)
{
  gcry_sexp_t s = NULL, d = NULL;
  gcry_mpi_t m = mpi_from (sig, siglen);

  if (m == NULL || gcry_sexp_build (&s, NULL, "(sig-val (rsa (s %m)))", m))
    s = NULL;
  gcry_mpi_release (m);
  if (gcry_sexp_build (&d, NULL, "(data (flags pkcs1)(hash %s %b))",
                       hash_name (alg), (int) gf_hash_size (alg), digest))
    d = NULL;
  return verify (k, s, d);
}

/* ------------------------------------------------------------------ */
/* Private key files                                                  */
/* ------------------------------------------------------------------ */

static int
aes_open (gcry_cipher_hd_t *h, const uint8_t *key, size_t keylen, int mode)
{
  if (gcry_cipher_open (h, keylen == 16 ? GCRY_CIPHER_AES128
                        : keylen == 24 ? GCRY_CIPHER_AES192
                        : GCRY_CIPHER_AES256, mode, 0))
    return GF_ERR_CRYPTO;
  if (gcry_cipher_setkey (*h, key, keylen))
    {
      gcry_cipher_close (*h);
      return GF_ERR_CRYPTO;
    }
  return GF_OK;
}

int
gfb_aes_ctr (const uint8_t *key, size_t keylen, const uint8_t ctr[16],
             uint8_t *buf, size_t len)
{
  gcry_cipher_hd_t h;
  int r = aes_open (&h, key, keylen, GCRY_CIPHER_MODE_CTR);

  if (r != GF_OK)
    return r;
  if (gcry_cipher_setctr (h, ctr, 16)
      || gcry_cipher_encrypt (h, buf, len, NULL, 0))
    r = GF_ERR_CRYPTO;
  gcry_cipher_close (h);
  return r;
}

int
gfb_aes_cbc_decrypt (const uint8_t *key, size_t keylen, const uint8_t iv[16],
                     uint8_t *buf, size_t len)
{
  gcry_cipher_hd_t h;
  int r = aes_open (&h, key, keylen, GCRY_CIPHER_MODE_CBC);

  if (r != GF_OK)
    return r;
  if (gcry_cipher_setiv (h, iv, 16)
      || gcry_cipher_decrypt (h, buf, len, NULL, 0))
    r = GF_ERR_CRYPTO;
  gcry_cipher_close (h);
  return r;
}

int
gfb_pbkdf2 (enum gf_hash alg, const void *pass, size_t passlen,
            const uint8_t *salt, size_t saltlen, unsigned long iterations,
            uint8_t *out, size_t outlen)
{
  return gcry_kdf_derive (pass, passlen, GCRY_KDF_PBKDF2, hash_algo (alg),
                          salt, saltlen, iterations, outlen, out)
    ? GF_ERR_CRYPTO : GF_OK;
}

int
gfb_argon2 (enum gfb_argon2 type, const void *pass, size_t passlen,
            const uint8_t *salt, size_t saltlen, unsigned long passes,
            unsigned long memory, unsigned long lanes, uint8_t *out,
            size_t outlen)
{
  unsigned long param[4];
  gcry_kdf_hd_t h;
  int sub = type == GFB_ARGON2ID ? GCRY_KDF_ARGON2ID
    : type == GFB_ARGON2I ? GCRY_KDF_ARGON2I : GCRY_KDF_ARGON2D;
  int r = GF_OK;

  param[0] = (unsigned long) outlen;
  param[1] = passes;
  param[2] = memory;
  param[3] = lanes;
  if (gcry_kdf_open (&h, GCRY_KDF_ARGON2, sub, param, 4, pass, passlen,
                     salt, saltlen, NULL, 0, NULL, 0))
    return GF_ERR_CRYPTO;
  if (gcry_kdf_compute (h, NULL) || gcry_kdf_final (h, outlen, out))
    r = GF_ERR_CRYPTO;
  gcry_kdf_close (h);
  return r;
}

int
gfb_hmac_sha256 (const void *key, size_t keylen, const gf_slice *parts,
                 size_t nparts, uint8_t out[32])
{
  static const uint8_t zero;
  gcry_mac_hd_t h;
  size_t i, n = 32;
  int r = GF_OK;

  if (gcry_mac_open (&h, GCRY_MAC_HMAC_SHA256, 0, NULL))
    return GF_ERR_CRYPTO;
  /* An empty key is a key of one zero byte to HMAC, which pads with them.  */
  if (gcry_mac_setkey (h, keylen ? key : &zero, keylen ? keylen : 1))
    r = GF_ERR_CRYPTO;
  for (i = 0; r == GF_OK && i < nparts; i++)
    if (parts[i].len && gcry_mac_write (h, parts[i].data, parts[i].len))
      r = GF_ERR_CRYPTO;
  if (r == GF_OK && (gcry_mac_read (h, out, &n) || n != 32))
    r = GF_ERR_CRYPTO;
  gcry_mac_close (h);
  return r;
}
