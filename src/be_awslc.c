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

/* The crypto backend on AWS-LC, mainline or the FIPS branch.  See
   backend.h.

   AWS-LC has no sntrup761 and no Argon2; both are answered with
   GF_ERR_UNSUPPORTED, and configure leaves HAVE_SNTRUP761 and HAVE_ARGON2
   undefined so that sntrup761 is not offered to a peer.

   Its ECDSA nonces are random, not RFC 6979's.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>
#include <string.h>

#include <openssl/aead.h>
#include <openssl/aes.h>
#include <openssl/bn.h>
#include <openssl/chacha.h>
#include <openssl/crypto.h>
#include <openssl/curve25519.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdh.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/nid.h>
#include <openssl/poly1305.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include "backend.h"

/* For pointers that may be NULL when there are no bytes.  */
static const uint8_t no_bytes[1];

/* ------------------------------------------------------------------ */
/* Library                                                            */
/* ------------------------------------------------------------------ */

/* There is nothing that has to happen first, so nothing to race to.  */
int
gfb_ready (void)
{
  return GF_OK;
}

/* The FIPS profile is that of the build: a build of AWS-LC that is not a
   FIPS one cannot be put into the mode.  */
int
gfb_fips (void)
{
  return FIPS_mode () != 0;
}

int
gfb_start (int fips)
{
  CRYPTO_library_init ();
  return fips && !FIPS_mode () ? GF_ERR_UNSUPPORTED : GF_OK;
}

int
gfb_random (void *buf, size_t len)
{
  return len == 0 || RAND_bytes (buf, len) == 1 ? GF_OK : GF_ERR_CRYPTO;
}

/* ------------------------------------------------------------------ */
/* Hashes                                                             */
/* ------------------------------------------------------------------ */

static const EVP_MD *
hash_md (enum gf_hash alg)
{
  return alg == GF_HASH_SHA512 ? EVP_sha512 ()
    : alg == GF_HASH_SHA384 ? EVP_sha384 () : EVP_sha256 ();
}

int
gfb_hash (enum gf_hash alg, const void *data, size_t len, uint8_t *out)
{
  if (data == NULL)
    data = no_bytes;
  if (alg == GF_HASH_SHA256)
    SHA256 (data, len, out);
  else if (alg == GF_HASH_SHA384)
    SHA384 (data, len, out);
  else
    SHA512 (data, len, out);
  return GF_OK;
}

int
gfb_sha1 (const void *data, size_t len, uint8_t out[GFB_SHA1_LEN])
{
  SHA1 (data != NULL ? data : no_bytes, len, out);
  return GF_OK;
}

int
gfb_hmac_sha1 (const void *key, size_t keylen, const void *data, size_t len,
               uint8_t out[GFB_SHA1_LEN])
{
  unsigned int n = 0;

  return HMAC (EVP_sha1 (), key != NULL ? key : no_bytes, keylen,
               data != NULL ? data : no_bytes, len, out, &n) != NULL
    && n == GFB_SHA1_LEN ? GF_OK : GF_ERR_CRYPTO;
}

/* A gfb_md is AWS-LC's own context.  */
static EVP_MD_CTX *
md_ctx (gfb_md *m)
{
  return (EVP_MD_CTX *) (void *) m;
}

int
gfb_md_new (gfb_md **out, enum gf_hash alg)
{
  EVP_MD_CTX *c = EVP_MD_CTX_new ();

  if (c == NULL)
    return GF_ERR_NOMEM;
  if (EVP_DigestInit_ex (c, hash_md (alg), NULL) != 1)
    {
      EVP_MD_CTX_free (c);
      return GF_ERR_CRYPTO;
    }
  *out = (gfb_md *) (void *) c;
  return GF_OK;
}

void
gfb_md_write (gfb_md *m, const void *data, size_t len)
{
  EVP_DigestUpdate (md_ctx (m), data, len);
}

int
gfb_md_final (gfb_md *m, enum gf_hash alg, uint8_t *out)
{
  unsigned int n = 0;

  return EVP_DigestFinal_ex (md_ctx (m), out, &n) == 1
    && n == gf_hash_size (alg) ? GF_OK : GF_ERR_CRYPTO;
}

void
gfb_md_free (gfb_md *m)
{
  if (m != NULL)
    EVP_MD_CTX_free (md_ctx (m));
}

/* ------------------------------------------------------------------ */
/* Packet ciphers                                                     */
/* ------------------------------------------------------------------ */

/* The ChaCha20 of chacha20-poly1305@openssh.com has a 64-bit nonce and a
   64-bit block counter.  AWS-LC's has a 96-bit nonce and a 32-bit counter,
   which is the same stream when the first four nonce bytes are the zero
   high half of the counter.  It does not keep its place between calls, so
   that is done here.  */
struct gfb_chacha
{
  uint8_t key[32];
  uint8_t nonce[12];
  uint32_t block;		/* The next one.  */
  uint8_t stream[64];
  size_t used;			/* Of stream.  */
};

int
gfb_chacha_new (gfb_chacha **out, const uint8_t key[32],
                const uint8_t nonce[8])
{
  gfb_chacha *c = calloc (1, sizeof *c);

  if (c == NULL)
    return GF_ERR_NOMEM;
  memcpy (c->key, key, 32);
  memcpy (c->nonce + 4, nonce, 8);
  c->used = sizeof c->stream;
  *out = c;
  return GF_OK;
}

int
gfb_chacha_xor (gfb_chacha *c, uint8_t *out, const uint8_t *in, size_t len)
{
  static const uint8_t zeros[64];
  size_t whole;

  while (len > 0 && c->used < sizeof c->stream)
    {
      *out++ = *in++ ^ c->stream[c->used++];
      len--;
    }
  whole = len - len % sizeof c->stream;
  if (whole > 0)
    {
      CRYPTO_chacha_20 (out, in, whole, c->key, c->nonce, c->block);
      c->block += (uint32_t) (whole / sizeof c->stream);
      out += whole;
      in += whole;
      len -= whole;
    }
  if (len > 0)
    {
      CRYPTO_chacha_20 (c->stream, zeros, sizeof c->stream, c->key, c->nonce,
                        c->block++);
      for (c->used = 0; c->used < len; c->used++)
        out[c->used] = in[c->used] ^ c->stream[c->used];
    }
  return GF_OK;
}

void
gfb_chacha_free (gfb_chacha *c)
{
  if (c == NULL)
    return;
  gf_wipe (c, sizeof *c);
  free (c);
}

int
gfb_poly1305 (const uint8_t key[32], const uint8_t *data, size_t len,
              uint8_t tag[16])
{
  poly1305_state s;

  CRYPTO_poly1305_init (&s, key);
  CRYPTO_poly1305_update (&s, data != NULL ? data : no_bytes, len);
  CRYPTO_poly1305_finish (&s, tag);
  gf_wipe (&s, sizeof s);
  return GF_OK;
}

static EVP_AEAD_CTX *
gcm_new (const uint8_t *key, size_t keylen)
{
  return EVP_AEAD_CTX_new (keylen == 16 ? EVP_aead_aes_128_gcm ()
                           : EVP_aead_aes_256_gcm (), key, keylen, 16);
}

int
gfb_gcm_seal (const uint8_t *key, size_t keylen, const uint8_t iv[12],
              const uint8_t *aad, size_t aadlen, uint8_t *buf, size_t len,
              uint8_t tag[16])
{
  EVP_AEAD_CTX *c = gcm_new (key, keylen);
  size_t taglen = 0;
  int r;

  if (c == NULL)
    return GF_ERR_CRYPTO;
  r = EVP_AEAD_CTX_seal_scatter (c, buf, tag, &taglen, 16, iv, 12, buf, len,
                                 NULL, 0, aad, aadlen) == 1
    && taglen == 16 ? GF_OK : GF_ERR_CRYPTO;
  EVP_AEAD_CTX_free (c);
  return r;
}

int
gfb_gcm_open (const uint8_t *key, size_t keylen, const uint8_t iv[12],
              const uint8_t *aad, size_t aadlen, uint8_t *buf, size_t len,
              const uint8_t tag[16])
{
  EVP_AEAD_CTX *c = gcm_new (key, keylen);
  int r;

  if (c == NULL)
    return GF_ERR_CRYPTO;
  r = EVP_AEAD_CTX_open_gather (c, buf, iv, 12, buf, len, tag, 16, aad,
                                aadlen) == 1 ? GF_OK : GF_ERR_CRYPTO;
  EVP_AEAD_CTX_free (c);
  return r;
}

/* ------------------------------------------------------------------ */
/* Key exchange                                                       */
/* ------------------------------------------------------------------ */

static int
curve_nid (enum gfb_curve c)
{
  return c == GFB_CURVE_P256 ? NID_X9_62_prime256v1 : NID_secp384r1;
}

/* The point in the LEN uncompressed bytes at Q on GROUP, or NULL if they are
   not one.  */
static EC_POINT *
point_from (const EC_GROUP *group, const uint8_t *q, size_t len)
{
  EC_POINT *p;

  if (len == 0 || q[0] != POINT_CONVERSION_UNCOMPRESSED)
    return NULL;
  p = EC_POINT_new (group);
  if (p != NULL && EC_POINT_oct2point (group, p, q, len, NULL) != 1)
    {
      EC_POINT_free (p);
      p = NULL;
    }
  return p;
}

int
gfb_ec_point_ok (enum gfb_curve c, const uint8_t *q)
{
  EC_GROUP *group;
  EC_POINT *p;
  int ok;

  if (c == GFB_CURVE_X25519)
    return 0;
  group = EC_GROUP_new_by_curve_name (curve_nid (c));
  if (group == NULL)
    return 0;
  p = point_from (group, q, c == GFB_CURVE_P256 ? 65 : 97);
  ok = p != NULL;
  EC_POINT_free (p);
  EC_GROUP_free (group);
  return ok;
}

/* A new ephemeral key on a NIST curve.  */
static EC_KEY *
ec_ephemeral (enum gfb_curve c, uint8_t *pub)
{
  EC_KEY *k = EC_KEY_new_by_curve_name (curve_nid (c));
  size_t len = c == GFB_CURVE_P256 ? 65 : 97;

  if (k != NULL
      && (EC_KEY_generate_key (k) != 1
          || EC_POINT_point2oct (EC_KEY_get0_group (k),
                                 EC_KEY_get0_public_key (k),
                                 POINT_CONVERSION_UNCOMPRESSED, pub, len,
                                 NULL) != len))
    {
      EC_KEY_free (k);
      k = NULL;
    }
  return k;
}

/* ECDH: the x coordinate of the shared point.  */
static int
ec_shared (enum gfb_curve c, const EC_KEY *k, const uint8_t *peer,
           uint8_t *shared)
{
  size_t coord = c == GFB_CURVE_P256 ? 32 : 48;
  EC_POINT *p = point_from (EC_KEY_get0_group (k), peer, 1 + 2 * coord);
  int r = GF_ERR_CRYPTO;

  if (p != NULL && ECDH_compute_key (shared, coord, p, k, NULL) == (int) coord)
    r = GF_OK;
  EC_POINT_free (p);
  return r;
}

int
gfb_ec_keypair (enum gfb_curve c, uint8_t *pub, uint8_t *sec)
{
  EC_KEY *k;
  int r;

  if (c == GFB_CURVE_X25519)
    {
      X25519_keypair (pub, sec);
      return GF_OK;
    }
  k = ec_ephemeral (c, pub);
  if (k == NULL)
    return GF_ERR_CRYPTO;
  r = BN_bn2bin_padded (sec, c == GFB_CURVE_P256 ? 32 : 48,
                        EC_KEY_get0_private_key (k)) == 1
    ? GF_OK : GF_ERR_CRYPTO;
  EC_KEY_free (k);
  return r;
}

int
gfb_ec_encap (enum gfb_curve c, const uint8_t *peer, uint8_t *pub,
              uint8_t *shared)
{
  EC_KEY *k;
  int r;

  if (c == GFB_CURVE_X25519)
    {
      uint8_t sec[32];

      X25519_keypair (pub, sec);
      /* X25519() refuses an all-zero result, as the caller would.  */
      r = X25519 (shared, sec, peer) == 1 ? GF_OK : GF_ERR_CRYPTO;
      gf_wipe (sec, sizeof sec);
      return r;
    }
  k = ec_ephemeral (c, pub);
  if (k == NULL)
    return GF_ERR_CRYPTO;
  r = ec_shared (c, k, peer, shared);
  EC_KEY_free (k);
  return r;
}

int
gfb_ec_decap (enum gfb_curve c, const uint8_t *sec, const uint8_t *peer,
              uint8_t *shared)
{
  EC_KEY *k;
  BIGNUM *d;
  int r = GF_ERR_CRYPTO;

  if (c == GFB_CURVE_X25519)
    return X25519 (shared, sec, peer) == 1 ? GF_OK : GF_ERR_CRYPTO;
  k = EC_KEY_new_by_curve_name (curve_nid (c));
  d = BN_bin2bn (sec, c == GFB_CURVE_P256 ? 32 : 48, NULL);
  if (k != NULL && d != NULL && EC_KEY_set_private_key (k, d) == 1)
    r = ec_shared (c, k, peer, shared);
  BN_clear_free (d);
  EC_KEY_free (k);
  return r;
}

struct kem
{
  int nid;
  size_t ek, dk, ct;
};

static const struct kem *
kem_of (enum gfb_kem k)
{
  static const struct kem kems[] = {
    { NID_MLKEM768, GFB_MLKEM768_EK, GFB_MLKEM768_DK, GFB_MLKEM768_CT },
    { NID_MLKEM1024, GFB_MLKEM1024_EK, GFB_MLKEM1024_DK, GFB_MLKEM1024_CT }
  };

  return k == GFB_MLKEM768 ? &kems[0] : k == GFB_MLKEM1024 ? &kems[1] : NULL;
}

int
gfb_kem_keypair (enum gfb_kem k, uint8_t *ek, uint8_t *dk)
{
  const struct kem *m = kem_of (k);
  EVP_PKEY_CTX *c;
  EVP_PKEY *key = NULL;
  size_t ekn, dkn;
  int r = GF_ERR_CRYPTO;

  if (m == NULL)
    return GF_ERR_UNSUPPORTED;
  ekn = m->ek;
  dkn = m->dk;
  c = EVP_PKEY_CTX_new_id (EVP_PKEY_KEM, NULL);
  if (c != NULL && EVP_PKEY_CTX_kem_set_params (c, m->nid) == 1
      && EVP_PKEY_keygen_init (c) == 1 && EVP_PKEY_keygen (c, &key) == 1
      && EVP_PKEY_get_raw_public_key (key, ek, &ekn) == 1 && ekn == m->ek
      && EVP_PKEY_get_raw_private_key (key, dk, &dkn) == 1 && dkn == m->dk)
    r = GF_OK;
  EVP_PKEY_free (key);
  EVP_PKEY_CTX_free (c);
  return r;
}

int
gfb_kem_encap (enum gfb_kem k, const uint8_t *ek, uint8_t *ct, uint8_t *ss)
{
  const struct kem *m = kem_of (k);
  EVP_PKEY_CTX *c = NULL;
  EVP_PKEY *key;
  size_t ctn, ssn = GFB_KEM_SS;
  int r = GF_ERR_CRYPTO;

  if (m == NULL)
    return GF_ERR_UNSUPPORTED;
  ctn = m->ct;
  key = EVP_PKEY_kem_new_raw_public_key (m->nid, ek, m->ek);
  if (key != NULL)
    c = EVP_PKEY_CTX_new (key, NULL);
  if (c != NULL && EVP_PKEY_encapsulate (c, ct, &ctn, ss, &ssn) == 1
      && ctn == m->ct && ssn == GFB_KEM_SS)
    r = GF_OK;
  EVP_PKEY_CTX_free (c);
  EVP_PKEY_free (key);
  return r;
}

int
gfb_kem_decap (enum gfb_kem k, const uint8_t *dk, const uint8_t *ct,
               uint8_t *ss)
{
  const struct kem *m = kem_of (k);
  EVP_PKEY_CTX *c = NULL;
  EVP_PKEY *key;
  size_t ssn = GFB_KEM_SS;
  int r = GF_ERR_CRYPTO;

  if (m == NULL)
    return GF_ERR_UNSUPPORTED;
  key = EVP_PKEY_kem_new_raw_secret_key (m->nid, dk, m->dk);
  if (key != NULL)
    c = EVP_PKEY_CTX_new (key, NULL);
  if (c != NULL && EVP_PKEY_decapsulate (c, ss, &ssn, ct, m->ct) == 1
      && ssn == GFB_KEM_SS)
    r = GF_OK;
  EVP_PKEY_CTX_free (c);
  EVP_PKEY_free (key);
  return r;
}

/* ------------------------------------------------------------------ */
/* Keys                                                               */
/* ------------------------------------------------------------------ */

struct gfb_pubkey
{
  enum gf_keytype type;
  RSA *rsa;
  EC_KEY *ec;
  uint8_t ed[32];
};

struct gfb_privkey
{
  enum gf_keytype type;
  RSA *rsa;
  EC_KEY *ec;
  uint8_t seed[32];
  uint8_t ed[64];		/* The seed and its public key.  */
};

static int
key_nid (enum gf_keytype type)
{
  return type == GF_KEY_ECDSA_P256 ? NID_X9_62_prime256v1 : NID_secp384r1;
}

static BIGNUM *
bn_from (gf_slice s)
{
  return BN_bin2bn (s.len ? s.data : no_bytes, s.len, NULL);
}

/* An EC key with the public point POINT, or NULL.  */
static EC_KEY *
ec_public (enum gf_keytype type, gf_slice point)
{
  EC_KEY *k = EC_KEY_new_by_curve_name (key_nid (type));
  EC_POINT *p;

  if (k == NULL)
    return NULL;
  p = point_from (EC_KEY_get0_group (k), point.data, point.len);
  if (p == NULL || EC_KEY_set_public_key (k, p) != 1)
    {
      EC_KEY_free (k);
      k = NULL;
    }
  EC_POINT_free (p);
  return k;
}

int
gfb_pubkey_new (gfb_pubkey **out, enum gf_keytype type,
                const struct gfb_parts *parts)
{
  gfb_pubkey *k = calloc (1, sizeof *k);

  if (k == NULL)
    return GF_ERR_NOMEM;
  k->type = type;
  if (type == GF_KEY_RSA)
    {
      BIGNUM *n = bn_from (parts->n), *e = bn_from (parts->e);

      /* large_e: any exponent below the modulus, as libgcrypt takes.  */
      if (n != NULL && e != NULL)
        k->rsa = RSA_new_public_key_large_e (n, e);
      BN_free (n);
      BN_free (e);
      if (k->rsa == NULL)
        goto fail;
    }
  else if (type == GF_KEY_ED25519)
    {
      if (parts->point.len != sizeof k->ed)
        goto fail;
      memcpy (k->ed, parts->point.data, sizeof k->ed);
    }
  else
    {
      k->ec = ec_public (type, parts->point);
      if (k->ec == NULL)
        goto fail;
    }
  *out = k;
  return GF_OK;

fail:
  gfb_pubkey_free (k);
  return GF_ERR_CRYPTO;
}

void
gfb_pubkey_free (gfb_pubkey *k)
{
  if (k == NULL)
    return;
  RSA_free (k->rsa);
  EC_KEY_free (k->ec);
  free (k);
}

/* An RSA private key, with the CRT values AWS-LC wants, which it then
   checks against one another.  */
static int
build_rsa (RSA **out, const struct gfb_parts *parts)
{
  BIGNUM *n = bn_from (parts->n), *e = bn_from (parts->e);
  BIGNUM *d = bn_from (parts->d);
  BIGNUM *p = bn_from (parts->p), *q = bn_from (parts->q);
  BIGNUM *p1 = BN_new (), *q1 = BN_new ();
  BIGNUM *dp = BN_new (), *dq = BN_new (), *iq = BN_new ();
  BN_CTX *ctx = BN_CTX_new ();
  int r = GF_ERR_NOMEM;

  if (n == NULL || e == NULL || d == NULL || p == NULL || q == NULL
      || p1 == NULL || q1 == NULL || dp == NULL || dq == NULL || iq == NULL
      || ctx == NULL)
    goto done;
  r = GF_ERR_ENCODING;
  if (BN_sub (p1, p, BN_value_one ()) != 1
      || BN_sub (q1, q, BN_value_one ()) != 1
      || BN_is_zero (p1) || BN_is_zero (q1)
      || BN_mod (dp, d, p1, ctx) != 1 || BN_mod (dq, d, q1, ctx) != 1
      || BN_mod_inverse (iq, q, p, ctx) == NULL)
    goto done;
  *out = RSA_new_private_key_large_e (n, e, d, p, q, dp, dq, iq);
  if (*out != NULL)
    r = GF_OK;
done:
  BN_CTX_free (ctx);
  BN_free (n);
  BN_free (e);
  BN_clear_free (d);
  BN_clear_free (p);
  BN_clear_free (q);
  BN_clear_free (p1);
  BN_clear_free (q1);
  BN_clear_free (dp);
  BN_clear_free (dq);
  BN_clear_free (iq);
  return r;
}

int
gfb_privkey_new (gfb_privkey **out, enum gf_keytype type,
                 const struct gfb_parts *parts)
{
  gfb_privkey *k = calloc (1, sizeof *k);
  int r = GF_ERR_ENCODING;

  if (k == NULL)
    return GF_ERR_NOMEM;
  k->type = type;
  if (type == GF_KEY_RSA)
    r = build_rsa (&k->rsa, parts);
  else if (type == GF_KEY_ED25519)
    {
      if (parts->d.len == sizeof k->seed)
        {
          uint8_t pub[32];

          memcpy (k->seed, parts->d.data, sizeof k->seed);
          ED25519_keypair_from_seed (pub, k->ed, k->seed);
          r = GF_OK;
        }
    }
  else
    {
      BIGNUM *d = bn_from (parts->d);

      k->ec = ec_public (type, parts->point);
      if (d == NULL)
        r = GF_ERR_NOMEM;
      else if (k->ec != NULL && EC_KEY_set_private_key (k->ec, d) == 1
               && EC_KEY_check_key (k->ec) == 1)
        r = GF_OK;
      BN_clear_free (d);
    }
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
  gfb_privkey *k = calloc (1, sizeof *k);
  int ok = 0;

  if (k == NULL)
    return GF_ERR_NOMEM;
  k->type = type;
  if (type == GF_KEY_RSA)
    {
      BIGNUM *e = BN_new ();

      k->rsa = RSA_new ();
      /* AWS-LC rounds a size down to a multiple of 128, which would give a
         weaker key than was asked for.  */
      bits = (bits + 127) / 128 * 128;
      ok = e != NULL && k->rsa != NULL && BN_set_word (e, RSA_F4) == 1
        && RSA_generate_key_ex (k->rsa, (int) bits, e, NULL) == 1;
      BN_free (e);
    }
  else if (type == GF_KEY_ED25519)
    {
      uint8_t pub[32];

      if (RAND_bytes (k->seed, sizeof k->seed) == 1)
        {
          ED25519_keypair_from_seed (pub, k->ed, k->seed);
          ok = 1;
        }
    }
  else
    {
      k->ec = EC_KEY_new_by_curve_name (key_nid (type));
      ok = k->ec != NULL && EC_KEY_generate_key (k->ec) == 1;
    }
  if (!ok)
    {
      gfb_privkey_free (k);
      return GF_ERR_CRYPTO;
    }
  *out = k;
  return GF_OK;
}

int
gfb_privkey_dup (gfb_privkey **out, const gfb_privkey *k)
{
  gfb_privkey *c = malloc (sizeof *c);

  if (c == NULL)
    return GF_ERR_NOMEM;
  *c = *k;
  /* The library's key objects are shared, by their reference counts.  */
  if (c->rsa != NULL)
    RSA_up_ref (c->rsa);
  if (c->ec != NULL)
    EC_KEY_up_ref (c->ec);
  *out = c;
  return GF_OK;
}

void
gfb_privkey_free (gfb_privkey *k)
{
  if (k == NULL)
    return;
  RSA_free (k->rsa);
  EC_KEY_free (k->ec);
  gf_wipe (k, sizeof *k);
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
export_bytes (struct out *o, gf_slice *part, const uint8_t *in, size_t n)
{
  if (n > o->left)
    return GF_ERR_CRYPTO;
  memcpy (o->p, in, n);
  took (o, part, n);
  return GF_OK;
}

static int
export_bn (struct out *o, gf_slice *part, const BIGNUM *bn)
{
  size_t n;

  if (bn == NULL || (n = BN_num_bytes (bn)) > o->left)
    return GF_ERR_CRYPTO;
  BN_bn2bin (bn, o->p);
  took (o, part, n);
  return GF_OK;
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
      r = export_bytes (&o, &parts->point, k->ed + 32, 32);
      if (r == GF_OK)
        r = export_bytes (&o, &parts->d, k->seed, 32);
    }
  else if (k->type == GF_KEY_RSA)
    {
      const BIGNUM *n = NULL, *e = NULL, *d = NULL, *p = NULL, *q = NULL;
      const BIGNUM *dp = NULL, *dq = NULL, *iq = NULL;

      RSA_get0_key (k->rsa, &n, &e, &d);
      RSA_get0_factors (k->rsa, &p, &q);
      RSA_get0_crt_params (k->rsa, &dp, &dq, &iq);
      r = export_bn (&o, &parts->n, n);
      if (r == GF_OK)
        r = export_bn (&o, &parts->e, e);
      if (r == GF_OK)
        r = export_bn (&o, &parts->d, d);
      if (r == GF_OK)
        r = export_bn (&o, &parts->p, p);
      if (r == GF_OK)
        r = export_bn (&o, &parts->q, q);
      if (r == GF_OK)
        r = export_bn (&o, &parts->iqmp, iq);
    }
  else
    {
      uint8_t pt[97];
      size_t n = EC_POINT_point2oct (EC_KEY_get0_group (k->ec),
                                     EC_KEY_get0_public_key (k->ec),
                                     POINT_CONVERSION_UNCOMPRESSED, pt,
                                     sizeof pt, NULL);

      r = n > 0 ? export_bytes (&o, &parts->point, pt, n) : GF_ERR_CRYPTO;
      if (r == GF_OK)
        r = export_bn (&o, &parts->d, EC_KEY_get0_private_key (k->ec));
    }
  return r;
}

int
gfb_ed25519_public (const uint8_t seed[32], uint8_t pk[32])
{
  uint8_t sec[64];

  ED25519_keypair_from_seed (pk, sec, seed);
  gf_wipe (sec, sizeof sec);
  return GF_OK;
}

/* ------------------------------------------------------------------ */
/* Signatures                                                         */
/* ------------------------------------------------------------------ */

static int
hash_nid (enum gf_hash alg)
{
  return alg == GF_HASH_SHA512 ? NID_sha512
    : alg == GF_HASH_SHA384 ? NID_sha384 : NID_sha256;
}

int
gfb_sign_ed25519 (const gfb_privkey *k, const uint8_t *msg, size_t len,
                  uint8_t sig[64])
{
  return ED25519_sign (sig, msg != NULL ? msg : no_bytes, len, k->ed) == 1
    ? GF_OK : GF_ERR_CRYPTO;
}

int
gfb_sign_ecdsa (const gfb_privkey *k, enum gf_hash alg,
                const uint8_t *digest, uint8_t r[48], size_t *rlen,
                uint8_t s[48], size_t *slen)
{
  ECDSA_SIG *sig = ECDSA_do_sign (digest, gf_hash_size (alg), k->ec);
  const BIGNUM *rn = NULL, *sn = NULL;
  int rc = GF_ERR_CRYPTO;

  if (sig == NULL)
    return rc;
  ECDSA_SIG_get0 (sig, &rn, &sn);
  if (BN_num_bytes (rn) <= 48 && BN_num_bytes (sn) <= 48)
    {
      *rlen = BN_bn2bin (rn, r);
      *slen = BN_bn2bin (sn, s);
      rc = GF_OK;
    }
  ECDSA_SIG_free (sig);
  return rc;
}

int
gfb_sign_rsa (const gfb_privkey *k, enum gf_hash alg, const uint8_t *digest,
              uint8_t *sig, size_t siglen)
{
  unsigned int n = 0;

  if (RSA_size (k->rsa) != siglen
      || RSA_sign (hash_nid (alg), digest, gf_hash_size (alg), sig, &n,
                   k->rsa) != 1
      || n != siglen)
    return GF_ERR_CRYPTO;
  return GF_OK;
}

int
gfb_verify_ed25519 (const gfb_pubkey *k, const uint8_t *msg, size_t len,
                    const uint8_t sig[64])
{
  return ED25519_verify (msg != NULL ? msg : no_bytes, len, sig, k->ed) == 1
    ? GF_OK : GF_ERR_HOSTKEY;
}

int
gfb_verify_ecdsa (const gfb_pubkey *k, enum gf_hash alg,
                  const uint8_t *digest, gf_slice r, gf_slice s)
{
  ECDSA_SIG *sig = ECDSA_SIG_new ();
  BIGNUM *rn = bn_from (r), *sn = bn_from (s);
  int rc;

  if (sig == NULL || rn == NULL || sn == NULL
      || ECDSA_SIG_set0 (sig, rn, sn) != 1)
    {
      BN_free (rn);
      BN_free (sn);
      ECDSA_SIG_free (sig);
      return GF_ERR_CRYPTO;
    }
  rc = ECDSA_do_verify (digest, gf_hash_size (alg), sig, k->ec) == 1
    ? GF_OK : GF_ERR_HOSTKEY;
  ECDSA_SIG_free (sig);		/* rn and sn are its.  */
  return rc;
}

int
gfb_verify_rsa (const gfb_pubkey *k, enum gf_hash alg, const uint8_t *digest,
                const uint8_t *sig, size_t siglen)
{
  return RSA_verify (hash_nid (alg), digest, gf_hash_size (alg), sig, siglen,
                     k->rsa) == 1 ? GF_OK : GF_ERR_HOSTKEY;
}

/* ------------------------------------------------------------------ */
/* Private key files                                                  */
/* ------------------------------------------------------------------ */

int
gfb_aes_ctr (const uint8_t *key, size_t keylen, const uint8_t ctr[16],
             uint8_t *buf, size_t len)
{
  AES_KEY k;
  uint8_t counter[16], block[16];
  unsigned int used = 0;

  if (AES_set_encrypt_key (key, (unsigned) keylen * 8, &k) != 0)
    return GF_ERR_CRYPTO;
  memcpy (counter, ctr, 16);
  AES_ctr128_encrypt (buf, buf, len, &k, counter, block, &used);
  gf_wipe (&k, sizeof k);
  gf_wipe (block, sizeof block);
  return GF_OK;
}

int
gfb_aes_cbc_decrypt (const uint8_t *key, size_t keylen, const uint8_t iv[16],
                     uint8_t *buf, size_t len)
{
  AES_KEY k;
  uint8_t chain[16];

  if (len % 16 != 0 || AES_set_decrypt_key (key, (unsigned) keylen * 8, &k) != 0)
    return GF_ERR_CRYPTO;
  memcpy (chain, iv, 16);
  AES_cbc_encrypt (buf, buf, len, &k, chain, AES_DECRYPT);
  gf_wipe (&k, sizeof k);
  return GF_OK;
}

int
gfb_pbkdf2 (enum gf_hash alg, const void *pass, size_t passlen,
            const uint8_t *salt, size_t saltlen, unsigned long iterations,
            uint8_t *out, size_t outlen)
{
  if (iterations == 0 || iterations > UINT32_MAX)
    return GF_ERR_CRYPTO;
  return PKCS5_PBKDF2_HMAC (pass, passlen, salt, saltlen,
                            (uint32_t) iterations, hash_md (alg), outlen,
                            out) == 1 ? GF_OK : GF_ERR_CRYPTO;
}

int
gfb_argon2 (enum gfb_argon2 type, const void *pass, size_t passlen,
            const uint8_t *salt, size_t saltlen, unsigned long passes,
            unsigned long memory, unsigned long lanes, uint8_t *out,
            size_t outlen)
{
  (void) type;
  (void) pass;
  (void) passlen;
  (void) salt;
  (void) saltlen;
  (void) passes;
  (void) memory;
  (void) lanes;
  (void) out;
  (void) outlen;
  return GF_ERR_UNSUPPORTED;
}

int
gfb_hmac_sha256 (const void *key, size_t keylen, const gf_slice *parts,
                 size_t nparts, uint8_t out[32])
{
  HMAC_CTX *c = HMAC_CTX_new ();
  unsigned int n = 0;
  size_t i;
  int ok;

  if (c == NULL)
    return GF_ERR_NOMEM;
  ok = HMAC_Init_ex (c, keylen ? key : no_bytes, keylen, EVP_sha256 (), NULL);
  for (i = 0; ok == 1 && i < nparts; i++)
    if (parts[i].len)
      ok = HMAC_Update (c, parts[i].data, parts[i].len);
  if (ok == 1)
    ok = HMAC_Final (c, out, &n);
  HMAC_CTX_free (c);
  return ok == 1 && n == 32 ? GF_OK : GF_ERR_CRYPTO;
}
