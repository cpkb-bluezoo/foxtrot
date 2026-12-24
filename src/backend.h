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

/* The cryptographic backend: what the library asks of the library that
   supplies its primitives.  be_gcrypt.c implements it with libgcrypt; a
   backend for another library supplies the same functions.

   Hashes, random bytes, the packet ciphers and key exchange come through
   here.  Keys, key files and certificates do not yet.

   What stays outside a backend, because it is the same whichever library
   does the arithmetic: argument checking, the SSH constructions (how a
   packet is sealed, how the halves of a hybrid exchange are combined, how
   keys are derived), the check for an all-zero X25519 result and the
   wiping of secrets.

   A backend can rely on its callers having checked their arguments: sizes
   are right and pointers are not NULL where a length above zero says they
   must not be.  It reports failure with GF_ERR_CRYPTO or GF_ERR_NOMEM and
   must not abort.  Internal: not exported.  */

#ifndef GF_BACKEND_H
#define GF_BACKEND_H

#include <stddef.h>
#include <stdint.h>

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>

/* ---- Library ---- */

/* Start the library, or find it started.  Only gf_crypto_start calls
   this.  GF_ERR_CRYPTO if it is too old or cannot start.  */
int gfb_start (void);

/* GF_OK if the library is running, started by gfb_start or by the
   application, and is new enough; else GF_ERR_NOT_STARTED or
   GF_ERR_CRYPTO.  It starts nothing.  */
int gfb_ready (void);

/* Fill BUF with LEN strong random bytes.  */
int gfb_random (void *buf, size_t len);

/* ---- Hashes ---- */

#define GFB_SHA1_LEN 20

/* The digest of DATA, gf_hash_size (ALG) bytes, into OUT.  */
int gfb_hash (enum gf_hash alg, const void *data, size_t len, uint8_t *out);

/* SHA-1 and HMAC-SHA-1, only for the formats that fix them: hashed
   known_hosts names, key fingerprints in revocation lists and the key
   identifiers of OCSP.  Nothing on the wire uses them.  */
int gfb_sha1 (const void *data, size_t len, uint8_t out[GFB_SHA1_LEN]);
int gfb_hmac_sha1 (const void *key, size_t keylen, const void *data,
                   size_t len, uint8_t out[GFB_SHA1_LEN]);

/* An incremental hash.  What is written includes shared secrets, so keep
   it in protected memory if the library has any.  */
typedef struct gfb_md gfb_md;

int gfb_md_new (gfb_md **out, enum gf_hash alg);
void gfb_md_write (gfb_md *m, const void *data, size_t len);
/* The digest into OUT.  Called once; only gfb_md_free may follow.  */
int gfb_md_final (gfb_md *m, enum gf_hash alg, uint8_t *out);
void gfb_md_free (gfb_md *m);

/* ---- Packet ciphers ---- */

/* ChaCha20 with a 64-bit nonce and a 64-bit block counter from zero (the
   original form, as chacha20-poly1305@openssh.com uses it).  */
typedef struct gfb_chacha gfb_chacha;

int gfb_chacha_new (gfb_chacha **out, const uint8_t key[32],
                    const uint8_t nonce[8]);
/* XOR the next LEN bytes of the key stream into IN, giving OUT; the two may
   be the same.  Only the last call may have a LEN that is not a multiple
   of 64.  */
int gfb_chacha_xor (gfb_chacha *c, uint8_t *out, const uint8_t *in,
                    size_t len);
void gfb_chacha_free (gfb_chacha *c);

/* The Poly1305 tag of DATA under the one-time KEY.  */
int gfb_poly1305 (const uint8_t key[32], const uint8_t *data, size_t len,
                  uint8_t tag[16]);

/* AES-GCM over BUF in place, with a 16 or 32 byte KEY and a 16 byte tag.
   gfb_gcm_open returns GF_ERR_CRYPTO if the tag is wrong, and BUF is then
   the caller's to wipe.  */
int gfb_gcm_seal (const uint8_t *key, size_t keylen, const uint8_t iv[12],
                  const uint8_t *aad, size_t aadlen, uint8_t *buf,
                  size_t len, uint8_t tag[16]);
int gfb_gcm_open (const uint8_t *key, size_t keylen, const uint8_t iv[12],
                  const uint8_t *aad, size_t aadlen, uint8_t *buf,
                  size_t len, const uint8_t tag[16]);

/* ---- Key exchange ---- */

/* Sizes are those on the wire: an X25519 public key, secret and shared
   secret are 32 bytes; a NIST curve's public key is the uncompressed point
   0x04 x y (65 and 97), its secret the scalar and its shared secret the x
   coordinate (32 and 48).  */
enum gfb_curve
{
  GFB_CURVE_X25519 = 1,
  GFB_CURVE_P256,
  GFB_CURVE_P384
};

/* An ephemeral key pair.  */
int gfb_ec_keypair (enum gfb_curve c, uint8_t *pub, uint8_t *sec);
/* The server's half: a new public key into PUB and the secret it shares
   with PEER into SHARED.  */
int gfb_ec_encap (enum gfb_curve c, const uint8_t *peer, uint8_t *pub,
                  uint8_t *shared);
/* The client's half: the secret that SEC shares with PEER.  */
int gfb_ec_decap (enum gfb_curve c, const uint8_t *sec, const uint8_t *peer,
                  uint8_t *shared);

/* For a NIST curve: is Q (the size of a public key) an uncompressed point
   on it with both coordinates less than the field's prime?  Nonzero if so.
   Ask before using a peer's value: an unchecked point is an invalid-curve
   attack.  */
int gfb_ec_point_ok (enum gfb_curve c, const uint8_t *q);

/* The post-quantum halves.  The shared secret of each is 32 bytes.  */
enum gfb_kem
{
  GFB_MLKEM768 = 1,
  GFB_MLKEM1024,
  GFB_SNTRUP761
};

#define GFB_MLKEM768_EK 1184
#define GFB_MLKEM768_DK 2400
#define GFB_MLKEM768_CT 1088
#define GFB_MLKEM1024_EK 1568
#define GFB_MLKEM1024_DK 3168
#define GFB_MLKEM1024_CT 1568
#define GFB_SNTRUP761_EK 1158
#define GFB_SNTRUP761_DK 1763
#define GFB_SNTRUP761_CT 1039
#define GFB_KEM_SS 32

int gfb_kem_keypair (enum gfb_kem k, uint8_t *ek, uint8_t *dk);
int gfb_kem_encap (enum gfb_kem k, const uint8_t *ek, uint8_t *ct,
                   uint8_t *ss);
int gfb_kem_decap (enum gfb_kem k, const uint8_t *dk, const uint8_t *ct,
                   uint8_t *ss);

#endif /* GF_BACKEND_H */
