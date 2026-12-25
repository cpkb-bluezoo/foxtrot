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

   All cryptography and all X.509 come through here: no other part of the
   library includes another library's headers.  The two are separate
   backends, so that they can be chosen apart.

   What stays outside a backend, because it is the same whichever library
   does the arithmetic: argument checking, the SSH constructions (how a
   packet is sealed, how the halves of a hybrid exchange are combined, how
   keys are derived), the formats of keys, signatures and key files, the
   checks policy makes on a key, a signature or a certificate chain, the
   check for an all-zero X25519 result and the wiping of secrets.

   A backend can rely on its callers having checked their arguments: sizes
   are right and pointers are not NULL where a length above zero says they
   must not be.  It reports failure with GF_ERR_CRYPTO or GF_ERR_NOMEM,
   or as said below, and must not abort.  Internal: not exported.  */

#ifndef GF_BACKEND_H
#define GF_BACKEND_H

#include <stddef.h>
#include <stdint.h>

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>
#include <foxtrot/key.h>
#include <foxtrot/wire.h>

/* ---- Library ---- */

/* Start the library, or find it started.  Only gf_crypto_start calls
   this.  With FIPS nonzero it is put into its FIPS mode first, if it is not
   running yet; GF_ERR_UNSUPPORTED if it is then not in that mode.
   GF_ERR_CRYPTO if it is too old or cannot start.  */
int gfb_start (int fips);

/* Whether the library is running in its FIPS mode: 0 if it is not
   running.  */
int gfb_fips (void);

/* Whether the X.509 library is in FIPS mode, or there is none.  */
int gfb_x509_fips (void);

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

/* ---- Keys and signatures ---- */

/* What a key is made of.  Integers are big-endian magnitudes, leading
   zeros or not.  */
struct gfb_parts
{
  gf_slice point;		/* Ed25519 and ECDSA: the public key.  */
  gf_slice d;			/* Ed25519: the seed.  ECDSA: the scalar.
				   RSA: the private exponent.  */
  gf_slice n, e;		/* RSA: the public key.  */
  gf_slice p, q;		/* RSA: the primes, private.  */
  gf_slice iqmp;		/* RSA: q^-1 mod p, only as exported.  */
};

typedef struct gfb_pubkey gfb_pubkey;
typedef struct gfb_privkey gfb_privkey;

/* A public key of TYPE from POINT, or from N and E.  The caller has checked
   that a NIST point is on its curve and that N and E are acceptable.  */
int gfb_pubkey_new (gfb_pubkey **out, enum gf_keytype type,
                    const struct gfb_parts *parts);
void gfb_pubkey_free (gfb_pubkey *k);

/* A private key from all the parts of its type but IQMP.  The caller has
   checked that P and Q are different and above one.  GF_ERR_ENCODING if the
   parts do not make a key.  That the private part is the public one's is
   checked by the caller, by signing and verifying.  */
int gfb_privkey_new (gfb_privkey **out, enum gf_keytype type,
                     const struct gfb_parts *parts);
/* A new key; BITS is for RSA.  */
int gfb_privkey_generate (gfb_privkey **out, enum gf_keytype type,
                          unsigned bits);
int gfb_privkey_dup (gfb_privkey **out, const gfb_privkey *k);
void gfb_privkey_free (gfb_privkey *k);

/* Room for any key's parts.  */
#define GFB_EXPORT_MAX (5 * (GF_RSA_MAX_BITS / 8))

/* The parts of K, public ones included, as minimal magnitudes (the point and
   an Ed25519 seed at their full length).  They point into BUF, which the
   caller wipes.  */
int gfb_privkey_export (const gfb_privkey *k, struct gfb_parts *parts,
                        uint8_t *buf, size_t cap);

/* The Ed25519 public key of SEED.  */
int gfb_ed25519_public (const uint8_t seed[32], uint8_t pk[32]);

/* Signing.  Ed25519 takes the message; ECDSA and RSA take its digest under
   ALG.  An ECDSA signature is R and S as minimal magnitudes, each at most 48
   bytes; an RSA one (PKCS#1 v1.5) is SIGLEN bytes, the length of the
   modulus.  */
int gfb_sign_ed25519 (const gfb_privkey *k, const uint8_t *msg, size_t len,
                      uint8_t sig[64]);
int gfb_sign_ecdsa (const gfb_privkey *k, enum gf_hash alg,
                    const uint8_t *digest, uint8_t r[48], size_t *rlen,
                    uint8_t s[48], size_t *slen);
int gfb_sign_rsa (const gfb_privkey *k, enum gf_hash alg,
                  const uint8_t *digest, uint8_t *sig, size_t siglen);

/* Verifying: GF_OK, or GF_ERR_HOSTKEY if the signature is not the key's.
   The caller has checked that an Ed25519 signature is in canonical form and
   that an RSA one has the modulus's length.  */
int gfb_verify_ed25519 (const gfb_pubkey *k, const uint8_t *msg, size_t len,
                        const uint8_t sig[64]);
int gfb_verify_ecdsa (const gfb_pubkey *k, enum gf_hash alg,
                      const uint8_t *digest, gf_slice r, gf_slice s);
int gfb_verify_rsa (const gfb_pubkey *k, enum gf_hash alg,
                    const uint8_t *digest, const uint8_t *sig, size_t siglen);

/* ---- Private key files ---- */

/* AES with a 16, 24 or 32 byte KEY, over BUF in place.  CTR, from the
   counter block CTR, encrypts and decrypts alike.  CBC takes whole blocks
   and no padding.  (AES-GCM is above.)  */
int gfb_aes_ctr (const uint8_t *key, size_t keylen, const uint8_t ctr[16],
                 uint8_t *buf, size_t len);
int gfb_aes_cbc_decrypt (const uint8_t *key, size_t keylen,
                         const uint8_t iv[16], uint8_t *buf, size_t len);

/* PBKDF2 with HMAC under ALG.  */
int gfb_pbkdf2 (enum gf_hash alg, const void *pass, size_t passlen,
                const uint8_t *salt, size_t saltlen, unsigned long iterations,
                uint8_t *out, size_t outlen);

enum gfb_argon2
{
  GFB_ARGON2D = 1,
  GFB_ARGON2I,
  GFB_ARGON2ID
};

/* Argon2 version 1.3, MEMORY in KiB.  GF_ERR_UNSUPPORTED if the library has
   none.  */
int gfb_argon2 (enum gfb_argon2 type, const void *pass, size_t passlen,
                const uint8_t *salt, size_t saltlen, unsigned long passes,
                unsigned long memory, unsigned long lanes, uint8_t *out,
                size_t outlen);

/* HMAC-SHA-256 under KEY, which may be empty, of the PARTS as if joined.  */
int gfb_hmac_sha256 (const void *key, size_t keylen, const gf_slice *parts,
                     size_t nparts, uint8_t out[32]);

/* ---- X.509 (only in a build that has it) ---- */

/* What a chain must satisfy is x509.c's to say (and x509.h's to promise),
   so that every backend gives the same answers.  A backend reads
   certificates and responses and checks signatures; it never looks at the
   clock.  Times are in seconds since the Unix epoch.  */

typedef struct gfb_cert gfb_cert;

/* The certificate in the LEN bytes of DER: GF_ERR_ENCODING if they are not
   one.  */
int gfb_cert_new (gfb_cert **out, const uint8_t *der, size_t len);
void gfb_cert_free (gfb_cert *c);

/* A certificate with no date of expiry.  */
#define GFB_NO_EXPIRY INT64_MAX

/* The validity dates.  GF_ERR_ENCODING if they cannot be read.  */
int gfb_cert_dates (const gfb_cert *c, int64_t *not_before,
                    int64_t *not_after);

/* The public key, if it is RSA or ECDSA on P-256 or P-384 (else
   GF_ERR_UNSUPPORTED): its type, and the parts as struct gfb_parts has
   them, pointing into BUF.  GF_ERR_ENCODING if they do not fit there.  */
int gfb_cert_public (const gfb_cert *c, enum gf_keytype *type,
                     struct gfb_parts *parts, uint8_t *buf, size_t cap);

/* The subject's name as text, with its NUL.  GF_ERR_BUFSIZE if it does not
   fit, GF_ERR_ENCODING if there is none to give.  */
int gfb_cert_subject (const gfb_cert *c, char *out, size_t cap);

/* One step through a list in a certificate.  */
enum gfb_next
{
  GFB_NEXT_END = 0,		/* There is no entry IDX or beyond.  */
  GFB_NEXT_OK,
  GFB_NEXT_TOO_LONG		/* Entry IDX does not fit in the buffer.  */
};

/* Subject alternative name IDX: its kind, a GF_X509_SAN_* or 0 for one of
   another kind, and its LEN bytes, an address in binary.  BUF has room for
   one more than CAP.  */
enum gfb_next gfb_cert_san (const gfb_cert *c, unsigned idx, int *kind,
                            char *buf, size_t cap, size_t *len);
/* Extended key usage IDX as a dotted OID.  */
enum gfb_next gfb_cert_purpose (const gfb_cert *c, unsigned idx, char *oid,
                                size_t cap);
/* Zero if there is a key usage and digitalSignature is not in it.  */
int gfb_cert_may_sign (const gfb_cert *c);

/* The CA certificates and revocation lists chains are checked against.  */
typedef struct gfb_trust gfb_trust;

int gfb_trust_new (gfb_trust **out);
void gfb_trust_free (gfb_trust *t);
/* GF_ERR_ENCODING if the bytes are not a certificate or a CRL.  A CRL that
   no CA here signed is refused with GF_ERR_HOSTKEY.  */
int gfb_trust_add_ca (gfb_trust *t, const uint8_t *der, size_t len);
int gfb_trust_add_crl (gfb_trust *t, const uint8_t *der, size_t len);

enum gfb_chain
{
  GFB_CHAIN_OK = 0,
  GFB_CHAIN_REVOKED,
  GFB_CHAIN_PURPOSE,
  GFB_CHAIN_INSECURE,
  GFB_CHAIN_UNKNOWN_SIGNER,
  GFB_CHAIN_NOT_CA,
  GFB_CHAIN_UNTRUSTED
};

/* Check the N (at most 16) certificates of CHAIN, each signed by the next,
   up to a CA of
   T: signatures, names, CA constraints, strength (nothing under 2048-bit
   RSA, no SHA-1), revocation by the lists, and the extended key usage
   PURPOSE_OID.  Not the dates.  */
int gfb_trust_verify_chain (const gfb_trust *t, gfb_cert *const *chain,
                            size_t n, const char *purpose_oid,
                            enum gfb_chain *verdict);
/* The next CA of T, from *POS (at first 0), that signed CHAIN[N-1] and, as
   the only one trusted, still vouches for the chain, or NULL.  It stays
   T's.  */
const gfb_cert *gfb_trust_issuer (const gfb_trust *t, gfb_cert *const *chain,
                                  size_t n, size_t *pos);

/* A successful OCSP response.  */
typedef struct gfb_ocsp gfb_ocsp;

int gfb_ocsp_new (gfb_ocsp **out, const uint8_t *der, size_t len);
void gfb_ocsp_free (gfb_ocsp *r);

enum gfb_cert_status
{
  GFB_CERT_GOOD = 0,
  GFB_CERT_REVOKED,
  GFB_CERT_UNKNOWN
};

struct gfb_ocsp_single
{
  enum gfb_cert_status status;
  int64_t this_update;		/* Zero or below if it cannot be read.  */
  int64_t next_update;		/* Zero or below if there is none.  */
};

/* Zero if R has no entry IDX.  */
int gfb_ocsp_single (const gfb_ocsp *r, unsigned idx,
                     struct gfb_ocsp_single *out);
/* Nonzero if entry IDX is about C.  */
int gfb_ocsp_covers (const gfb_ocsp *r, unsigned idx, const gfb_cert *c);
/* GF_OK if R is signed by ISSUER or by a responder ISSUER delegated to.
   *SIGNER is that responder's certificate, for the caller to free and to
   check the dates of, or NULL if ISSUER signed.  Else GF_ERR_HOSTKEY.  */
int gfb_ocsp_verify (const gfb_ocsp *r, const gfb_cert *issuer,
                     gfb_cert **signer);

#endif /* GF_BACKEND_H */
