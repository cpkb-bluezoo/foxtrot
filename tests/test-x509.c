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

#include <stdio.h>
#include <string.h>

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>
#include <foxtrot/policy.h>
#include <foxtrot/wire.h>
#include <foxtrot/key.h>
#include <foxtrot/x509.h>

#ifndef HAVE_X509

int
main (void)
{
  return 77;			/* No X.509 in this build.  */
}

#else

#include "tst-util.h"
#include "vectors-x509.h"
#include "vectors-x509-strict.h"

#define NOW 1700000000u
#define BLOBMAX 16384

static uint8_t msg[64];
static size_t msglen;

static size_t
unhex (const char *hex, uint8_t *out, size_t cap)
{
  return tst_unhex (hex, out, cap);
}

static gf_key *
from_hex (const char *hex)
{
  static uint8_t b[BLOBMAX];
  gf_key *k = NULL;
  size_t n = unhex (hex, b, sizeof b);

  CHECK_EQ (gf_key_from_blob (&k, b, n), GF_OK);
  return k;
}

static int
parse_rc (const char *hex)
{
  static uint8_t b[BLOBMAX];
  gf_key *k = NULL;
  size_t n = unhex (hex, b, sizeof b);
  int rc = gf_key_from_blob (&k, b, n);

  gf_key_free (k);
  return rc;
}

static gf_key *
private_key (const char *pem)
{
  gf_key *k = NULL;

  CHECK_EQ (gf_key_from_openssh_private (&k, pem, strlen (pem)), GF_OK);
  return k;
}

static gf_x509_trust *
trust_with (const char *const *cas, size_t n)
{
  gf_x509_trust *t = NULL;
  static uint8_t d[BLOBMAX];
  size_t i;

  CHECK_EQ (gf_x509_trust_new (&t), GF_OK);
  for (i = 0; i < n; i++)
    CHECK_EQ (gf_x509_trust_add_ca (t, d, unhex (cas[i], d, sizeof d)), GF_OK);
  return t;
}

/* Is the chain of BLOB good for PURPOSE and NAME at NOW under T, with WHY
   as the reason if not?  */
static int
check (const gf_x509_trust *t, const char *blobhex, int purpose,
       const char *name, uint64_t now, const char **why)
{
  gf_key *k = from_hex (blobhex);
  int rc;

  if (k == NULL)
    return -99;
  rc = gf_x509_verify (t, k, purpose, name, now, why);
  gf_key_free (k);
  return rc;
}

#define GOOD(t, blob, purpose, name, now) \
  do { \
    const char *why_ = NULL; \
    int rc_ = check (t, blob, purpose, name, now, &why_); \
    if (rc_ != GF_OK) \
      fprintf (stderr, "%s:%d: %s: expected good, got %d (%s)\n", __FILE__, \
               __LINE__, #blob, rc_, why_ ? why_ : "-"); \
    CHECK_EQ (rc_, GF_OK); \
  } while (0)

#define BAD(t, blob, purpose, name, now, reason) \
  do { \
    const char *why_ = NULL; \
    int rc_ = check (t, blob, purpose, name, now, &why_); \
    if (rc_ != GF_ERR_HOSTKEY || why_ == NULL || strcmp (why_, reason) != 0) \
      fprintf (stderr, "%s:%d: %s: expected \"%s\", got %d (%s)\n", __FILE__, \
               __LINE__, #blob, reason, rc_, why_ ? why_ : "-"); \
    CHECK_EQ (rc_, GF_ERR_HOSTKEY); \
    CHECK (why_ != NULL && strcmp (why_, reason) == 0); \
  } while (0)

static void
test_parse (void)
{
  static const struct
  {
    const char *blob, *priv, *name;
    enum gf_keytype type;
    enum gf_sigalg alg;
  } v[] = {
    { vec_x_p256_blob, vec_x_p256_private, "x509v3-ecdsa-sha2-nistp256",
      GF_KEY_ECDSA_P256, GF_SIG_X509_ECDSA_NISTP256 },
    { vec_x_p384_blob, vec_x_p384_private, "x509v3-ecdsa-sha2-nistp384",
      GF_KEY_ECDSA_P384, GF_SIG_X509_ECDSA_NISTP384 },
    { vec_x_rsa_blob, vec_x_rsa_private, "x509v3-rsa2048-sha256",
      GF_KEY_RSA, GF_SIG_X509_RSA2048_SHA256 },
    { vec_x_client_blob, vec_x_client_private, "x509v3-ecdsa-sha2-nistp256",
      GF_KEY_ECDSA_P256, GF_SIG_X509_ECDSA_NISTP256 }
  };
  size_t i;

  for (i = 0; i < 4; i++)
    {
      static uint8_t b[BLOBMAX];
      gf_key *k = from_hex (v[i].blob), *priv = private_key (v[i].priv);
      const uint8_t *kb, *pb, *pb2, *cd;
      size_t kl, pl, pl2, cl, na;
      const enum gf_sigalg *a;
      char fp1[64], fp2[64];

      if (k == NULL || priv == NULL)
        continue;
      CHECK_EQ (gf_key_type (k), v[i].type);
      CHECK (strcmp (gf_key_type_name (k), v[i].name) == 0);
      CHECK (!gf_key_is_certificate (k) && !gf_key_is_security_key (k));
      CHECK (!gf_key_has_private (k));
      a = gf_key_sigalgs (k, &na);
      CHECK (na == 1 && a[0] == v[i].alg);
      /* The blob is the RFC 6187 one.  */
      kb = gf_key_blob (k, &kl);
      CHECK (kl == unhex (v[i].blob, b, sizeof b) && memcmp (kb, b, kl) == 0);
      /* The key it carries is the one in the private key file.  */
      pb = gf_key_plain_blob (k, &pl);
      pb2 = gf_key_blob (priv, &pl2);
      CHECK (pl == pl2 && memcmp (pb, pb2, pl) == 0);
      CHECK_EQ (gf_key_fingerprint (k, fp1, sizeof fp1), GF_OK);
      CHECK_EQ (gf_key_fingerprint (priv, fp2, sizeof fp2), GF_OK);
      CHECK (strcmp (fp1, fp2) == 0);
      CHECK (!gf_key_equal (k, priv));
      /* The chain: the end certificate and the intermediate.  */
      CHECK_EQ (gf_x509_chain_length (k), 2);
      CHECK_EQ (gf_x509_chain_cert (k, 0, &cd, &cl), GF_OK);
      CHECK_EQ (gf_x509_chain_cert (k, 1, &cd, &cl), GF_OK);
      CHECK (gf_x509_chain_cert (k, 2, &cd, &cl) != GF_OK);
      CHECK_EQ (gf_x509_chain_length (priv), 0);
      /* Text form: the name and the base64 of the blob.  */
      {
        static char text[BLOBMAX * 2];
        gf_key *t = NULL;
        size_t tn;

        CHECK_EQ (gf_key_to_text (k, text, sizeof text, &tn), GF_OK);
        CHECK (strncmp (text, v[i].name, strlen (v[i].name)) == 0);
        CHECK_EQ (gf_key_from_text (&t, text, tn, NULL), GF_OK);
        CHECK (t != NULL && gf_key_equal (k, t));
        gf_key_free (t);
      }
      gf_key_free (k);
      gf_key_free (priv);
    }
  /* The end certificate by its own, the root as well, OCSP responses
     (kept out of sight): all parse.  */
  CHECK_EQ (parse_rc (vec_x_p256_alone_blob), GF_OK);
  CHECK_EQ (parse_rc (vec_x_p256_with_root_blob), GF_OK);
  CHECK_EQ (parse_rc (vec_x_p256_unsorted_blob), GF_OK);	/* Order is verify's. */
  CHECK_EQ (parse_rc (vec_x_p256_ocsp_blob), GF_OK);	/* Parsing does not judge them. */
  /* Refused: a name that does not fit the key, a key the policy refuses, an
     algorithm there is none of.  */
  CHECK_EQ (parse_rc (vec_x_p256_as_p384_blob), GF_ERR_UNSUPPORTED);
  CHECK_EQ (parse_rc (vec_x_p256_as_rsa_blob), GF_ERR_UNSUPPORTED);
  CHECK_EQ (parse_rc (vec_x_rsa_as_p256_blob), GF_ERR_UNSUPPORTED);
  CHECK_EQ (parse_rc (vec_x_p256_as_sshrsa_blob), GF_ERR_UNSUPPORTED);
  CHECK_EQ (parse_rc (vec_x_p256_as_p521_blob), GF_ERR_UNSUPPORTED);
  CHECK_EQ (parse_rc (vec_x_rsa1024_blob), GF_ERR_UNSUPPORTED);
  CHECK_EQ (parse_rc (vec_x_ed_blob), GF_ERR_UNSUPPORTED);
  CHECK_EQ (parse_rc (vec_x_p521_blob), GF_ERR_UNSUPPORTED);
}

/* Shapes of the blob that are wrong. */
static void
test_blob_shapes (void)
{
  static uint8_t b[BLOBMAX], c[BLOBMAX];
  size_t n = unhex (vec_x_p256_blob, b, sizeof b), i;
  gf_key *k = NULL;
  size_t name_len = 4 + 26, count_off = name_len;

  /* Every shorter prefix, and one byte more.  */
  for (i = 0; i < n; i++)
    {
      CHECK (gf_key_from_blob (&k, b, i) != GF_OK);
      gf_key_free (k);
      k = NULL;
    }
  memcpy (c, b, n);
  c[n] = 0;
  CHECK (gf_key_from_blob (&k, c, n + 1) != GF_OK);
  /* The certificate count: none, more than there are, far too many. */
  memcpy (c, b, n);
  c[count_off + 3] = 0;
  CHECK_EQ (gf_key_from_blob (&k, c, n), GF_ERR_ENCODING);
  c[count_off + 3] = 3;
  CHECK_EQ (gf_key_from_blob (&k, c, n), GF_ERR_ENCODING);
  c[count_off + 3] = 9;
  CHECK_EQ (gf_key_from_blob (&k, c, n), GF_ERR_ENCODING);
  c[count_off] = 0x7f;
  CHECK_EQ (gf_key_from_blob (&k, c, n), GF_ERR_ENCODING);
  /* A certificate that is not one. */
  memcpy (c, b, n);
  c[count_off + 4 + 4] ^= 0xff;		/* In the first certificate's DER. */
  CHECK (gf_key_from_blob (&k, c, n) != GF_OK);
  /* The OCSP count: more than the cap even with the responses there, and
     as many as the cap; a response that is empty.  */
  {
    size_t m = n - 4, j;

    memcpy (c, b, m);
    c[m] = c[m + 1] = c[m + 2] = 0;
    c[m + 3] = 9;
    for (j = 0; j < 9; j++)
      {
        memset (c + m + 4 + j * 5, 0, 4);
        c[m + 4 + j * 5 + 3] = 1;
        c[m + 4 + j * 5 + 4] = 0x30;
      }
    CHECK_EQ (gf_key_from_blob (&k, c, m + 4 + 9 * 5), GF_ERR_ENCODING);
    c[m + 3] = 8;
    CHECK_EQ (gf_key_from_blob (&k, c, m + 4 + 8 * 5), GF_OK);
    gf_key_free (k);
    k = NULL;
    c[m + 3] = 1;
    memset (c + m + 4, 0, 4);			/* One of no bytes. */
    CHECK_EQ (gf_key_from_blob (&k, c, m + 8), GF_ERR_ENCODING);
  }
  memcpy (c, b, n);
  c[n - 1] = 1;
  CHECK_EQ (gf_key_from_blob (&k, c, n), GF_ERR_ENCODING);
  c[n - 1] = 1;
  CHECK_EQ (gf_key_from_blob (&k, c, n), GF_ERR_ENCODING);	/* Missing. */
  CHECK (k == NULL);
}

static void
test_sign_verify (void)
{
  static const struct
  {
    const char *blob, *priv, *sig;
    enum gf_sigalg alg, plain;
    const char *plainname;
    const char *signame;	/* In the signature (RFC 6187 section 3).  */
    const char *keyalg;		/* The key algorithm, which it is not.  */
  } v[] = {
    { vec_x_p256_blob, vec_x_p256_private, vec_x_p256_sig, GF_SIG_X509_ECDSA_NISTP256,
      GF_SIG_ECDSA_NISTP256, "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256",
      "x509v3-ecdsa-sha2-nistp256" },
    { vec_x_p384_blob, vec_x_p384_private, vec_x_p384_sig, GF_SIG_X509_ECDSA_NISTP384,
      GF_SIG_ECDSA_NISTP384, "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384",
      "x509v3-ecdsa-sha2-nistp384" },
    { vec_x_rsa_blob, vec_x_rsa_private, vec_x_rsa_sig, GF_SIG_X509_RSA2048_SHA256,
      GF_SIG_RSA_SHA2_256, "rsa-sha2-256", "rsa2048-sha256",
      "x509v3-rsa2048-sha256" }
  };
  size_t i;

  msglen = unhex (vec_x_msg, msg, sizeof msg);
  for (i = 0; i < 3; i++)
    {
      static uint8_t sig[GF_SIG_MAX], mine[GF_SIG_MAX], plainsig[GF_SIG_MAX];
      gf_key *k = from_hex (v[i].blob), *priv = private_key (v[i].priv);
      gf_key *signer = NULL, *plain_pub = NULL;
      size_t n = unhex (v[i].sig, sig, sizeof sig), mn, pn;
      const uint8_t *cd[2];
      size_t cl[2], j;

      if (k == NULL || priv == NULL)
        continue;
      /* Another implementation's signature, in the RFC's format.  */
      CHECK_EQ (gf_key_verify (k, v[i].alg, msg, msglen, sig, n), GF_OK);
      CHECK_EQ (gf_key_verify (k, v[i].alg, msg, msglen - 1, sig, n), GF_ERR_HOSTKEY);
      for (j = 0; j < n; j++)
        {
          sig[j] ^= 1;
          CHECK (gf_key_verify (k, v[i].alg, msg, msglen, sig, n) != GF_OK);
          sig[j] ^= 1;
        }
      /* A signature is for the algorithm that names it: no plain algorithm
         on the chain, no x509 algorithm on the plain key.  */
      CHECK_EQ (gf_key_verify (k, v[i].plain, msg, msglen, sig, n), GF_ERR_UNSUPPORTED);
      CHECK_EQ (gf_key_verify (priv, v[i].alg, msg, msglen, sig, n), GF_ERR_UNSUPPORTED);
      CHECK_EQ (gf_key_verify (k, i == 0 ? GF_SIG_X509_ECDSA_NISTP384 : GF_SIG_X509_ECDSA_NISTP256,
                               msg, msglen, sig, n), GF_ERR_UNSUPPORTED);
      /* Ours: the private key with the chain attached. */
      for (j = 0; j < 2; j++)
        CHECK_EQ (gf_x509_chain_cert (k, j, &cd[j], &cl[j]), GF_OK);
      CHECK_EQ (gf_key_with_x509 (priv, cd, cl, 2, &signer), GF_OK);
      if (signer == NULL)
        continue;
      CHECK (gf_key_has_private (signer) && gf_key_equal (signer, k));
      CHECK_EQ (gf_key_sign (signer, v[i].alg, msg, msglen, mine, sizeof mine, &mn), GF_OK);
      CHECK_EQ (gf_key_verify (k, v[i].alg, msg, msglen, mine, mn), GF_OK);
      /* What we make names the signature format, as RFC 6187 says, and
         what names the key algorithm instead (as this library once did) is
         not a signature.  */
      {
        gf_reader r;
        gf_slice nm, body;
        gf_writer w;
        static uint8_t old[GF_SIG_MAX];

        gf_reader_init (&r, mine, mn);
        CHECK_EQ (gf_rd_string (&r, &nm), GF_OK);
        CHECK (gf_slice_equals (nm, v[i].signame));
        CHECK_EQ (gf_rd_string (&r, &body), GF_OK);
        gf_writer_init (&w, old, sizeof old);
        gf_wr_cstring (&w, v[i].keyalg);
        gf_wr_string (&w, body.data, body.len);
        CHECK_EQ (gf_key_verify (k, v[i].alg, msg, msglen, old, w.len),
                  GF_ERR_HOSTKEY);
      }
      CHECK_EQ (gf_key_sign (signer, v[i].plain, msg, msglen, mine, sizeof mine, &mn),
                GF_ERR_UNSUPPORTED);
      CHECK_EQ (gf_key_sign (priv, v[i].alg, msg, msglen, mine, sizeof mine, &mn),
                GF_ERR_UNSUPPORTED);
      /* Under the name of the plain algorithm it is the plain algorithm's
         signature, which the key inside verifies.  */
      CHECK_EQ (gf_key_sign (signer, v[i].alg, msg, msglen, mine, sizeof mine, &mn), GF_OK);
      {
        gf_reader r;
        gf_slice nm, body;
        gf_writer w;

        gf_reader_init (&r, mine, mn);
        CHECK_EQ (gf_rd_string (&r, &nm), GF_OK);
        CHECK_EQ (gf_rd_string (&r, &body), GF_OK);
        gf_writer_init (&w, plainsig, sizeof plainsig);
        gf_wr_cstring (&w, v[i].plainname);
        gf_wr_string (&w, body.data, body.len);
        pn = w.len;
      }
      {
        const uint8_t *pb = gf_key_blob (priv, &mn);

        CHECK_EQ (gf_key_from_blob (&plain_pub, pb, mn), GF_OK);
      }
      CHECK_EQ (gf_key_verify (plain_pub, v[i].plain, msg, msglen, plainsig, pn), GF_OK);
      gf_key_free (plain_pub);
      gf_key_free (signer);
      gf_key_free (k);
      gf_key_free (priv);
    }
}

static void
test_with_x509_errors (void)
{
  gf_key *k = from_hex (vec_x_p256_blob), *priv = private_key (vec_x_p256_private);
  gf_key *other = private_key (vec_x_p384_private), *out = NULL, *ed = NULL;
  const uint8_t *cd[9];
  size_t cl[9], i;

  for (i = 0; i < 2; i++)
    CHECK_EQ (gf_x509_chain_cert (k, i, &cd[i], &cl[i]), GF_OK);
  for (i = 2; i < 9; i++)
    {
      cd[i] = cd[1];
      cl[i] = cl[1];
    }
  /* A key that is not the certificate's, no key, no private part, no chain,
     too long a chain, an empty certificate, a type there is no x509 for. */
  CHECK_EQ (gf_key_with_x509 (other, cd, cl, 2, &out), GF_ERR_UNSUPPORTED);	/* P-384 key, P-256 chain. */
  gf_key_free (other);
  other = NULL;
  CHECK_EQ (gf_key_generate (&other, GF_KEY_ECDSA_P256, 0), GF_OK);
  CHECK_EQ (gf_key_with_x509 (other, cd, cl, 2, &out), GF_ERR_INVAL);	/* Another P-256 key. */
  CHECK_EQ (gf_key_with_x509 (priv, cd, cl, 0, &out), GF_ERR_INVAL);
  CHECK_EQ (gf_key_with_x509 (priv, cd, cl, 9, &out), GF_ERR_INVAL);
  CHECK_EQ (gf_key_with_x509 (priv, cd, cl, 8, &out), GF_OK);
  gf_key_free (out);
  out = NULL;
  cl[1] = 0;
  CHECK_EQ (gf_key_with_x509 (priv, cd, cl, 2, &out), GF_ERR_INVAL);
  CHECK_EQ (gf_key_with_x509 (k, cd, cl, 1, &out), GF_ERR_INVAL);	/* No private part. */
  CHECK_EQ (gf_key_generate (&ed, GF_KEY_ED25519, 0), GF_OK);
  CHECK_EQ (gf_key_with_x509 (ed, cd, cl, 1, &out), GF_ERR_UNSUPPORTED);
  CHECK (out == NULL);
  gf_key_free (ed);
  gf_key_free (other);
  gf_key_free (priv);
  gf_key_free (k);
}

static void
test_verify (void)
{
  const char *roots[] = { vec_x_root };
  const char *others[] = { vec_x_ca2 };
  const char *oldroot[] = { vec_x_old_root };
  gf_x509_trust *t = trust_with (roots, 1), *ct, *empty = trust_with (NULL, 0);
  gf_x509_trust *wrong = trust_with (others, 1), *old = trust_with (oldroot, 1);
  static uint8_t d[BLOBMAX];
  size_t dn;

  /* The chains that are good, for a server.  */
  GOOD (t, vec_x_p256_blob, GF_X509_SERVER, "host.example.org", NOW);
  GOOD (t, vec_x_p384_blob, GF_X509_SERVER, "host.example.org", NOW);
  GOOD (t, vec_x_rsa_blob, GF_X509_SERVER, "host.example.org", NOW);
  GOOD (t, vec_x_p256_blob, GF_X509_SERVER, NULL, NOW);		/* No name asked. */
  GOOD (t, vec_x_p256_with_root_blob, GF_X509_SERVER, "host.example.org", NOW);
  GOOD (t, vec_x_noeku_blob, GF_X509_SERVER, "host.example.org", NOW);
  /* Names: a dNSName, case-blind, a one-label wildcard, an address. */
  GOOD (t, vec_x_p256_blob, GF_X509_SERVER, "HOST.Example.ORG", NOW);
  GOOD (t, vec_x_p256_blob, GF_X509_SERVER, "a.wild.example.org", NOW);
  GOOD (t, vec_x_p256_blob, GF_X509_SERVER, "192.0.2.7", NOW);
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "a.b.wild.example.org", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "wild.example.org", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, ".wild.example.org", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "evil.example.org", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "host.example.org.", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "xhost.example.org", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "192.0.2.8", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "::1", NOW, "name does not match");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, "", NOW, "name does not match");
  /* An address is matched against iPAddress names, IPv6 whole, and never
     against a dNSName that merely looks like one.  */
  GOOD (t, vec_x_ip6_blob, GF_X509_SERVER, "2001:db8::1", NOW);
  GOOD (t, vec_x_ip6_blob, GF_X509_SERVER, "2001:0db8:0:0:0:0:0:1", NOW);
  GOOD (t, vec_x_ip6_blob, GF_X509_SERVER, "192.0.2.7", NOW);
  BAD (t, vec_x_ip6_blob, GF_X509_SERVER, "2001:db8::2", NOW, "name does not match");
  BAD (t, vec_x_ip6_blob, GF_X509_SERVER, "2001:db8:1::1", NOW, "name does not match");
  BAD (t, vec_x_ip6_blob, GF_X509_SERVER, "192.0.2.8", NOW, "name does not match");
  BAD (t, vec_x_dnsip_blob, GF_X509_SERVER, "10.1.2.3", NOW, "name does not match");
  /* A wildcard needs a domain behind it: not "*.org", not "*.example", not
     "*" alone.  */
  BAD (t, vec_x_widestar_blob, GF_X509_SERVER, "evil.org", NOW, "name does not match");
  BAD (t, vec_x_widestar_blob, GF_X509_SERVER, "a.example", NOW, "name does not match");
  BAD (t, vec_x_widestar_blob, GF_X509_SERVER, "anything", NOW, "name does not match");
  /* Nor a star inside a label; the names must be used as written. */
  BAD (t, vec_x_widestar_blob, GF_X509_SERVER, "hello.example.org", NOW, "name does not match");
  BAD (t, vec_x_widestar_blob, GF_X509_SERVER, "h*.example.org", NOW, "name does not match");
  /* The common name is not a name.  */
  BAD (t, vec_x_nosan_blob, GF_X509_SERVER, "cn.example.org", NOW, "name does not match");
  GOOD (t, vec_x_nosan_blob, GF_X509_SERVER, NULL, NOW);
  /* A chain that does not lead to the store: missing intermediate, in the
     wrong order, another CA's, none at all, a store with the wrong CA.  */
  BAD (t, vec_x_p256_alone_blob, GF_X509_SERVER, NULL, NOW, "unknown signer");
  BAD (t, vec_x_p256_unsorted_blob, GF_X509_SERVER, NULL, NOW, "unknown signer");
  BAD (t, vec_x_wrongca_blob, GF_X509_SERVER, NULL, NOW, "unknown signer");
  BAD (empty, vec_x_p256_blob, GF_X509_SERVER, NULL, NOW, "unknown signer");
  BAD (wrong, vec_x_p256_blob, GF_X509_SERVER, NULL, NOW, "unknown signer");
  /* Dates: the end certificate before and after, the intermediate gone, the
     CA gone; and the clock that is ours.  */
  BAD (t, vec_x_expired_blob, GF_X509_SERVER, NULL, NOW, "expired");
  BAD (t, vec_x_future_blob, GF_X509_SERVER, NULL, NOW, "not yet valid");
  BAD (t, vec_x_oldinter_blob, GF_X509_SERVER, NULL, NOW, "expired");
  BAD (old, vec_x_oldroot_blob, GF_X509_SERVER, NULL, NOW, "expired");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, NULL, 1500000000, "not yet valid");
  BAD (t, vec_x_p256_blob, GF_X509_SERVER, NULL, 4200000000u, "expired");
  GOOD (t, vec_x_p256_blob, GF_X509_SERVER, NULL, 1600000000);
  /* A CA the web alone is allowed to use, a CA with a key too weak. */
  BAD (t, vec_x_ekuca_blob, GF_X509_SERVER, NULL, NOW, "not for this purpose");
  BAD (t, vec_x_weakca_blob, GF_X509_SERVER, NULL, NOW, "weak algorithm");
  /* Purposes: a client's certificate is not a server's and the other way;
     TLS server authentication and "any" are not SSH.  */
  BAD (t, vec_x_client_blob, GF_X509_SERVER, NULL, NOW, "not for this purpose");
  GOOD (t, vec_x_client_blob, GF_X509_CLIENT, NULL, NOW);
  BAD (t, vec_x_p256_blob, GF_X509_CLIENT, NULL, NOW, "not for this purpose");
  BAD (t, vec_x_tlsonly_blob, GF_X509_SERVER, NULL, NOW, "not for this purpose");
  BAD (t, vec_x_anyeku_blob, GF_X509_SERVER, NULL, NOW, "not for this purpose");
  /* The same "any", listed after an OID too long for a small buffer: the
     list is still read to its end.  */
  BAD (t, vec_x_longany_blob, GF_X509_SERVER, NULL, NOW, "not for this purpose");
  BAD (t, vec_x_longany_blob, GF_X509_CLIENT, NULL, NOW, "not for this purpose");
  /* The end certificate must be allowed to sign; and no SHA-1. */
  BAD (t, vec_x_nodsig_blob, GF_X509_SERVER, NULL, NOW, "key usage lacks digitalSignature");
  /* Made when the generator ran, so tested late in the century. */
  BAD (t, vec_x_sha1_blob, GF_X509_SERVER, NULL, 4000000000u, "weak algorithm");
  /* Revocation: only by a CRL of the store.  */
  GOOD (t, vec_x_revoked_blob, GF_X509_SERVER, NULL, NOW);
  CHECK_EQ (gf_x509_trust_add_crl (t, d, unhex (vec_x_crl_bad, d, sizeof d)), GF_ERR_HOSTKEY);
  GOOD (t, vec_x_revoked_blob, GF_X509_SERVER, NULL, NOW);
  ct = trust_with (roots, 1);
  dn = unhex (vec_x_crl, d, sizeof d);
  CHECK_EQ (gf_x509_trust_add_crl (ct, d, dn), GF_ERR_HOSTKEY);	/* Its signer is the intermediate. */
  gf_x509_trust_free (ct);
  {
    const char *both[] = { vec_x_root, vec_x_inter };

    ct = trust_with (both, 2);
    CHECK_EQ (gf_x509_trust_add_crl (ct, d, dn), GF_OK);
    BAD (ct, vec_x_revoked_blob, GF_X509_SERVER, NULL, NOW, "revoked");
    GOOD (ct, vec_x_p256_blob, GF_X509_SERVER, NULL, NOW);
    /* With the intermediate itself trusted the end certificate alone does. */
    GOOD (ct, vec_x_p256_alone_blob, GF_X509_SERVER, "host.example.org", NOW);
    gf_x509_trust_free (ct);
  }
  /* Arguments. */
  {
    gf_key *k = from_hex (vec_x_p256_blob), *plain = private_key (vec_x_p256_private);
    const char *why = "x";

    CHECK_EQ (gf_x509_verify (NULL, k, GF_X509_SERVER, NULL, NOW, &why), GF_ERR_INVAL);
    CHECK_EQ (gf_x509_verify (t, NULL, GF_X509_SERVER, NULL, NOW, &why), GF_ERR_INVAL);
    CHECK_EQ (gf_x509_verify (t, plain, GF_X509_SERVER, NULL, NOW, &why), GF_ERR_INVAL);
    CHECK_EQ (gf_x509_verify (t, k, 0, NULL, NOW, &why), GF_ERR_INVAL);
    CHECK_EQ (gf_x509_verify (t, k, 3, NULL, NOW, &why), GF_ERR_INVAL);
    CHECK_EQ (gf_x509_verify (t, k, GF_X509_SERVER, NULL, NOW, NULL), GF_OK);
    gf_key_free (k);
    gf_key_free (plain);
    CHECK_EQ (gf_x509_trust_add_ca (t, (const uint8_t *) "junk", 4), GF_ERR_ENCODING);
    CHECK_EQ (gf_x509_trust_add_ca (t, NULL, 4), GF_ERR_INVAL);
    CHECK_EQ (gf_x509_trust_add_crl (t, (const uint8_t *) "junk", 4), GF_ERR_ENCODING);
  }
  gf_x509_trust_free (t);
  gf_x509_trust_free (empty);
  gf_x509_trust_free (wrong);
  gf_x509_trust_free (old);
}

/* Stapled OCSP responses: judged with the chain, by the caller's clock. */
static void
test_ocsp (void)
{
  const char *roots[] = { vec_x_root };
  gf_x509_trust *t = trust_with (roots, 1), *req = trust_with (roots, 1);
  static uint8_t r1[4096], r2[4096];
  gf_key *k, *priv;

  gf_x509_trust_require_ocsp (req, 1);

  /* Good ones: signed by the issuer by key hash or by name, or by a responder
     it certified; with no nextUpdate and recent; about the intermediate too. */
  GOOD (t, vec_x_ocsp_good_blob, GF_X509_SERVER, "host.example.org", NOW);
  GOOD (t, vec_x_ocsp_name_id_blob, GF_X509_SERVER, NULL, NOW);
  GOOD (t, vec_x_ocsp_deleg_blob, GF_X509_SERVER, NULL, NOW);
  GOOD (t, vec_x_ocsp_nonext_ok_blob, GF_X509_SERVER, NULL, NOW);
  GOOD (t, vec_x_ocsp_good_inter_blob, GF_X509_SERVER, NULL, NOW);
  /* One about something else is not about this chain.  */
  GOOD (t, vec_x_ocsp_other_cert_blob, GF_X509_SERVER, NULL, NOW);
  /* What they say.  */
  BAD (t, vec_x_ocsp_revoked_blob, GF_X509_SERVER, NULL, NOW, "revoked");
  BAD (t, vec_x_ocsp_inter_revoked_blob, GF_X509_SERVER, NULL, NOW, "revoked");
  BAD (t, vec_x_ocsp_revoked_and_good_blob, GF_X509_SERVER, NULL, NOW, "revoked");
  BAD (t, vec_x_ocsp_unknown_blob, GF_X509_SERVER, NULL, NOW, "OCSP status unknown");
  /* Freshness, by our clock: past nextUpdate, before thisUpdate, and with no
     nextUpdate a week from thisUpdate (not a second more).  */
  BAD (t, vec_x_ocsp_stale_blob, GF_X509_SERVER, NULL, NOW, "stale OCSP response");
  BAD (t, vec_x_ocsp_future_blob, GF_X509_SERVER, NULL, NOW, "stale OCSP response");
  BAD (t, vec_x_ocsp_nonext_old_blob, GF_X509_SERVER, NULL, NOW, "stale OCSP response");
  GOOD (t, vec_x_ocsp_nonext_ok_blob, GF_X509_SERVER, NULL, 1700438399);
  BAD (t, vec_x_ocsp_nonext_ok_blob, GF_X509_SERVER, NULL, 1700438400, "stale OCSP response");
  GOOD (t, vec_x_ocsp_good_blob, GF_X509_SERVER, NULL, 4000000000u);
  GOOD (t, vec_x_ocsp_edge_blob, GF_X509_SERVER, NULL, 1700524799);
  BAD (t, vec_x_ocsp_edge_blob, GF_X509_SERVER, NULL, 1700524800, "stale OCSP response");
  /* The responder is the one the response names: an unrelated expired
     certificate in the response does no harm, and an expired signer is not
     made good by a valid certificate beside it.  */
  GOOD (t, vec_x_ocsp_two_valid_signs_blob, GF_X509_SERVER, NULL, NOW);
  GOOD (t, vec_x_ocsp_two_valid_signs_name_blob, GF_X509_SERVER, NULL, NOW);
  BAD (t, vec_x_ocsp_two_expired_signs_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_x_ocsp_two_expired_signs_name_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  /* Responses that cannot be relied on: not signed by the issuer, signed by
     a responder that is not allowed or out of date, damaged, not
     successful, not even OCSP, or a good one with a bad one behind it.  */
  BAD (t, vec_x_ocsp_badsig_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_x_ocsp_untrusted_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_x_ocsp_deleg_noeku_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_x_ocsp_deleg_expired_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_x_ocsp_trylater_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_x_ocsp_junk_after_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_x_p256_ocsp_blob, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  /* By default nothing need be stapled; when required, a good response for the
     end certificate must be.  */
  GOOD (t, vec_x_p256_blob, GF_X509_SERVER, NULL, NOW);
  BAD (req, vec_x_p256_blob, GF_X509_SERVER, NULL, NOW, "no OCSP response");
  BAD (req, vec_x_ocsp_other_cert_blob, GF_X509_SERVER, NULL, NOW, "no OCSP response");
  GOOD (t, vec_x_ocsp_inter_only_blob, GF_X509_SERVER, NULL, NOW);
  BAD (req, vec_x_ocsp_inter_only_blob, GF_X509_SERVER, NULL, NOW, "no OCSP response");
  GOOD (req, vec_x_ocsp_good_blob, GF_X509_SERVER, NULL, NOW);
  GOOD (req, vec_x_ocsp_deleg_blob, GF_X509_SERVER, NULL, NOW);
  BAD (req, vec_x_ocsp_revoked_blob, GF_X509_SERVER, NULL, NOW, "revoked");
  /* The same for a user.  */
  BAD (req, vec_x_client_blob, GF_X509_CLIENT, NULL, NOW, "no OCSP response");

  /* A server staples what it has (gf_key_with_x509_ocsp), and a client sees
     it.  */
  k = from_hex (vec_x_p256_blob);
  priv = private_key (vec_x_p256_private);
  {
    const uint8_t *cd[2], *od[9];
    size_t cl[2], ol[9], i;
    gf_key *signer = NULL, *back = NULL, *s2 = NULL;
    const uint8_t *g, *rd;
    size_t gl, rl;

    for (i = 0; i < 2; i++)
      CHECK_EQ (gf_x509_chain_cert (k, i, &cd[i], &cl[i]), GF_OK);
    ol[0] = unhex (vec_x_ocsp_good_resp, r1, sizeof r1);
    od[0] = r1;
    ol[1] = unhex (vec_x_ocsp_revoked_resp, r2, sizeof r2);
    od[1] = r2;
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, od, ol, 1, &signer), GF_OK);
    CHECK_EQ (gf_x509_ocsp_count (signer), 1);
    CHECK_EQ (gf_x509_ocsp_response (signer, 0, &rd, &rl), GF_OK);
    CHECK (rl == ol[0] && memcmp (rd, r1, rl) == 0);
    CHECK (gf_x509_ocsp_response (signer, 1, &rd, &rl) != GF_OK);
    /* It goes out in the blob, and back in.  */
    g = gf_key_blob (signer, &gl);
    CHECK_EQ (gf_key_from_blob (&back, g, gl), GF_OK);
    CHECK_EQ (gf_x509_ocsp_count (back), 1);
    CHECK_EQ (gf_x509_verify (t, back, GF_X509_SERVER, "host.example.org", NOW, NULL),
              GF_OK);
    CHECK_EQ (gf_x509_verify (req, back, GF_X509_SERVER, NULL, NOW, NULL), GF_OK);
    /* One that says revoked, attached, is seen too.  */
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, od + 1, ol + 1, 1, &s2), GF_OK);
    CHECK_EQ (gf_x509_verify (t, s2, GF_X509_SERVER, NULL, NOW, NULL), GF_ERR_HOSTKEY);
    gf_key_free (s2);
    /* Limits and arguments.  */
    s2 = NULL;
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, od, ol, 0, &s2), GF_OK);
    CHECK_EQ (gf_x509_ocsp_count (s2), 0);
    gf_key_free (s2);
    s2 = NULL;
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, NULL, ol, 1, &s2), GF_ERR_INVAL);
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, od, NULL, 1, &s2), GF_ERR_INVAL);
    for (i = 2; i < 9; i++)
      {
        od[i] = r1;
        ol[i] = unhex (vec_x_ocsp_good_resp, r1, sizeof r1);
      }
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, od, ol, 8, &s2), GF_OK);
    gf_key_free (s2);
    s2 = NULL;
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, od, ol, 9, &s2), GF_ERR_INVAL);
    ol[1] = 0;
    CHECK_EQ (gf_key_with_x509_ocsp (priv, cd, cl, 2, od, ol, 2, &s2), GF_ERR_INVAL);
    CHECK (s2 == NULL);
    CHECK_EQ (gf_x509_ocsp_count (k), 0);
    CHECK_EQ (gf_x509_ocsp_count (priv), 0);
    CHECK (gf_x509_ocsp_response (k, 0, &rd, &rl) != GF_OK);
    gf_key_free (signer);
    gf_key_free (back);
  }
  gf_key_free (k);
  gf_key_free (priv);
  gf_x509_trust_free (t);
  gf_x509_trust_free (req);
}

static void
test_names (void)
{
  gf_key *c = from_hex (vec_x_client_blob), *s = from_hex (vec_x_p256_blob);
  char buf[256];
  size_t pos;
  int type;

  CHECK_EQ (gf_x509_subject (c, buf, sizeof buf), GF_OK);
  CHECK (strcmp (buf, "CN=alice") == 0);
  CHECK_EQ (gf_x509_subject (c, buf, 3), GF_ERR_BUFSIZE);
  CHECK_EQ (gf_x509_subject (c, buf, 9), GF_OK);
  CHECK_EQ (gf_x509_subject (c, buf, 8), GF_ERR_BUFSIZE);
  pos = 0;
  CHECK (gf_x509_san (c, &pos, &type, buf, sizeof buf) && type == GF_X509_SAN_EMAIL
         && strcmp (buf, "alice@example.org") == 0);
  CHECK (!gf_x509_san (c, &pos, &type, buf, sizeof buf));
  pos = 0;
  CHECK (gf_x509_san (s, &pos, &type, buf, sizeof buf) && type == GF_X509_SAN_DNS
         && strcmp (buf, "host.example.org") == 0);
  CHECK (gf_x509_san (s, &pos, &type, buf, sizeof buf) && type == GF_X509_SAN_DNS
         && strcmp (buf, "*.wild.example.org") == 0);
  CHECK (gf_x509_san (s, &pos, &type, buf, sizeof buf) && type == GF_X509_SAN_IP
         && strcmp (buf, "192.0.2.7") == 0);
  CHECK (!gf_x509_san (s, &pos, &type, buf, sizeof buf));
  {
    gf_key *plain = private_key (vec_x_p256_private);

    buf[0] = 'x';
    CHECK (gf_x509_subject (plain, buf, sizeof buf) != GF_OK);
    CHECK_EQ (buf[0], '\0');
    pos = 0;
    CHECK (!gf_x509_san (plain, &pos, &type, buf, sizeof buf));
    gf_key_free (plain);
  }
  gf_key_free (c);
  gf_key_free (s);
}

/* Refused, whatever the backend's words for why.  */
#define REFUSED(t, blob) \
  do { \
    const char *why_ = NULL; \
    int rc_ = check (t, blob, GF_X509_SERVER, NULL, NOW, &why_); \
    if (rc_ != GF_ERR_HOSTKEY) \
      fprintf (stderr, "%s:%d: %s: expected refusal, got %d\n", __FILE__, \
               __LINE__, #blob, rc_); \
    CHECK_EQ (rc_, GF_ERR_HOSTKEY); \
  } while (0)

/* Where libraries are known to differ (gen-x509-strict-vectors.py).  */
static void
test_backends_agree (void)
{
  const char *root[] = { vec_xs_root };
  const char *rsa[] = { vec_xs_rsa_root };
  const char *pathlen[] = { vec_xs_root_pathlen0 };
  const char *tls[] = { vec_xs_root_tls_only };
  const char *both[] = { vec_xs_old_root, vec_xs_root };
  const char *own[] = { vec_xs_own };
  gf_x509_trust *t = trust_with (root, 1), *rt = trust_with (rsa, 1);
  gf_x509_trust *pt = trust_with (pathlen, 1), *tt = trust_with (tls, 1);
  gf_x509_trust *bt = trust_with (both, 2), *ot = trust_with (own, 1);
  static uint8_t d[BLOBMAX];
  gf_key *k = NULL;
  char text[256];

  GOOD (t, vec_xs_plain, GF_X509_SERVER, NULL, NOW);
  GOOD (rt, vec_xs_pss, GF_X509_SERVER, NULL, NOW);
  REFUSED (rt, vec_xs_pss_sha1);
  REFUSED (rt, vec_xs_pss_salt0);
  REFUSED (t, vec_xs_k1);
  REFUSED (pt, vec_xs_plain);
  REFUSED (t, vec_xs_policy_constraints);
  REFUSED (t, vec_xs_name_excluded);
  REFUSED (t, vec_xs_ocsp_crit);
  GOOD (tt, vec_xs_plain, GF_X509_SERVER, NULL, NOW);
  GOOD (bt, vec_xs_plain, GF_X509_SERVER, NULL, NOW);
  GOOD (ot, vec_xs_own_blob, GF_X509_SERVER, NULL, NOW);

  CHECK_EQ (gf_key_from_blob (&k, d, unhex (vec_xs_subject, d, sizeof d)),
            GF_OK);
  CHECK_EQ (gf_x509_subject (k, text, sizeof text), GF_OK);
  CHECK (strcmp (text, "EMAIL=e@x,surName=S,givenName=G,"
                       "telephoneNumber=#0c0131,description=d,O=a\\, b") == 0);
  gf_key_free (k);
  gf_x509_trust_free (t);
  gf_x509_trust_free (rt);
  gf_x509_trust_free (pt);
  gf_x509_trust_free (tt);
  gf_x509_trust_free (bt);
  gf_x509_trust_free (ot);
}

/* What a revocation list says stays said, whatever its dates: the library
   reads no clock, and dropping an old list would unrevoke what it names.  */
static void
test_crl_dates (void)
{
  const char *cas[] = { vec_xs_root, vec_xs_inter };
  const char *lists[] = { vec_xs_crl_expired, vec_xs_crl_future };
  static uint8_t d[BLOBMAX];
  gf_x509_trust *t;
  size_t i;

  for (i = 0; i < 2; i++)
    {
      t = trust_with (cas, 2);
      GOOD (t, vec_xs_plain, GF_X509_SERVER, NULL, NOW);
      CHECK_EQ (gf_x509_trust_add_crl (t, d, unhex (lists[i], d, sizeof d)),
                GF_OK);
      BAD (t, vec_xs_plain, GF_X509_SERVER, NULL, NOW, "revoked");
      gf_x509_trust_free (t);
    }
  /* Its signature is still checked.  */
  t = trust_with (cas, 2);
  CHECK_EQ (gf_x509_trust_add_crl (t, d, unhex (vec_xs_crl_expired_forged, d,
                                                sizeof d)), GF_ERR_HOSTKEY);
  GOOD (t, vec_xs_plain, GF_X509_SERVER, NULL, NOW);
  gf_x509_trust_free (t);
}

/* Name constraints on the anchor, and which of two certificates of a CA may
   answer for the chain's being in date.  */
static void
test_anchor_constraints (void)
{
  const char *permits[] = { vec_xs_root_permits };
  const char *excludes[] = { vec_xs_root_excludes };
  const char *renewed[] = { vec_xs_root_expired, vec_xs_root };
  const char *stale[][2] = {
    { vec_xs_root_expired, vec_xs_root_excludes },
    { vec_xs_root_excludes, vec_xs_root_expired }
  };
  gf_x509_trust *t;
  size_t i;

  t = trust_with (permits, 1);
  GOOD (t, vec_xs_plain, GF_X509_SERVER, NULL, NOW);
  GOOD (t, vec_xs_with_root_permits, GF_X509_SERVER, NULL, NOW);
  gf_x509_trust_free (t);
  t = trust_with (excludes, 1);
  REFUSED (t, vec_xs_plain);
  gf_x509_trust_free (t);
  t = trust_with (renewed + 1, 1);
  GOOD (t, vec_xs_inter_twice, GF_X509_SERVER, NULL, NOW);
  gf_x509_trust_free (t);
  /* A CA renewed: the certificate that is in date answers.  */
  t = trust_with (renewed, 2);
  GOOD (t, vec_xs_plain, GF_X509_SERVER, NULL, NOW);
  gf_x509_trust_free (t);
  /* But not one whose constraints forbid the chain.  */
  for (i = 0; i < 2; i++)
    {
      t = trust_with (stale[i], 2);
      REFUSED (t, vec_xs_plain);
      gf_x509_trust_free (t);
    }
}

/* A responder the CA delegated to is held to the key sizes of the chain.  */
static void
test_weak_responder (void)
{
  const char *root[] = { vec_xs_root };
  gf_x509_trust *t = trust_with (root, 1);

  GOOD (t, vec_xs_ocsp_rsa2048, GF_X509_SERVER, NULL, NOW);
  GOOD (t, vec_xs_ocsp_rsa2048_name, GF_X509_SERVER, NULL, NOW);
  BAD (t, vec_xs_ocsp_rsa1024, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_xs_ocsp_rsa1024_name, GF_X509_SERVER, NULL, NOW,
       "bad OCSP response");
  BAD (t, vec_xs_ocsp_p192, GF_X509_SERVER, NULL, NOW, "bad OCSP response");
  BAD (t, vec_xs_ocsp_p192_name, GF_X509_SERVER, NULL, NOW,
       "bad OCSP response");
  gf_x509_trust_free (t);
}

/* No control character of a subject comes out as itself.  */
static void
test_subject_controls (void)
{
  const char *want = "CN=a\\0ab\\1b[2J\\7f\\c2\\9b\xc3\xa9";
  uint8_t d[BLOBMAX];
  char text[256];
  gf_key *k = NULL;

  CHECK_EQ (gf_key_from_blob (&k, d, unhex (vec_xs_subject_controls, d,
                                            sizeof d)), GF_OK);
  CHECK_EQ (gf_x509_subject (k, text, sizeof text), GF_OK);
  if (strcmp (text, want) != 0)
    {
      size_t i;

      fprintf (stderr, "subject bytes:");
      for (i = 0; text[i]; i++)
        fprintf (stderr, " %02x", (unsigned char) text[i]);
      fprintf (stderr, "\n");
    }
  CHECK (strcmp (text, want) == 0);
  CHECK_EQ (gf_x509_subject (k, text, strlen (want) + 1), GF_OK);
  /* Too small, with or without the escapes: nothing is left behind.  */
  CHECK_EQ (gf_x509_subject (k, text, strlen (want)), GF_ERR_BUFSIZE);
  CHECK_EQ (text[0], '\0');
  CHECK_EQ (gf_x509_subject (k, text, 20), GF_ERR_BUFSIZE);
  CHECK_EQ (text[0], '\0');
  gf_key_free (k);
}

/* A name with a control character, or that is not UTF-8, is skipped; the
   names after it are still given.  */
static void
test_san_controls (void)
{
  const char *want = "1:ok.example.org|5:\xc3\xa9@x|4:192.0.2.10|"
    "1:last.example.org|";
  uint8_t d[BLOBMAX];
  char name[256], got[1024] = "";
  gf_key *k = NULL;
  size_t pos = 0, n = 0;
  int type;

  CHECK_EQ (gf_key_from_blob (&k, d, unhex (vec_xs_san_controls, d,
                                            sizeof d)), GF_OK);
  while (n < sizeof got - 1
         && gf_x509_san (k, &pos, &type, name, sizeof name))
    n += (size_t) snprintf (got + n, sizeof got - n, "%d:%s|", type, name);
  if (strcmp (got, want) != 0)
    {
      size_t i;

      fprintf (stderr, "names: ");
      for (i = 0; got[i]; i++)
        if ((unsigned char) got[i] >= 0x20 && (unsigned char) got[i] < 0x7f)
          fputc (got[i], stderr);
        else
          fprintf (stderr, "<%02x>", (unsigned char) got[i]);
      fprintf (stderr, "\n");
    }
  CHECK (strcmp (got, want) == 0);
  gf_key_free (k);
}

/* An end certificate's RSA key may be as large as a plain one.  */
static void
test_large_rsa (void)
{
  static const struct
  {
    const uint8_t *blob;
    size_t len;
  } v[] = {
    { vec_xs_rsa8192, sizeof vec_xs_rsa8192 },
    { vec_xs_rsa16384, sizeof vec_xs_rsa16384 }
  };
  const char *root[] = { vec_xs_root };
  gf_x509_trust *t = trust_with (root, 1);
  static uint8_t inter[4096], sig[GF_SIG_MAX];
  const uint8_t *cd[2] = { vec_xs_rsa8192_cert, inter };
  size_t cl[2], n = 0, i;
  gf_key *k = NULL, *priv = NULL, *signer = NULL, *over = NULL;

  for (i = 0; i < sizeof v / sizeof v[0]; i++)
    {
      const char *why = NULL;

      CHECK_EQ (gf_key_from_blob (&k, v[i].blob, v[i].len), GF_OK);
      if (k != NULL)
        CHECK_EQ (gf_x509_verify (t, k, GF_X509_SERVER, NULL, NOW, &why),
                  GF_OK);
      gf_key_free (k);
      k = NULL;
    }
  CHECK (gf_key_from_blob (&over, vec_xs_rsa16392, sizeof vec_xs_rsa16392)
         != GF_OK);
  gf_x509_trust_free (t);

  cl[0] = sizeof vec_xs_rsa8192_cert;
  cl[1] = unhex (vec_xs_inter, inter, sizeof inter);
  CHECK_EQ (gf_key_from_openssh_private
              (&priv, (const char *) vec_xs_rsa8192_private,
               sizeof vec_xs_rsa8192_private), GF_OK);
  if (priv != NULL)
    CHECK_EQ (gf_key_with_x509 (priv, cd, cl, 2, &signer), GF_OK);
  CHECK_EQ (gf_key_from_blob (&k, vec_xs_rsa8192, sizeof vec_xs_rsa8192),
            GF_OK);
  if (signer != NULL && k != NULL)
    {
      CHECK_EQ (gf_key_sign (signer, GF_SIG_X509_RSA2048_SHA256, msg, msglen,
                             sig, sizeof sig, &n), GF_OK);
      CHECK_EQ (gf_key_verify (k, GF_SIG_X509_RSA2048_SHA256, msg, msglen,
                               sig, n), GF_OK);
    }
  gf_key_free (signer);
  gf_key_free (priv);
  gf_key_free (k);
}

int
main (void)
{
  gf_crypto_start (GF_CRYPTO_DEFAULT);
  test_parse ();
  test_blob_shapes ();
  test_sign_verify ();
  test_with_x509_errors ();
  test_verify ();
  test_ocsp ();
  test_names ();
  test_backends_agree ();
  test_crl_dates ();
  test_anchor_constraints ();
  test_weak_responder ();
  test_subject_controls ();
  test_san_controls ();
  test_large_rsa ();
  TST_DONE ();
}

#endif /* HAVE_X509 */
