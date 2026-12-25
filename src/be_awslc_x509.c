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

/* The X.509 backend on AWS-LC.  See backend.h.

   AWS-LC builds and checks the path.  Done here, because it does not do
   them or does not do them as x509.h promises: the order of the chain, the
   strength of keys and signatures, the extended key usage of every
   certificate, revocation by CRL (AWS-LC, told to check CRLs, refuses a
   chain it has none for), and who may sign an OCSP response.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>
#include <string.h>

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/obj.h>
#include <openssl/ocsp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <foxtrot/x509.h>

#include "backend.h"

#define OID_UPN "1.3.6.1.4.1.311.20.2.3"
#define MIN_RSA_BITS 2048

/* A gfb_cert is AWS-LC's certificate under another name.  Its accessors take
   no const, though the ones used here change nothing that matters.  */
#define CRT(c) ((X509 *) (uintptr_t) (c))
#define CERT(c) ((gfb_cert *) (uintptr_t) (c))

/* ------------------------------------------------------------------ */
/* Certificates                                                       */
/* ------------------------------------------------------------------ */

/* The certificate that is exactly the LEN bytes of DER, or NULL.  */
static X509 *
cert_from_der (const uint8_t *der, size_t len)
{
  const uint8_t *p = der;
  X509 *x = d2i_X509 (NULL, &p, (long) len);

  if (x != NULL && p != der + len)
    {
      X509_free (x);
      x = NULL;
    }
  ERR_clear_error ();
  return x;
}

int
gfb_cert_new (gfb_cert **out, const uint8_t *der, size_t len)
{
  X509 *x = cert_from_der (der, len);

  if (x == NULL)
    return GF_ERR_ENCODING;
  *out = CERT (x);
  return GF_OK;
}

void
gfb_cert_free (gfb_cert *c)
{
  X509_free (CRT (c));
}

/* "99991231235959Z", which RFC 5280 gives a certificate that does not
   expire.  */
#define NO_WELL_DEFINED_EXPIRATION INT64_C (253402300799)

int
gfb_cert_dates (const gfb_cert *c, int64_t *not_before, int64_t *not_after)
{
  if (!ASN1_TIME_to_posix (X509_get0_notBefore (CRT (c)), not_before)
      || !ASN1_TIME_to_posix (X509_get0_notAfter (CRT (c)), not_after))
    {
      ERR_clear_error ();
      return GF_ERR_ENCODING;
    }
  if (*not_after == NO_WELL_DEFINED_EXPIRATION)
    *not_after = GFB_NO_EXPIRY;
  return GF_OK;
}

static int
put_bn (const BIGNUM *bn, uint8_t *buf, size_t cap, size_t *len)
{
  if (BN_num_bytes (bn) > cap)
    return GF_ERR_ENCODING;
  *len = BN_bn2bin (bn, buf);
  return GF_OK;
}

int
gfb_cert_public (const gfb_cert *c, enum gf_keytype *type,
                 struct gfb_parts *parts, uint8_t *buf, size_t cap)
{
  EVP_PKEY *k = X509_get_pubkey (CRT (c));
  int rc = GF_ERR_UNSUPPORTED;

  memset (parts, 0, sizeof *parts);
  if (k == NULL)
    goto done;
  if (EVP_PKEY_id (k) == EVP_PKEY_RSA)
    {
      const BIGNUM *n = NULL, *e = NULL;
      size_t nlen = 0, elen = 0;

      RSA_get0_key (EVP_PKEY_get0_RSA (k), &n, &e, NULL);
      if (n == NULL || e == NULL)
        goto done;
      rc = put_bn (n, buf, cap, &nlen);
      if (rc == GF_OK)
        rc = put_bn (e, buf + nlen, cap - nlen, &elen);
      if (rc != GF_OK)
        goto done;
      *type = GF_KEY_RSA;
      parts->n.data = buf;
      parts->n.len = nlen;
      parts->e.data = buf + nlen;
      parts->e.len = elen;
    }
  else if (EVP_PKEY_id (k) == EVP_PKEY_EC)
    {
      const EC_KEY *ec = EVP_PKEY_get0_EC_KEY (k);
      const EC_GROUP *group = EC_KEY_get0_group (ec);
      int curve = EC_GROUP_get_curve_name (group);
      size_t want, n;

      if (curve != NID_X9_62_prime256v1 && curve != NID_secp384r1)
        goto done;
      want = curve == NID_X9_62_prime256v1 ? 65 : 97;
      n = EC_POINT_point2oct (group, EC_KEY_get0_public_key (ec),
                              POINT_CONVERSION_UNCOMPRESSED, buf, cap, NULL);
      if (n != want)
        {
          rc = GF_ERR_ENCODING;
          goto done;
        }
      *type = curve == NID_X9_62_prime256v1 ? GF_KEY_ECDSA_P256
        : GF_KEY_ECDSA_P384;
      parts->point.data = buf;
      parts->point.len = n;
      rc = GF_OK;
    }
done:
  EVP_PKEY_free (k);
  ERR_clear_error ();
  return rc;
}

/* The names attribute types are written by, the ones the GnuTLS backend
   uses, so that a subject reads the same from either.  Any other type is
   written as its OID, with its value in hex.  */
static const struct
{
  const char *oid, *name;
} attributes[] = {
  {"2.5.4.3", "CN"},
  {"2.5.4.6", "C"},
  {"2.5.4.7", "L"},
  {"2.5.4.8", "ST"},
  {"2.5.4.9", "street"},
  {"2.5.4.10", "O"},
  {"2.5.4.11", "OU"},
  {"0.9.2342.19200300.100.1.1", "UID"},
  {"0.9.2342.19200300.100.1.25", "DC"},
  {"1.2.840.113549.1.9.1", "EMAIL"},
  {"2.5.4.4", "surName"},
  {"2.5.4.5", "serialNumber"},
  {"2.5.4.12", "title"},
  {"2.5.4.13", "description"},
  {"2.5.4.15", "businessCategory"},
  {"2.5.4.17", "postalCode"},
  {"2.5.4.20", "telephoneNumber"},	/* Its value in hex.  */
  {"2.5.4.41", "name"},
  {"2.5.4.42", "givenName"},
  {"2.5.4.43", "initials"},
  {"2.5.4.44", "generationQualifier"},
  {"2.5.4.46", "dnQualifier"},
  {"2.5.4.65", "pseudonym"},
  {"1.3.6.1.4.1.311.60.2.1.1", "jurisdictionOfIncorporationLocalityName"},
  {"1.3.6.1.4.1.311.60.2.1.2",
   "jurisdictionOfIncorporationStateOrProvinceName"},
  {"1.3.6.1.4.1.311.60.2.1.3", "jurisdictionOfIncorporationCountryName"}
};

/* A string being built, which remembers that it did not fit.  */
struct text
{
  char *at;
  size_t len, cap;
  int full;
};

static void
put_text (struct text *t, const char *s, size_t n)
{
  if (t->full || n >= t->cap - t->len)
    {
      t->full = 1;
      return;
    }
  memcpy (t->at + t->len, s, n);
  t->len += n;
}

static void
put_hex (struct text *t, uint8_t c)
{
  static const char digits[] = "0123456789abcdef";
  char two[2];

  two[0] = digits[c >> 4];
  two[1] = digits[c & 15];
  put_text (t, two, 2);
}

/* The value S as "#" and the hex of its DER (RFC 4514, 2.4).  */
static int
put_der (struct text *t, const ASN1_STRING *s)
{
  ASN1_TYPE any;
  uint8_t *der = NULL;
  int i, len;

  any.type = ASN1_STRING_type (s);
  any.value.asn1_string = (ASN1_STRING *) (uintptr_t) s;
  len = i2d_ASN1_TYPE (&any, &der);
  if (len <= 0)
    return 0;
  put_text (t, "#", 1);
  for (i = 0; i < len; i++)
    put_hex (t, der[i]);
  OPENSSL_free (der);
  return 1;
}

/* The LEN bytes of UTF-8 at V, escaped (RFC 4514, 2.4).  Control characters
   are escaped too, so that none reaches a log or a terminal.  */
static void
put_value (struct text *t, const uint8_t *v, size_t len)
{
  size_t i;

  for (i = 0; i < len; i++)
    {
      char c = (char) v[i];

      if (v[i] < 0x20 || v[i] == 0x7f)
        {
          put_text (t, "\\", 1);
          put_hex (t, v[i]);
          continue;
        }
      if (strchr (",+\"\\<>;", c) != NULL
          || (i == 0 && (c == '#' || c == ' '))
          || (i + 1 == len && c == ' '))
        put_text (t, "\\", 1);
      put_text (t, &c, 1);
    }
}

static int
put_attribute (struct text *t, const X509_NAME_ENTRY *e)
{
  const ASN1_STRING *value = X509_NAME_ENTRY_get_data (e);
  const char *name = NULL;
  uint8_t *utf8 = NULL;
  char oid[128];
  size_t i;
  int n, ok = 1;

  n = OBJ_obj2txt (oid, sizeof oid, X509_NAME_ENTRY_get_object (e), 1);
  if (n <= 0 || (size_t) n >= sizeof oid)
    return 0;
  for (i = 0; i < sizeof attributes / sizeof attributes[0]; i++)
    if (strcmp (oid, attributes[i].oid) == 0)
      name = attributes[i].name;
  put_text (t, name != NULL ? name : oid,
            strlen (name != NULL ? name : oid));
  put_text (t, "=", 1);
  n = name != NULL && strcmp (oid, "2.5.4.20") != 0
    ? ASN1_STRING_to_UTF8 (&utf8, value) : -1;
  /* A NUL would cut the name short where it is read.  */
  if (n < 0 || memchr (utf8, 0, (size_t) n) != NULL)
    ok = put_der (t, value);
  else
    put_value (t, utf8, (size_t) n);
  OPENSSL_free (utf8);
  return ok;
}

/* RFC 4514: the relative names last first, joined by commas, and the parts
   of one by plus signs.  */
int
gfb_cert_subject (const gfb_cert *c, char *out, size_t cap)
{
  X509_NAME *name = X509_get_subject_name (CRT (c));
  int i, count = X509_NAME_entry_count (name), end, start, ok = 1;
  struct text t = { out, 0, cap, 0 };

  if (count <= 0)
    return GF_ERR_ENCODING;
  for (end = count; ok && end > 0; end = start)
    {
      int rdn = X509_NAME_ENTRY_set (X509_NAME_get_entry (name, end - 1));

      for (start = end - 1;
           start > 0
           && X509_NAME_ENTRY_set (X509_NAME_get_entry (name, start - 1)) == rdn;
           start--)
        ;
      if (end != count)
        put_text (&t, ",", 1);
      for (i = start; ok && i < end; i++)
        {
          if (i != start)
            put_text (&t, "+", 1);
          ok = put_attribute (&t, X509_NAME_get_entry (name, i));
        }
    }
  ERR_clear_error ();
  if (!ok)
    return GF_ERR_ENCODING;
  if (t.full)
    return GF_ERR_BUFSIZE;
  out[t.len] = '\0';
  return GF_OK;
}

static int
is_upn (const ASN1_OBJECT *type)
{
  char oid[64];

  return OBJ_obj2txt (oid, sizeof oid, type, 1) > 0 && strcmp (oid, OID_UPN) == 0;
}

enum gfb_next
gfb_cert_san (const gfb_cert *c, unsigned idx, int *kind, char *buf,
              size_t cap, size_t *len)
{
  GENERAL_NAMES *names = X509_get_ext_d2i (CRT (c), NID_subject_alt_name,
                                           NULL, NULL);
  const ASN1_STRING *s = NULL;
  enum gfb_next r = GFB_NEXT_END;
  const GENERAL_NAME *g;

  *kind = 0;
  *len = 0;
  if (names == NULL || idx >= sk_GENERAL_NAME_num (names))
    goto done;
  g = sk_GENERAL_NAME_value (names, idx);
  switch (g->type)
    {
    case GEN_DNS:
      *kind = GF_X509_SAN_DNS;
      s = g->d.dNSName;
      break;
    case GEN_EMAIL:
      *kind = GF_X509_SAN_EMAIL;
      s = g->d.rfc822Name;
      break;
    case GEN_URI:
      *kind = GF_X509_SAN_URI;
      s = g->d.uniformResourceIdentifier;
      break;
    case GEN_IPADD:
      *kind = GF_X509_SAN_IP;
      s = g->d.iPAddress;
      break;
    case GEN_OTHERNAME:
      if (is_upn (g->d.otherName->type_id)
          && g->d.otherName->value->type == V_ASN1_UTF8STRING)
        {
          *kind = GF_X509_SAN_UPN;
          s = g->d.otherName->value->value.utf8string;
        }
      break;
    default:
      break;
    }
  r = GFB_NEXT_OK;
  if (s != NULL)
    {
      size_t n = (size_t) ASN1_STRING_length (s);

      if (n > cap)
        r = GFB_NEXT_TOO_LONG;
      else
        {
          if (n > 0)
            memcpy (buf, ASN1_STRING_get0_data (s), n);
          *len = n;
        }
    }
done:
  GENERAL_NAMES_free (names);
  ERR_clear_error ();
  return r;
}

enum gfb_next
gfb_cert_purpose (const gfb_cert *c, unsigned idx, char *oid, size_t cap)
{
  EXTENDED_KEY_USAGE *eku = X509_get_ext_d2i (CRT (c), NID_ext_key_usage,
                                              NULL, NULL);
  enum gfb_next r = GFB_NEXT_END;

  if (eku != NULL && idx < sk_ASN1_OBJECT_num (eku))
    {
      int n = OBJ_obj2txt (oid, (int) cap, sk_ASN1_OBJECT_value (eku, idx), 1);

      r = n > 0 && (size_t) n < cap ? GFB_NEXT_OK : GFB_NEXT_TOO_LONG;
    }
  EXTENDED_KEY_USAGE_free (eku);
  ERR_clear_error ();
  return r;
}

/* Whether the key usage of X, if it has one, has bit BIT.  One that cannot
   be read allows nothing.  */
static int
usage_allows (X509 *x, int bit)
{
  int crit = -1;
  ASN1_BIT_STRING *ku = X509_get_ext_d2i (x, NID_key_usage, &crit, NULL);
  int ok = ku != NULL ? ASN1_BIT_STRING_get_bit (ku, bit) : crit == -1;

  ASN1_BIT_STRING_free (ku);
  ERR_clear_error ();
  return ok;
}

int
gfb_cert_may_sign (const gfb_cert *c)
{
  return usage_allows (CRT (c), 0);	/* digitalSignature.  */
}

/* ------------------------------------------------------------------ */
/* Strength and issuance                                              */
/* ------------------------------------------------------------------ */

/* One AlgorithmIdentifier of a hash, from IN; its NID, or NID_undef.  */
static int
hash_of (CBS *in)
{
  CBS alg, oid;

  if (!CBS_get_asn1 (in, &alg, CBS_ASN1_SEQUENCE)
      || !CBS_get_asn1 (&alg, &oid, CBS_ASN1_OBJECT))
    return NID_undef;
  return OBJ_cbs2nid (&oid);
}

/* Whether the parameters of an RSASSA-PSS signature are the sound ones:
   SHA-256 or better, MGF1 with the same hash, and a salt of its length.  */
static int
sound_pss (const uint8_t *der, size_t len)
{
  CBS in, seq, tag, mgf, oid;
  uint64_t salt = 0;
  int md;

  CBS_init (&in, der, len);
  if (!CBS_get_asn1 (&in, &seq, CBS_ASN1_SEQUENCE)
      || !CBS_get_asn1 (&seq, &tag, CBS_ASN1_CONSTRUCTED
                        | CBS_ASN1_CONTEXT_SPECIFIC | 0))
    return 0;
  md = hash_of (&tag);
  if ((md != NID_sha256 && md != NID_sha384 && md != NID_sha512)
      || !CBS_get_asn1 (&seq, &tag, CBS_ASN1_CONSTRUCTED
                        | CBS_ASN1_CONTEXT_SPECIFIC | 1)
      || !CBS_get_asn1 (&tag, &mgf, CBS_ASN1_SEQUENCE)
      || !CBS_get_asn1 (&mgf, &oid, CBS_ASN1_OBJECT)
      || OBJ_cbs2nid (&oid) != NID_mgf1
      || hash_of (&mgf) != md
      || !CBS_get_asn1 (&seq, &tag, CBS_ASN1_CONSTRUCTED
                        | CBS_ASN1_CONTEXT_SPECIFIC | 2)
      || !CBS_get_asn1_uint64 (&tag, &salt))
    return 0;
  return salt == (md == NID_sha256 ? 32u : md == NID_sha384 ? 48u : 64u);
}

/* Whether ALG is a signature algorithm to be relied on.  Those not listed
   here are not, whatever AWS-LC will verify.  */
static int
sound_algorithm (const X509_ALGOR *alg)
{
  const ASN1_OBJECT *obj = NULL;
  const void *param = NULL;
  int type = V_ASN1_UNDEF, nid, md = NID_undef, pk = NID_undef;

  X509_ALGOR_get0 (&obj, &type, &param, alg);
  nid = OBJ_obj2nid (obj);
  if (nid == NID_ED25519)
    return 1;
  if (nid == NID_rsassaPss)
    return type == V_ASN1_SEQUENCE
      && sound_pss (ASN1_STRING_get0_data (param),
                    (size_t) ASN1_STRING_length (param));
  return OBJ_find_sigid_algs (nid, &md, &pk)
    && (md == NID_sha224 || md == NID_sha256 || md == NID_sha384
        || md == NID_sha512)
    && (pk == NID_rsaEncryption || pk == NID_X9_62_id_ecPublicKey
        || pk == NID_dsa);
}

static int
weak_signature (const X509 *x)
{
  const X509_ALGOR *alg = NULL;

  X509_get0_signature (NULL, &alg, x);
  return alg == NULL || !sound_algorithm (alg);
}

static int
weak_key (X509 *x)
{
  EVP_PKEY *k = X509_get0_pubkey (x);

  if (k == NULL)
    return 1;
  switch (EVP_PKEY_id (k))
    {
    case EVP_PKEY_RSA:
    case EVP_PKEY_RSA_PSS:
    case EVP_PKEY_DSA:
      return EVP_PKEY_bits (k) < MIN_RSA_BITS;
    case EVP_PKEY_EC:
      {
        int curve = EC_GROUP_get_curve_name
          (EC_KEY_get0_group (EVP_PKEY_get0_EC_KEY (k)));

        return curve != NID_secp224r1 && curve != NID_X9_62_prime256v1
          && curve != NID_secp384r1 && curve != NID_secp521r1;
      }
    default:
      return 0;
    }
}

/* Whether X names ISSUER as its issuer.  */
static int
names (X509 *x, X509 *issuer)
{
  return X509_NAME_cmp (X509_get_issuer_name (x),
                        X509_get_subject_name (issuer)) == 0;
}

/* Whether ISSUER is the one X names, and signed it.  Whether it was fit to
   is for the path check.  */
static int
issued (X509 *issuer, X509 *x)
{
  EVP_PKEY *k = X509_get0_pubkey (issuer);
  int ok = k != NULL && names (x, issuer) && X509_verify (x, k) == 1;

  ERR_clear_error ();
  return ok;
}

/* ------------------------------------------------------------------ */
/* Trust                                                              */
/* ------------------------------------------------------------------ */

struct gfb_trust
{
  STACK_OF (X509) *cas;
  STACK_OF (X509_CRL) *crls;
};

int
gfb_trust_new (gfb_trust **out)
{
  gfb_trust *t = calloc (1, sizeof *t);

  if (t == NULL)
    return GF_ERR_NOMEM;
  t->cas = sk_X509_new_null ();
  t->crls = sk_X509_CRL_new_null ();
  if (t->cas == NULL || t->crls == NULL)
    {
      gfb_trust_free (t);
      return GF_ERR_NOMEM;
    }
  *out = t;
  return GF_OK;
}

void
gfb_trust_free (gfb_trust *t)
{
  if (t == NULL)
    return;
  sk_X509_pop_free (t->cas, X509_free);
  sk_X509_CRL_pop_free (t->crls, X509_CRL_free);
  free (t);
}

int
gfb_trust_add_ca (gfb_trust *t, const uint8_t *der, size_t len)
{
  X509 *x = cert_from_der (der, len);
  size_t i;

  if (x == NULL)
    return GF_ERR_ENCODING;
  for (i = 0; i < sk_X509_num (t->cas); i++)
    if (X509_cmp (x, sk_X509_value (t->cas, i)) == 0)
      {
        X509_free (x);		/* Here already.  */
        return GF_OK;
      }
  if (!sk_X509_push (t->cas, x))
    {
      X509_free (x);
      return GF_ERR_NOMEM;
    }
  return GF_OK;
}

/* Whether CA signed CRL and may sign CRLs.  */
static int
signed_crl (X509 *ca, X509_CRL *crl)
{
  EVP_PKEY *k = X509_get0_pubkey (ca);
  int ok = k != NULL
    && X509_NAME_cmp (X509_CRL_get_issuer (crl),
                      X509_get_subject_name (ca)) == 0
    && usage_allows (ca, 6)	/* cRLSign.  */
    && X509_CRL_verify (crl, k) == 1;

  ERR_clear_error ();
  return ok;
}

int
gfb_trust_add_crl (gfb_trust *t, const uint8_t *der, size_t len)
{
  const uint8_t *p = der;
  X509_CRL *crl = d2i_X509_CRL (NULL, &p, (long) len);
  size_t i;

  if (crl == NULL || p != der + len)
    {
      X509_CRL_free (crl);
      ERR_clear_error ();
      return GF_ERR_ENCODING;
    }
  for (i = 0; i < sk_X509_num (t->cas); i++)
    if (signed_crl (sk_X509_value (t->cas, i), crl))
      {
        if (!sk_X509_CRL_push (t->crls, crl))
          {
            X509_CRL_free (crl);
            return GF_ERR_NOMEM;
          }
        return GF_OK;
      }
  X509_CRL_free (crl);
  return GF_ERR_HOSTKEY;
}

/* Whether a list of T, signed by ISSUER, revokes X.  */
static int
revoked (const gfb_trust *t, X509 *x, X509 *issuer)
{
  size_t i;

  for (i = 0; i < sk_X509_CRL_num (t->crls); i++)
    {
      X509_CRL *crl = sk_X509_CRL_value (t->crls, i);
      X509_REVOKED *entry = NULL;

      if (signed_crl (issuer, crl)
          && X509_CRL_get0_by_serial (crl, &entry,
                                      X509_get_serialNumber (x)) == 1)
        return 1;
    }
  return 0;
}

/* Whether X has an extended key usage that leaves out OID.  */
static int
purpose_excluded (X509 *x, const char *oid)
{
  char one[64];
  unsigned i;
  int listed = 0;
  enum gfb_next r;

  for (i = 0; (r = gfb_cert_purpose (CERT (x), i, one, sizeof one))
              != GFB_NEXT_END; i++)
    {
      if (r == GFB_NEXT_OK && strcmp (one, oid) == 0)
        return 0;
      listed = 1;
    }
  return listed;
}

/* Whether CA is one to offer for CHAIN.  Of two CAs with one name AWS-LC
   may try only the first, unless key identifiers tell them apart, so one
   that is named by certificates and signed none of them is left out.  */
static int
usable (const gfb_trust *t, X509 *ca, gfb_cert *const *chain, size_t n)
{
  size_t i, total = n + sk_X509_num (t->cas);
  int named = 0;

  for (i = 0; i < total; i++)
    {
      X509 *x = i < n ? CRT (chain[i]) : sk_X509_value (t->cas, i - n);

      /* A certificate that signed itself asks nothing of anyone.  */
      if (x == ca || !names (x, ca) || issued (x, x))
        continue;
      if (issued (ca, x))
        return 1;
      named = 1;
    }
  return !named;
}

/* A store of the CAs of T to check CHAIN with, or NULL.  */
static X509_STORE *
store_for (const gfb_trust *t, gfb_cert *const *chain, size_t n)
{
  X509_STORE *store = X509_STORE_new ();
  size_t i;

  if (store == NULL)
    return NULL;
  for (i = 0; i < sk_X509_num (t->cas); i++)
    {
      X509 *ca = sk_X509_value (t->cas, i);

      if (usable (t, ca, chain, n) && X509_STORE_add_cert (store, ca) != 1)
        {
          X509_STORE_free (store);
          return NULL;
        }
    }
  return store;
}

/* Whether X marks an extension critical whose meaning AWS-LC does not
   enforce.  */
static int
unenforced (X509 *x)
{
  static const int nids[] = { NID_policy_constraints, NID_policy_mappings };
  size_t i;

  for (i = 0; i < sizeof nids / sizeof nids[0]; i++)
    {
      int at = X509_get_ext_by_NID (x, nids[i], -1);

      if (at >= 0 && X509_EXTENSION_get_critical (X509_get_ext (x, at)))
        return 1;
    }
  return 0;
}

/* What is asked of a path AWS-LC has found good.  */
static enum gfb_chain
path_verdict (const gfb_trust *t, STACK_OF (X509) *path,
              const char *purpose_oid)
{
  size_t i, n = sk_X509_num (path);
  int weak = 0, excluded = 0, broken = 0;
  long below = 0;		/* Intermediates under the one looked at.  */

  for (i = 0; i < n; i++)
    {
      X509 *x = sk_X509_value (path, i);
      /* The last is the anchor: trusted as it is, so its signature, if it
         has one worth the name, is not asked about, nor what it is for.  Its
         limit on the length of the path still holds.  */
      int anchor = i + 1 == n;

      if (!anchor && revoked (t, x, sk_X509_value (path, i + 1)))
        return GFB_CHAIN_REVOKED;
      if (weak_key (x) || (!anchor && weak_signature (x)))
        weak = 1;
      if (purpose_oid != NULL && (!anchor || i == 0)
          && purpose_excluded (x, purpose_oid))
        excluded = 1;
      if (!anchor && unenforced (x))
        broken = 1;
      if (i > 0)
        {
          long limit = X509_get_pathlen (x);

          if (limit >= 0 && below > limit)
            broken = 1;
          if (!names (x, x))	/* Self-issued ones do not count.  */
            below++;
        }
    }
  return excluded ? GFB_CHAIN_PURPOSE
    : weak ? GFB_CHAIN_INSECURE
    : broken ? GFB_CHAIN_UNTRUSTED : GFB_CHAIN_OK;
}

static enum gfb_chain
error_verdict (int err)
{
  switch (err)
    {
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
    case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
      return GFB_CHAIN_UNKNOWN_SIGNER;
    case X509_V_ERR_INVALID_CA:
    case X509_V_ERR_INVALID_NON_CA:
    case X509_V_ERR_KEYUSAGE_NO_CERTSIGN:
      return GFB_CHAIN_NOT_CA;
    default:
      return GFB_CHAIN_UNTRUSTED;
    }
}

/* Whether CHAIN leads to a CA of STORE, and what is wrong if not.
   PURPOSE_OID may be NULL, for no question of purposes.  */
static int
check_path (const gfb_trust *t, X509_STORE *store, gfb_cert *const *chain,
            size_t n, const char *purpose_oid, enum gfb_chain *verdict)
{
  STACK_OF (X509) *untrusted = sk_X509_new_null ();
  X509_STORE_CTX *ctx = X509_STORE_CTX_new ();
  int rc = GF_ERR_CRYPTO;
  size_t i;

  if (untrusted == NULL || ctx == NULL)
    goto done;
  /* AWS-LC finds a path among whatever it is given; here the chain has to
     be one as it stands, so it gets only as much of it as is in order.  */
  for (i = 1; i < n && issued (CRT (chain[i]), CRT (chain[i - 1])); i++)
    if (!sk_X509_push (untrusted, CRT (chain[i])))
      goto done;
  if (!X509_STORE_CTX_init (ctx, store, CRT (chain[0]), untrusted))
    goto done;
  /* A certificate of the store is trusted whether or not it signed itself,
     and the dates are the caller's to check.  */
  X509_STORE_CTX_set_flags (ctx, X509_V_FLAG_PARTIAL_CHAIN
                                 | X509_V_FLAG_NO_CHECK_TIME);
  if (X509_verify_cert (ctx) == 1)
    *verdict = path_verdict (t, X509_STORE_CTX_get0_chain (ctx), purpose_oid);
  else
    *verdict = error_verdict (X509_STORE_CTX_get_error (ctx));
  rc = GF_OK;
done:
  X509_STORE_CTX_free (ctx);
  sk_X509_free (untrusted);
  ERR_clear_error ();
  return rc;
}

int
gfb_trust_verify_chain (const gfb_trust *t, gfb_cert *const *chain, size_t n,
                        const char *purpose_oid, enum gfb_chain *verdict)
{
  X509_STORE *store = store_for (t, chain, n);
  int rc = GF_ERR_CRYPTO;

  if (store != NULL)
    rc = check_path (t, store, chain, n, purpose_oid, verdict);
  X509_STORE_free (store);
  return rc;
}

/* Whether CHAIN holds with CA as the only one trusted.  */
static int
vouches (const gfb_trust *t, X509 *ca, gfb_cert *const *chain, size_t n)
{
  X509_STORE *store = X509_STORE_new ();
  enum gfb_chain verdict = GFB_CHAIN_UNTRUSTED;
  int ok = store != NULL && X509_STORE_add_cert (store, ca) == 1
    && check_path (t, store, chain, n, NULL, &verdict) == GF_OK
    && verdict == GFB_CHAIN_OK;

  X509_STORE_free (store);
  ERR_clear_error ();
  return ok;
}

const gfb_cert *
gfb_trust_issuer (const gfb_trust *t, gfb_cert *const *chain, size_t n,
                  size_t *pos)
{
  while (*pos < sk_X509_num (t->cas))
    {
      X509 *ca = sk_X509_value (t->cas, (*pos)++);

      if (issued (ca, CRT (chain[n - 1])) && vouches (t, ca, chain, n))
        return CERT (ca);
    }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* OCSP                                                               */
/* ------------------------------------------------------------------ */

struct gfb_ocsp
{
  OCSP_BASICRESP *basic;
  STACK_OF (X509) *certs;	/* Those that came with it.  */
  int weak;			/* Signed with an algorithm not to rely on.  */
};

/* AWS-LC does not give out the certificates of a response or the algorithm
   of its signature, so they are read from its encoding:

     BasicOCSPResponse ::= SEQUENCE {
       tbsResponseData     ResponseData,
       signatureAlgorithm  AlgorithmIdentifier,
       signature           BIT STRING,
       certs           [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }  */
static int
read_basic (gfb_ocsp *r)
{
  uint8_t *der = NULL;
  int len = i2d_OCSP_BASICRESP (r->basic, &der), ok = 0, present = 0;
  CBS in, seq, skip, alg, tagged, list, one;
  X509_ALGOR *algor = NULL;
  const uint8_t *p;

  if (len <= 0)
    return 0;
  CBS_init (&in, der, (size_t) len);
  if (!CBS_get_asn1 (&in, &seq, CBS_ASN1_SEQUENCE)
      || !CBS_get_asn1 (&seq, &skip, CBS_ASN1_SEQUENCE)
      || !CBS_get_asn1_element (&seq, &alg, CBS_ASN1_SEQUENCE)
      || !CBS_get_asn1 (&seq, &skip, CBS_ASN1_BITSTRING)
      || !CBS_get_optional_asn1 (&seq, &tagged, &present,
                                 CBS_ASN1_CONSTRUCTED
                                 | CBS_ASN1_CONTEXT_SPECIFIC | 0))
    goto done;
  p = CBS_data (&alg);
  algor = d2i_X509_ALGOR (NULL, &p, (long) CBS_len (&alg));
  if (algor == NULL)
    goto done;
  r->weak = !sound_algorithm (algor);
  if (present)
    {
      if (!CBS_get_asn1 (&tagged, &list, CBS_ASN1_SEQUENCE))
        goto done;
      while (CBS_len (&list) > 0)
        {
          X509 *x;

          if (!CBS_get_asn1_element (&list, &one, CBS_ASN1_SEQUENCE))
            goto done;
          x = cert_from_der (CBS_data (&one), CBS_len (&one));
          if (x == NULL)
            goto done;
          if (!sk_X509_push (r->certs, x))
            {
              X509_free (x);
              goto done;
            }
        }
    }
  ok = 1;
done:
  X509_ALGOR_free (algor);
  OPENSSL_free (der);
  return ok;
}

int
gfb_ocsp_new (gfb_ocsp **out, const uint8_t *der, size_t len)
{
  const uint8_t *p = der;
  OCSP_RESPONSE *resp = d2i_OCSP_RESPONSE (NULL, &p, (long) len);
  gfb_ocsp *r = NULL;

  if (resp == NULL || p != der + len
      || OCSP_response_status (resp) != OCSP_RESPONSE_STATUS_SUCCESSFUL)
    goto fail;
  r = calloc (1, sizeof *r);
  if (r == NULL)
    goto fail;
  r->basic = OCSP_response_get1_basic (resp);
  r->certs = sk_X509_new_null ();
  if (r->basic == NULL || r->certs == NULL || !read_basic (r))
    goto fail;
  OCSP_RESPONSE_free (resp);
  ERR_clear_error ();
  *out = r;
  return GF_OK;

fail:
  gfb_ocsp_free (r);
  OCSP_RESPONSE_free (resp);
  ERR_clear_error ();
  return GF_ERR_ENCODING;
}

void
gfb_ocsp_free (gfb_ocsp *r)
{
  if (r == NULL)
    return;
  OCSP_BASICRESP_free (r->basic);
  sk_X509_pop_free (r->certs, X509_free);
  free (r);
}

/* A time of a response, 0 if there is none or it cannot be read.  */
static int64_t
response_time (const ASN1_GENERALIZEDTIME *t)
{
  int64_t v = 0;

  if (t == NULL || !ASN1_TIME_to_posix (t, &v))
    return 0;
  return v;
}

int
gfb_ocsp_single (const gfb_ocsp *r, unsigned idx, struct gfb_ocsp_single *out)
{
  OCSP_SINGLERESP *s;
  ASN1_GENERALIZEDTIME *revtime = NULL, *thisupd = NULL, *nextupd = NULL;
  int status, reason = 0;

  if (idx >= (unsigned) OCSP_resp_count (r->basic)
      || (s = OCSP_resp_get0 (r->basic, idx)) == NULL)
    return 0;
  status = OCSP_single_get0_status (s, &reason, &revtime, &thisupd, &nextupd);
  out->status = status == V_OCSP_CERTSTATUS_GOOD ? GFB_CERT_GOOD
    : status == V_OCSP_CERTSTATUS_REVOKED ? GFB_CERT_REVOKED
    : GFB_CERT_UNKNOWN;
  out->this_update = response_time (thisupd);
  out->next_update = response_time (nextupd);
  ERR_clear_error ();
  return 1;
}

/* An entry names a certificate by its serial number and by hashes of its
   issuer's name and key.  Which key is settled by who signed.  */
int
gfb_ocsp_covers (const gfb_ocsp *r, unsigned idx, const gfb_cert *c)
{
  OCSP_SINGLERESP *s;
  ASN1_OCTET_STRING *name = NULL;
  ASN1_OBJECT *alg = NULL;
  ASN1_INTEGER *serial = NULL;
  const EVP_MD *md;
  uint8_t hash[EVP_MAX_MD_SIZE];
  unsigned n = 0;
  int ok = 0;

  if (idx >= (unsigned) OCSP_resp_count (r->basic)
      || (s = OCSP_resp_get0 (r->basic, idx)) == NULL)
    return 0;
  if (OCSP_id_get0_info (&name, &alg, NULL, &serial,
                         (OCSP_CERTID *) (uintptr_t)
                         OCSP_SINGLERESP_get0_id (s))
      && (md = EVP_get_digestbyobj (alg)) != NULL
      && ASN1_INTEGER_cmp (serial, X509_get0_serialNumber (CRT (c))) == 0
      && X509_NAME_digest (X509_get_issuer_name (CRT (c)), md, hash, &n)
      && (size_t) ASN1_STRING_length (name) == n
      && memcmp (ASN1_STRING_get0_data (name), hash, n) == 0)
    ok = 1;
  ERR_clear_error ();
  return ok;
}

/* Whether SIGNER is the responder the response names and signed it.  */
static int
signed_by (const gfb_ocsp *r, X509 *signer)
{
  STACK_OF (X509) *one = sk_X509_new_null ();
  X509_STORE *none = X509_STORE_new ();
  int ok = 0;

  /* NOINTERN: no certificate but the one given here.  NOVERIFY: that it may
     sign is checked by the caller.  */
  if (one != NULL && none != NULL && sk_X509_push (one, signer))
    ok = OCSP_basic_verify (r->basic, one, none,
                            OCSP_NOINTERN | OCSP_NOVERIFY) == 1;
  sk_X509_free (one);
  X509_STORE_free (none);
  ERR_clear_error ();
  return ok;
}

/* Whether ISSUER delegated OCSP signing to X.  */
static int
delegated (X509 *issuer, X509 *x)
{
  char oid[64];
  unsigned i;
  enum gfb_next n;

  if (!issued (issuer, x) || weak_signature (x) || weak_key (x)
      || (X509_get_extension_flags (x) & (EXFLAG_CRITICAL | EXFLAG_INVALID))
      || unenforced (x))
    return 0;
  for (i = 0; (n = gfb_cert_purpose (CERT (x), i, oid, sizeof oid))
              != GFB_NEXT_END; i++)
    if (n == GFB_NEXT_OK && strcmp (oid, "1.3.6.1.5.5.7.3.9") == 0)
      return 1;
  return 0;
}

int
gfb_ocsp_verify (const gfb_ocsp *r, const gfb_cert *issuer,
                 gfb_cert **signer)
{
  size_t i;

  if (r->weak)
    return GF_ERR_HOSTKEY;
  if (signed_by (r, CRT (issuer)))
    {
      *signer = NULL;
      return GF_OK;
    }
  for (i = 0; i < sk_X509_num (r->certs); i++)
    {
      X509 *x = sk_X509_value (r->certs, i);

      if (signed_by (r, x) && delegated (CRT (issuer), x))
        {
          X509_up_ref (x);
          *signer = CERT (x);
          return GF_OK;
        }
    }
  return GF_ERR_HOSTKEY;
}
