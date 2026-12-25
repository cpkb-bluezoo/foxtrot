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

/* The X.509 backend on GnuTLS.  See backend.h.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdlib.h>
#include <string.h>

#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/abstract.h>
#include <gnutls/ocsp.h>

#include <foxtrot/policy.h>
#include <foxtrot/x509.h>

#include "backend.h"

/* A gfb_cert is GnuTLS's certificate and a gfb_ocsp its response, under
   other names.  */
#define CRT(c) ((gnutls_x509_crt_t) (uintptr_t) (c))
#define CERT(c) ((gfb_cert *) (uintptr_t) (c))
#define RESP(r) ((gnutls_ocsp_resp_t) (uintptr_t) (r))

/* ------------------------------------------------------------------ */
/* Certificates                                                       */
/* ------------------------------------------------------------------ */

static int
import_crt (gnutls_x509_crt_t *crt, const uint8_t *der, size_t len)
{
  gnutls_datum_t d;

  if (gnutls_x509_crt_init (crt) != 0)
    return GF_ERR_ENCODING;
  d.data = (unsigned char *) (uintptr_t) der;
  d.size = (unsigned) len;
  if (gnutls_x509_crt_import (*crt, &d, GNUTLS_X509_FMT_DER) != 0)
    {
      gnutls_x509_crt_deinit (*crt);
      *crt = NULL;
      return GF_ERR_ENCODING;
    }
  return GF_OK;
}

int
gfb_cert_new (gfb_cert **out, const uint8_t *der, size_t len)
{
  gnutls_x509_crt_t crt = NULL;
  int r = import_crt (&crt, der, len);

  if (r == GF_OK)
    *out = CERT (crt);
  return r;
}

void
gfb_cert_free (gfb_cert *c)
{
  if (c != NULL)
    gnutls_x509_crt_deinit (CRT (c));
}

int
gfb_cert_dates (const gfb_cert *c, int64_t *not_before, int64_t *not_after)
{
  time_t act = gnutls_x509_crt_get_activation_time (CRT (c));
  time_t exp = gnutls_x509_crt_get_expiration_time (CRT (c));

  if (act == (time_t) -1 || exp == (time_t) -1)
    return GF_ERR_ENCODING;
  *not_before = (int64_t) act;
  *not_after = exp == GNUTLS_X509_NO_WELL_DEFINED_EXPIRATION
    ? GFB_NO_EXPIRY : (int64_t) exp;
  return GF_OK;
}

/* Left-pad N bytes of V to WIDTH.  */
static int
put_padded (const gnutls_datum_t *v, size_t width, uint8_t *tmp)
{
  const uint8_t *p = v->data;
  size_t n = v->size;

  while (n > width && *p == 0)
    p++, n--;
  if (n > width)
    return 0;
  memset (tmp, 0, width - n);
  memcpy (tmp + width - n, p, n);
  return 1;
}

/* FIPS mode is GnuTLS's own, set by the system or its environment.  */
int
gfb_x509_fips (void)
{
  return gnutls_fips140_mode_enabled () != 0;
}

int
gfb_cert_public (const gfb_cert *c, enum gf_keytype *type,
                 struct gfb_parts *parts, uint8_t *buf, size_t cap)
{
  unsigned bits = 0;
  int pk = gnutls_x509_crt_get_pk_algorithm (CRT (c), &bits);
  int rc = GF_OK;

  memset (parts, 0, sizeof *parts);
  if (pk == GNUTLS_PK_RSA)
    {
      gnutls_datum_t m, e;

      if (gnutls_x509_crt_get_pk_rsa_raw (CRT (c), &m, &e) != 0)
        return GF_ERR_UNSUPPORTED;
      if (m.size > cap || e.size > cap - m.size)
        rc = GF_ERR_ENCODING;
      else
        {
          memcpy (buf, m.data, m.size);
          memcpy (buf + m.size, e.data, e.size);
          *type = GF_KEY_RSA;
          parts->n.data = buf;
          parts->n.len = m.size;
          parts->e.data = buf + m.size;
          parts->e.len = e.size;
        }
      gnutls_free (m.data);
      gnutls_free (e.data);
    }
  else if (pk == GNUTLS_PK_ECDSA)
    {
      gnutls_ecc_curve_t curve;
      gnutls_datum_t x, y;
      size_t width;

      if (gnutls_x509_crt_get_pk_ecc_raw (CRT (c), &curve, &x, &y) != 0)
        return GF_ERR_UNSUPPORTED;
      width = curve == GNUTLS_ECC_CURVE_SECP256R1 ? 32 : 48;
      if (curve != GNUTLS_ECC_CURVE_SECP256R1
          && curve != GNUTLS_ECC_CURVE_SECP384R1)
        rc = GF_ERR_UNSUPPORTED;
      else if (cap < 1 + 2 * width || !put_padded (&x, width, buf + 1)
               || !put_padded (&y, width, buf + 1 + width))
        rc = GF_ERR_ENCODING;
      else
        {
          buf[0] = 4;		/* Uncompressed.  */
          *type = width == 32 ? GF_KEY_ECDSA_P256 : GF_KEY_ECDSA_P384;
          parts->point.data = buf;
          parts->point.len = 1 + 2 * width;
        }
      gnutls_free (x.data);
      gnutls_free (y.data);
    }
  else
    rc = GF_ERR_UNSUPPORTED;
  return rc;
}

int
gfb_cert_subject (const gfb_cert *c, char *out, size_t cap)
{
  gnutls_datum_t d;
  int rc = GF_OK;

  if (gnutls_x509_crt_get_dn3 (CRT (c), &d, 0) != 0)
    return GF_ERR_ENCODING;
  if (d.size + 1 > cap)
    rc = GF_ERR_BUFSIZE;
  else
    {
      memcpy (out, d.data, d.size);
      out[d.size] = '\0';
    }
  gnutls_free (d.data);
  return rc;
}

enum gfb_next
gfb_cert_san (const gfb_cert *c, unsigned idx, int *kind, char *buf,
              size_t cap, size_t *len)
{
  size_t sz = cap;
  unsigned int crit;
  int t = gnutls_x509_crt_get_subject_alt_name2 (CRT (c), idx, buf, &sz,
                                                 NULL, &crit);

  if (t == GNUTLS_E_SHORT_MEMORY_BUFFER)
    return GFB_NEXT_TOO_LONG;
  if (t < 0)
    return GFB_NEXT_END;
  switch (t)
    {
    case GNUTLS_SAN_DNSNAME: *kind = GF_X509_SAN_DNS; break;
    case GNUTLS_SAN_RFC822NAME: *kind = GF_X509_SAN_EMAIL; break;
    case GNUTLS_SAN_URI: *kind = GF_X509_SAN_URI; break;
    case GNUTLS_SAN_IPADDRESS: *kind = GF_X509_SAN_IP; break;
    case GNUTLS_SAN_OTHERNAME_MSUSERPRINCIPAL: *kind = GF_X509_SAN_UPN; break;
    default: *kind = 0; break;
    }
  *len = sz;
  return GFB_NEXT_OK;
}

enum gfb_next
gfb_cert_purpose (const gfb_cert *c, unsigned idx, char *oid, size_t cap)
{
  size_t sz = cap;
  unsigned int crit;
  int r = gnutls_x509_crt_get_key_purpose_oid (CRT (c), (int) idx, oid, &sz,
                                               &crit);

  if (r == GNUTLS_E_SHORT_MEMORY_BUFFER)
    return GFB_NEXT_TOO_LONG;
  return r < 0 ? GFB_NEXT_END : GFB_NEXT_OK;
}

int
gfb_cert_may_sign (const gfb_cert *c)
{
  unsigned int ku, crit;

  return gnutls_x509_crt_get_key_usage (CRT (c), &ku, &crit) < 0
    || (ku & GNUTLS_KEY_DIGITAL_SIGNATURE) != 0;
}

/* ------------------------------------------------------------------ */
/* Trust                                                              */
/* ------------------------------------------------------------------ */

struct gfb_trust
{
  gnutls_x509_trust_list_t list;
  gnutls_x509_crt_t *cas;
  size_t nca;
};

int
gfb_trust_new (gfb_trust **out)
{
  gfb_trust *t = calloc (1, sizeof *t);

  if (t == NULL)
    return GF_ERR_NOMEM;
  if (gnutls_x509_trust_list_init (&t->list, 0) != 0)
    {
      free (t);
      return GF_ERR_CRYPTO;
    }
  *out = t;
  return GF_OK;
}

void
gfb_trust_free (gfb_trust *t)
{
  size_t i;

  if (t == NULL)
    return;
  for (i = 0; i < t->nca; i++)
    gnutls_x509_crt_deinit (t->cas[i]);
  free (t->cas);
  gnutls_x509_trust_list_deinit (t->list, 1);
  free (t);
}

int
gfb_trust_add_ca (gfb_trust *t, const uint8_t *der, size_t len)
{
  gnutls_x509_crt_t c = NULL, c2 = NULL, *p;
  int rc;

  rc = import_crt (&c, der, len);
  if (rc != GF_OK)
    return rc;
  /* The list owns the certificate it is given; we keep one of our own for
     gfb_trust_issuer.  */
  rc = import_crt (&c2, der, len);
  if (rc != GF_OK)
    {
      gnutls_x509_crt_deinit (c);
      return rc;
    }
  p = realloc (t->cas, (t->nca + 1) * sizeof *p);
  if (p == NULL)
    {
      gnutls_x509_crt_deinit (c);
      gnutls_x509_crt_deinit (c2);
      return GF_ERR_NOMEM;
    }
  t->cas = p;
  if (gnutls_x509_trust_list_add_cas (t->list, &c, 1, 0) != 1)
    {
      gnutls_x509_crt_deinit (c);
      gnutls_x509_crt_deinit (c2);
      return GF_ERR_CRYPTO;
    }
  t->cas[t->nca++] = c2;
  return GF_OK;
}

/* Whether a CA added so far signed CRL and may.  GnuTLS also judges the
   list's dates, by the system's clock and whatever it is told, and those
   findings are set aside: a list left out unrevokes what it names.  Every
   other fault has a bit of its own besides GNUTLS_CERT_INVALID.  */
static int
signed_crl (const gfb_trust *t, gnutls_x509_crl_t crl)
{
  const unsigned int dates = GNUTLS_CERT_REVOCATION_DATA_SUPERSEDED
    | GNUTLS_CERT_REVOCATION_DATA_ISSUED_IN_FUTURE;
  unsigned int status = 0;

  if (gnutls_x509_crl_verify (crl, t->cas, (int) t->nca, 0, &status) < 0)
    return 0;
  if (status & dates)
    status &= ~(dates | GNUTLS_CERT_INVALID);
  return status == 0;
}

int
gfb_trust_add_crl (gfb_trust *t, const uint8_t *der, size_t len)
{
  gnutls_x509_crl_t crl;
  gnutls_datum_t d;

  if (gnutls_x509_crl_init (&crl) != 0)
    return GF_ERR_NOMEM;
  d.data = (unsigned char *) (uintptr_t) der;
  d.size = (unsigned) len;
  if (gnutls_x509_crl_import (crl, &d, GNUTLS_X509_FMT_DER) != 0)
    {
      gnutls_x509_crl_deinit (crl);
      return GF_ERR_ENCODING;
    }
  /* The list takes the CRL on success.  */
  if (!signed_crl (t, crl)
      || gnutls_x509_trust_list_add_crls (t->list, &crl, 1, 0, 0) != 1)
    {
      gnutls_x509_crl_deinit (crl);
      return GF_ERR_HOSTKEY;
    }
  return GF_OK;
}

/* The most certificates gfb_trust_verify_chain is given.  */
#define MAX_CHAIN 16

int
gfb_trust_verify_chain (const gfb_trust *t, gfb_cert *const *chain, size_t n,
                        const char *purpose_oid, enum gfb_chain *verdict)
{
  gnutls_x509_crt_t crt[MAX_CHAIN];
  gnutls_typed_vdata_st vd;
  unsigned int status = 0;
  size_t i;

  if (n > MAX_CHAIN)
    return GF_ERR_CRYPTO;
  for (i = 0; i < n; i++)
    crt[i] = CRT (chain[i]);
  vd.type = GNUTLS_DT_KEY_PURPOSE_OID;
  vd.data = (unsigned char *) (uintptr_t) purpose_oid;
  vd.size = (unsigned) strlen (purpose_oid);
  if (gnutls_x509_trust_list_verify_crt2 (t->list, crt, (unsigned) n, &vd, 1,
        GNUTLS_VERIFY_DISABLE_TIME_CHECKS | GNUTLS_VERIFY_DO_NOT_ALLOW_UNSORTED_CHAIN
        | GNUTLS_PROFILE_TO_VFLAGS (GNUTLS_PROFILE_MEDIUM),
        &status, NULL) != 0)
    return GF_ERR_CRYPTO;
  if (status == 0)
    *verdict = GFB_CHAIN_OK;
  else if (status & GNUTLS_CERT_REVOKED)
    *verdict = GFB_CHAIN_REVOKED;
  else if (status & GNUTLS_CERT_PURPOSE_MISMATCH)
    *verdict = GFB_CHAIN_PURPOSE;
  else if (status & GNUTLS_CERT_INSECURE_ALGORITHM)
    *verdict = GFB_CHAIN_INSECURE;
  else if (status & GNUTLS_CERT_SIGNER_NOT_FOUND)
    *verdict = GFB_CHAIN_UNKNOWN_SIGNER;
  else if (status & GNUTLS_CERT_SIGNER_NOT_CA)
    *verdict = GFB_CHAIN_NOT_CA;
  else
    *verdict = GFB_CHAIN_UNTRUSTED;
  return GF_OK;
}

/* Whether the chain holds with CA as the only one trusted, asked as the
   check of the whole store is asked.  Of the last certificate alone GnuTLS
   would apply the CA's name constraints to an intermediate's common name,
   and gnutls_x509_crt_list_verify stops at a certificate sent twice.  */
static int
vouches (gnutls_x509_crt_t ca, gnutls_x509_crt_t *crt, size_t n)
{
  gnutls_x509_trust_list_t list;
  unsigned int status = 0;
  int ok;

  if (gnutls_x509_trust_list_init (&list, 0) != 0)
    return 0;
  ok = gnutls_x509_trust_list_add_cas (list, &ca, 1, 0) == 1
    && gnutls_x509_trust_list_verify_crt2 (list, crt, (unsigned) n, NULL, 0,
         GNUTLS_VERIFY_DISABLE_TIME_CHECKS
         | GNUTLS_VERIFY_DO_NOT_ALLOW_UNSORTED_CHAIN
         | GNUTLS_PROFILE_TO_VFLAGS (GNUTLS_PROFILE_MEDIUM),
         &status, NULL) == 0
    && status == 0;
  /* The certificate stays ours.  */
  gnutls_x509_trust_list_deinit (list, 0);
  return ok;
}
const gfb_cert *
gfb_trust_issuer (const gfb_trust *t, gfb_cert *const *chain, size_t n,
                  size_t *pos)
{
  gnutls_x509_crt_t crt[MAX_CHAIN];
  size_t k;

  if (n > MAX_CHAIN)
    return NULL;
  for (k = 0; k < n; k++)
    crt[k] = CRT (chain[k]);
  while (*pos < t->nca)
    {
      size_t i = (*pos)++;

      if (gnutls_x509_crt_check_issuer (crt[n - 1], t->cas[i]) > 0
          && vouches (t->cas[i], crt, n))
        return CERT (t->cas[i]);
    }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* OCSP                                                               */
/* ------------------------------------------------------------------ */

int
gfb_ocsp_new (gfb_ocsp **out, const uint8_t *der, size_t len)
{
  gnutls_ocsp_resp_t resp;
  gnutls_datum_t d;

  d.data = (unsigned char *) (uintptr_t) der;
  d.size = (unsigned) len;
  if (gnutls_ocsp_resp_init (&resp) != 0)
    return GF_ERR_ENCODING;
  if (gnutls_ocsp_resp_import (resp, &d) != 0
      || gnutls_ocsp_resp_get_status (resp) != GNUTLS_OCSP_RESP_SUCCESSFUL)
    {
      gnutls_ocsp_resp_deinit (resp);
      return GF_ERR_ENCODING;
    }
  *out = (gfb_ocsp *) (uintptr_t) resp;
  return GF_OK;
}

void
gfb_ocsp_free (gfb_ocsp *r)
{
  if (r != NULL)
    gnutls_ocsp_resp_deinit (RESP (r));
}

int
gfb_ocsp_single (const gfb_ocsp *r, unsigned idx, struct gfb_ocsp_single *out)
{
  unsigned int cstatus = 0, reason = 0;
  time_t this_u = 0, next_u = 0, revoked_at = 0;

  /* (3.8 leaves the times out unless it is asked for them all.)  */
  if (gnutls_ocsp_resp_get_single (RESP (r), idx, NULL, NULL, NULL, NULL,
                                   &cstatus, &this_u, &next_u,
                                   &revoked_at, &reason) < 0)
    return 0;
  out->status = cstatus == GNUTLS_OCSP_CERT_GOOD ? GFB_CERT_GOOD
    : cstatus == GNUTLS_OCSP_CERT_REVOKED ? GFB_CERT_REVOKED
    : GFB_CERT_UNKNOWN;
  out->this_update = (int64_t) this_u;
  out->next_update = (int64_t) next_u;
  return 1;
}

int
gfb_ocsp_covers (const gfb_ocsp *r, unsigned idx, const gfb_cert *c)
{
  return gnutls_ocsp_resp_check_crt (RESP (r), idx, CRT (c)) == 0;
}

/* The header of the DER element at POS: its tag, header size and content
   length, if it fits in the N bytes.  */
static int
der_header (const uint8_t *p, size_t n, size_t pos, uint8_t *tag, size_t *hdr,
            size_t *len)
{
  size_t l, nb, j;

  if (pos + 2 > n)
    return 0;
  *tag = p[pos];
  if (p[pos + 1] < 0x80)
    {
      l = p[pos + 1];
      *hdr = 2;
    }
  else
    {
      nb = p[pos + 1] & 0x7f;
      if (nb == 0 || nb > 3 || pos + 2 + nb > n)
        return 0;
      for (l = 0, j = 0; j < nb; j++)
        l = l << 8 | p[pos + 2 + j];
      *hdr = 2 + nb;
    }
  *len = l;
  return pos + *hdr + l <= n;
}

/* SHA-1 of the subjectPublicKey bits of CRT (the contents of the BIT STRING
   in its SubjectPublicKeyInfo), which is what an OCSP response's KeyHash
   responder identifier is (RFC 6960 section 4.2.2.3).  GnuTLS has a key
   identifier of its own that is not this one.  The hash only names a
   responder, which the signature then has to prove; nothing rests on it,
   and with the known_hosts names it is one of two places SHA-1 appears.
   Returns 1 and 20 bytes in OUT.  */
static int
key_hash (gnutls_x509_crt_t crt, unsigned char out[20])
{
  gnutls_pubkey_t pk;
  gnutls_datum_t spki = { NULL, 0 };
  const uint8_t *p;
  size_t n, pos, hdr, len;
  uint8_t tag;
  int ok = 0;

  if (gnutls_pubkey_init (&pk) != 0)
    return 0;
  if (gnutls_pubkey_import_x509 (pk, crt, 0) != 0
      || gnutls_pubkey_export2 (pk, GNUTLS_X509_FMT_DER, &spki) != 0)
    {
      gnutls_pubkey_deinit (pk);
      return 0;
    }
  p = spki.data;
  n = spki.size;
  /* SEQUENCE { SEQUENCE { algorithm }, BIT STRING { unused bits, key } }.  */
  if (!der_header (p, n, 0, &tag, &hdr, &len) || tag != 0x30)
    goto done;
  pos = hdr;
  if (!der_header (p, n, pos, &tag, &hdr, &len) || tag != 0x30)
    goto done;
  pos += hdr + len;
  if (!der_header (p, n, pos, &tag, &hdr, &len) || tag != 0x03 || len < 2
      || p[pos + hdr] != 0)
    goto done;
  ok = gfb_sha1 (p + pos + hdr + 1, len - 1, out) == GF_OK;
done:
  gnutls_free (spki.data);
  gnutls_pubkey_deinit (pk);
  return ok;
}

/* Who signed RESP: ISSUER itself (*SIGNER stays NULL), or a responder
   certificate that came in the response.  Zero if neither can be found.  */
static int
find_signer (gnutls_ocsp_resp_t resp, gnutls_x509_crt_t issuer,
             gnutls_x509_crt_t *signer)
{
  gnutls_x509_crt_t *certs = NULL;
  size_t ncerts = 0, i;
  gnutls_datum_t kid = { NULL, 0 }, dn = { NULL, 0 };
  unsigned char ik[20], ck[20];
  int by_key = gnutls_ocsp_resp_get_responder_raw_id (resp, GNUTLS_OCSP_RESP_ID_KEY,
                                                      &kid) == 0;
  int found = 0;

  *signer = NULL;
  if (!by_key
      && gnutls_ocsp_resp_get_responder_raw_id (resp, GNUTLS_OCSP_RESP_ID_DN,
                                                &dn) != 0)
    return 0;
  if (by_key)
    {
      if (kid.size == 20 && key_hash (issuer, ik)
          && memcmp (ik, kid.data, 20) == 0)
        {
          gnutls_free (kid.data);
          return 1;
        }
    }
  else
    {
      gnutls_datum_t idn = { NULL, 0 };
      int same = gnutls_x509_crt_get_raw_dn (issuer, &idn) == 0
        && idn.size == dn.size && memcmp (idn.data, dn.data, dn.size) == 0;

      gnutls_free (idn.data);
      if (same)
        {
          gnutls_free (dn.data);
          return 1;
        }
    }
  if (gnutls_ocsp_resp_get_certs (resp, &certs, &ncerts) != 0)
    {
      gnutls_free (kid.data);
      gnutls_free (dn.data);
      return 0;
    }
  for (i = 0; i < ncerts && !found; i++)
    {
      int same = 0;

      if (by_key)
        {
          same = kid.size == 20 && key_hash (certs[i], ck)
            && memcmp (ck, kid.data, 20) == 0;
        }
      else
        {
          gnutls_datum_t cdn = { NULL, 0 };

          same = gnutls_x509_crt_get_raw_dn (certs[i], &cdn) == 0
            && cdn.size == dn.size && memcmp (cdn.data, dn.data, dn.size) == 0;
          gnutls_free (cdn.data);
        }
      if (same)
        {
          found = 1;
          *signer = certs[i];
          certs[i] = NULL;
        }
    }
  for (i = 0; i < ncerts; i++)
    if (certs[i] != NULL)
      gnutls_x509_crt_deinit (certs[i]);
  gnutls_free (certs);
  gnutls_free (kid.data);
  gnutls_free (dn.data);
  return found;			/* A signer we could not find is no signer.  */
}

/* The sizes GNUTLS_PROFILE_MEDIUM holds a chain to.  A responder's
   certificate is not in the chain, and verify_direct asks nothing of its
   key.  */
static int
weak_key (gnutls_x509_crt_t crt)
{
  unsigned int bits = 0;

  switch (gnutls_x509_crt_get_pk_algorithm (crt, &bits))
    {
    case GNUTLS_PK_RSA:
    case GNUTLS_PK_RSA_PSS:
    case GNUTLS_PK_DSA:
      return bits < GF_MIN_RSA_BITS;
    case GNUTLS_PK_ECDSA:
      return bits < 224;
    default:
      return 0;
    }
}

int
gfb_ocsp_verify (const gfb_ocsp *r, const gfb_cert *issuer, gfb_cert **signer)
{
  gnutls_x509_crt_t s = NULL;
  unsigned int v = 0;

  /* GnuTLS checks the signature and that the signer was the issuer's or its
     delegate.  */
  if (gnutls_ocsp_resp_verify_direct (RESP (r), CRT (issuer), &v,
                                      GNUTLS_VERIFY_DISABLE_TIME_CHECKS) != 0
      || v != 0 || !find_signer (RESP (r), CRT (issuer), &s))
    return GF_ERR_HOSTKEY;
  if (s != NULL && weak_key (s))
    {
      gnutls_x509_crt_deinit (s);
      return GF_ERR_HOSTKEY;
    }
  *signer = CERT (s);
  return GF_OK;
}
