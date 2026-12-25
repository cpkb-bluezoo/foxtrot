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

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>
#include <foxtrot/policy.h>
#include <foxtrot/wire.h>
#include <foxtrot/key.h>
#include <foxtrot/x509.h>

#include "internal.h"
#include "gettext.h"
#include "keyint.h"

void
gfi_x509_free (struct gf_x509 *x)
{
  size_t i;

  if (x == NULL)
    return;
  for (i = 0; i < x->n; i++)
    free (x->der[i]);
  for (i = 0; i < x->nocsp; i++)
    free (x->ocsp[i]);
  free (x);
}

size_t
gf_x509_chain_length (const gf_key *k)
{
  return k && k->x509 ? k->x509->n : 0;
}

int
gf_x509_chain_cert (const gf_key *k, size_t i, const uint8_t **der, size_t *len)
{
  if (k == NULL || k->x509 == NULL || i >= k->x509->n || der == NULL
      || len == NULL)
    return GF_ERR_INVAL;
  *der = k->x509->der[i];
  *len = k->x509->len[i];
  return GF_OK;
}

size_t
gf_x509_ocsp_count (const gf_key *k)
{
  return k && k->x509 ? k->x509->nocsp : 0;
}

int
gf_x509_ocsp_response (const gf_key *k, size_t i, const uint8_t **der,
                       size_t *len)
{
  if (k == NULL || k->x509 == NULL || i >= k->x509->nocsp || der == NULL
      || len == NULL)
    return GF_ERR_INVAL;
  *der = k->x509->ocsp[i];
  *len = k->x509->ocsplen[i];
  return GF_OK;
}

#ifdef HAVE_X509

#define MAX_DER 16384
#define MAX_OCSP 8
#define MAX_OCSP_LEN 16384
#define OID_SSH_SERVER "1.3.6.1.5.5.7.3.22"
#define OID_SSH_CLIENT "1.3.6.1.5.5.7.3.21"

static int
load_cert (gfb_cert **out, const uint8_t *der, size_t len)
{
  if (len == 0 || len > MAX_DER)
    return GF_ERR_ENCODING;
  return gfb_cert_new (out, der, len);
}

/* The plain SSH public key blob of the key in CRT, for the algorithm ALG.  */
static int
plain_blob (const gfb_cert *crt, enum gf_sigalg alg, uint8_t *buf, size_t cap,
            size_t *outlen)
{
  struct gfb_parts pp;
  enum gf_keytype type, want;
  uint8_t parts[MAX_DER];	/* Nothing in a certificate is longer.  */
  gf_writer w;
  int rc;

  want = alg == GF_SIG_X509_RSA2048_SHA256 ? GF_KEY_RSA
    : alg == GF_SIG_X509_ECDSA_NISTP256 ? GF_KEY_ECDSA_P256
    : GF_KEY_ECDSA_P384;
  rc = gfb_cert_public (crt, &type, &pp, parts, sizeof parts);
  if (rc != GF_OK)
    return rc;
  if (type != want)
    return GF_ERR_UNSUPPORTED;
  gf_writer_init (&w, buf, cap);
  if (type == GF_KEY_RSA)
    {
      gf_wr_cstring (&w, "ssh-rsa");
      gf_wr_mpint (&w, pp.e.data, pp.e.len);
      gf_wr_mpint (&w, pp.n.data, pp.n.len);
    }
  else
    {
      gf_wr_cstring (&w, type == GF_KEY_ECDSA_P256
                     ? "ecdsa-sha2-nistp256" : "ecdsa-sha2-nistp384");
      gf_wr_cstring (&w, type == GF_KEY_ECDSA_P256 ? "nistp256" : "nistp384");
      gf_wr_string (&w, pp.point.data, pp.point.len);
    }
  if (gf_wr_status (&w) != GF_OK)
    return GF_ERR_ENCODING;
  *outlen = w.len;
  return GF_OK;
}

int
gfi_x509_parse (gf_key **out, const uint8_t *blob, size_t len, gf_slice name)
{
  gf_reader r;
  gf_slice a, der;
  uint32_t count, ocsp, i;
  enum gf_sigalg alg = gf_sigalg_from_name ((const char *) name.data, name.len);
  struct gf_x509 *x = NULL;
  gfb_cert *crt = NULL;
  /* "ssh-rsa", and an exponent and a modulus each as long as the policy
     takes, which is the longest a key is here.  */
  uint8_t plain[2 * (GF_RSA_MAX_BITS / 8) + 32];
  size_t plen = 0;
  gf_key *k = NULL;
  uint8_t *copy = NULL;
  int rc;

  if (out == NULL || !gf_sigalg_is_x509 (alg))
    return GF_ERR_UNSUPPORTED;
  rc = gfb_ready ();
  if (rc != GF_OK)
    return rc;
  gf_reader_init (&r, blob, len);
  if (gf_rd_string (&r, &a) != GF_OK || gf_rd_u32 (&r, &count) != GF_OK
      || count < 1 || count > GFI_X509_MAX_CHAIN)
    return GF_ERR_ENCODING;
  x = calloc (1, sizeof *x);
  if (x == NULL)
    return GF_ERR_NOMEM;
  for (i = 0; i < count; i++)
    {
      gfb_cert *c = NULL;

      if (gf_rd_string (&r, &der) != GF_OK)
        goto bad_encoding;
      /* Every certificate must be one.  */
      rc = load_cert (&c, der.data, der.len);
      if (rc != GF_OK)
        goto fail;
      if (i == 0)
        crt = c;
      else
        gfb_cert_free (c);
      x->der[i] = malloc (der.len);
      if (x->der[i] == NULL)
        {
          rc = GF_ERR_NOMEM;
          goto fail;
        }
      memcpy (x->der[i], der.data, der.len);
      x->len[i] = der.len;
      x->n = i + 1;
    }
  /* OCSP responses: well formed, and left alone.  */
  if (gf_rd_u32 (&r, &ocsp) != GF_OK || ocsp > MAX_OCSP)
    goto bad_encoding;
  for (i = 0; i < ocsp; i++)
    {
      if (gf_rd_string (&r, &der) != GF_OK || der.len == 0
          || der.len > MAX_OCSP_LEN)
        goto bad_encoding;
      x->ocsp[i] = malloc (der.len);
      if (x->ocsp[i] == NULL)
        {
          rc = GF_ERR_NOMEM;
          goto fail;
        }
      memcpy (x->ocsp[i], der.data, der.len);
      x->ocsplen[i] = der.len;
      x->nocsp = i + 1;
    }
  if (gf_rd_finish (&r) != GF_OK)
    goto bad_encoding;

  rc = plain_blob (crt, alg, plain, sizeof plain, &plen);
  if (rc != GF_OK)
    goto fail;
  /* The key must be one the policy takes (point on the curve, RSA at least
     2048 bits, odd exponent) and an ECDSA/RSA type that matches the name.  */
  rc = gf_key_from_blob (&k, plain, plen);
  if (rc != GF_OK)
    goto fail;
  copy = malloc (len);
  if (copy == NULL)
    {
      rc = GF_ERR_NOMEM;
      goto fail;
    }
  memcpy (copy, blob, len);
  k->plain = k->blob;
  k->plainlen = k->bloblen;
  k->blob = copy;
  k->bloblen = len;
  k->x509 = x;
  gfb_cert_free (crt);
  *out = k;
  return GF_OK;

bad_encoding:
  rc = GF_ERR_ENCODING;
fail:
  gfb_cert_free (crt);
  gf_key_free (k);
  gfi_x509_free (x);
  return rc;
}

/* ---- keys with a chain ---- */

int
gf_key_with_x509 (const gf_key *key, const uint8_t *const *certs,
                  const size_t *lens, size_t n, gf_key **out)
{
  return gf_key_with_x509_ocsp (key, certs, lens, n, NULL, NULL, 0, out);
}

int
gf_key_with_x509_ocsp (const gf_key *key, const uint8_t *const *certs,
                       const size_t *lens, size_t n,
                       const uint8_t *const *ocsp, const size_t *ocsp_lens,
                       size_t nocsp, gf_key **out)
{
  uint8_t *buf;
  size_t cap = 64, i, pl;
  const char *name;
  gf_writer w;
  gf_key *k = NULL;
  const uint8_t *pb;
  int rc;

  if (key == NULL || certs == NULL || lens == NULL || out == NULL || n < 1
      || n > GFI_X509_MAX_CHAIN || key->priv == NULL || key->cert != NULL
      || key->app != NULL || key->x509 != NULL
      || nocsp > GFI_X509_MAX_OCSP
      || (nocsp > 0 && (ocsp == NULL || ocsp_lens == NULL)))
    return GF_ERR_INVAL;
  switch (key->type)
    {
    case GF_KEY_ECDSA_P256:
      name = "x509v3-ecdsa-sha2-nistp256";
      break;
    case GF_KEY_ECDSA_P384:
      name = "x509v3-ecdsa-sha2-nistp384";
      break;
    case GF_KEY_RSA:
      name = "x509v3-rsa2048-sha256";
      break;
    default:
      return GF_ERR_UNSUPPORTED;
    }
  for (i = 0; i < n; i++)
    {
      if (certs[i] == NULL || lens[i] == 0 || lens[i] > MAX_DER)
        return GF_ERR_INVAL;
      cap += lens[i] + 4;
    }
  for (i = 0; i < nocsp; i++)
    {
      if (ocsp[i] == NULL || ocsp_lens[i] == 0 || ocsp_lens[i] > MAX_OCSP_LEN)
        return GF_ERR_INVAL;
      cap += ocsp_lens[i] + 4;
    }
  buf = malloc (cap);
  if (buf == NULL)
    return GF_ERR_NOMEM;
  gf_writer_init (&w, buf, cap);
  gf_wr_cstring (&w, name);
  gf_wr_u32 (&w, (uint32_t) n);
  for (i = 0; i < n; i++)
    gf_wr_string (&w, certs[i], lens[i]);
  gf_wr_u32 (&w, (uint32_t) nocsp);
  for (i = 0; i < nocsp; i++)
    gf_wr_string (&w, ocsp[i], ocsp_lens[i]);
  if (gf_wr_status (&w) != GF_OK)
    {
      free (buf);
      return GF_ERR_BUFSIZE;
    }
  rc = gf_key_from_blob (&k, buf, w.len);
  free (buf);
  if (rc != GF_OK)
    return rc;
  pb = gf_key_blob (key, &pl);
  if (k->plainlen != pl || memcmp (k->plain, pb, pl) != 0)
    {
      gf_key_free (k);
      return GF_ERR_INVAL;		/* The certificate is for another key.  */
    }
  rc = gfb_privkey_dup (&k->priv, key->priv);
  if (rc != GF_OK)
    {
      gf_key_free (k);
      return rc;
    }
  *out = k;
  return GF_OK;
}

/* ---- trust ---- */

struct gf_x509_trust
{
  gfb_trust *store;
  int require_ocsp;
};

void
gf_x509_trust_require_ocsp (gf_x509_trust *t, int require)
{
  if (t)
    t->require_ocsp = require != 0;
}

int
gf_x509_trust_new (gf_x509_trust **out)
{
  gf_x509_trust *t;
  int rc;

  if (out == NULL)
    return GF_ERR_INVAL;
  t = calloc (1, sizeof *t);
  if (t == NULL)
    return GF_ERR_NOMEM;
  rc = gfb_trust_new (&t->store);
  if (rc != GF_OK)
    {
      free (t);
      return rc;
    }
  *out = t;
  return GF_OK;
}

void
gf_x509_trust_free (gf_x509_trust *t)
{
  if (t == NULL)
    return;
  gfb_trust_free (t->store);
  free (t);
}

int
gf_x509_trust_add_ca (gf_x509_trust *t, const uint8_t *der, size_t len)
{
  if (t == NULL || der == NULL)
    return GF_ERR_INVAL;
  if (len == 0 || len > MAX_DER)
    return GF_ERR_ENCODING;
  return gfb_trust_add_ca (t->store, der, len);
}

int
gf_x509_trust_add_crl (gf_x509_trust *t, const uint8_t *der, size_t len)
{
  if (t == NULL || der == NULL || len == 0 || len > 1048576)
    return GF_ERR_INVAL;
  return gfb_trust_add_crl (t->store, der, len);
}

static int
in_dates (const gfb_cert *c, uint64_t now, const char **why)
{
  int64_t from, until;

  if (gfb_cert_dates (c, &from, &until) != GF_OK)
    {
      *why = _("unreadable validity");
      return 0;
    }
  if (from > 0 && now < (uint64_t) from)
    {
      *why = _("not yet valid");
      return 0;
    }
  /* A date before the epoch is a negative number.  Casting that to uint64_t
     makes it look far in the future, so a certificate that expired in 1969
     would never expire.  */
  if (until != GFB_NO_EXPIRY && (until < 0 || now >= (uint64_t) until))
    {
      *why = _("expired");
      return 0;
    }
  return 1;
}

/* A dNSName from a certificate against a host name: case-blind, and a
   "*." in front covers exactly one label.  */
static int
dns_match (const char *pat, const char *host)
{
  size_t pl = strlen (pat), hl = strlen (host), i;

  if (pl >= 2 && pat[0] == '*' && pat[1] == '.')
    {
      const char *dot = strchr (host, '.');

      if (dot == NULL || dot == host)
        return 0;
      pat += 1;
      pl -= 1;
      host = dot;
      hl = strlen (host);
      /* "*.com" is no wildcard anyone should honour: at least two labels
         must follow the star.  */
      if (strchr (pat + 1, '.') == NULL)
        return 0;
    }
  else if (strchr (pat, '*') != NULL)
    return 0;
  if (pl != hl)
    return 0;
  for (i = 0; i < pl; i++)
    {
      char a = pat[i], b = host[i];

      if (a >= 'A' && a <= 'Z')
        a = (char) (a - 'A' + 'a');
      if (b >= 'A' && b <= 'Z')
        b = (char) (b - 'A' + 'a');
      if (a != b)
        return 0;
    }
  return 1;
}

static int
name_matches (const gfb_cert *crt, const char *name)
{
  unsigned char addr[16];
  int is4 = inet_pton (AF_INET, name, addr) == 1;
  int is6 = !is4 && inet_pton (AF_INET6, name, addr) == 1;
  unsigned i;

  for (i = 0;; i++)
    {
      char buf[513];
      size_t sz = 0;
      int kind = 0;
      enum gfb_next r = gfb_cert_san (crt, i, &kind, buf, sizeof buf - 1, &sz);

      if (r == GFB_NEXT_END)
        break;
      if (r == GFB_NEXT_TOO_LONG)
        continue;
      buf[sz] = '\0';
      if (kind == GF_X509_SAN_DNS && !is4 && !is6 && sz > 0
          && strlen (buf) == sz && dns_match (buf, name))
        return 1;
      if (kind == GF_X509_SAN_IP
          && ((is4 && sz == 4) || (is6 && sz == 16))
          && memcmp (buf, addr, sz) == 0)
        return 1;
    }
  return 0;
}

/* ---- OCSP responses that came with the chain ---- */

/* A response with no nextUpdate is good for this long after thisUpdate.  */
#define OCSP_NO_NEXT_SECONDS (7u * 24 * 3600)

/* Whether RESP is signed for ISSUER by someone who is in date.  The issuer
   itself had its dates checked with the chain's.  */
static int
signed_for (const gfb_ocsp *resp, const gfb_cert *issuer, uint64_t now)
{
  gfb_cert *signer = NULL;
  const char *unused;
  int ok;

  if (gfb_ocsp_verify (resp, issuer, &signer) != GF_OK)
    return 0;
  ok = signer == NULL || in_dates (signer, now, &unused);
  gfb_cert_free (signer);
  return ok;
}

/* The stapled responses of KEY against the chain CRT[0..N-1], whose last
   certificate was issued by CA.  Sets *WHY if the chain fails.  */
static int
check_ocsp (const gf_x509_trust *t, const gf_key *key, gfb_cert *const *crt,
            size_t n, const gfb_cert *ca, uint64_t now, const char **why)
{
  size_t r, i;
  int leaf_good = 0;
  unsigned idx;

  for (r = 0; r < key->x509->nocsp; r++)
    {
      gfb_ocsp *resp = NULL;
      struct gfb_ocsp_single one;

      if (gfb_ocsp_new (&resp, key->x509->ocsp[r], key->x509->ocsplen[r])
          != GF_OK)
        {
          *why = _("bad OCSP response");
          return 0;
        }
      for (idx = 0; idx < 64 && gfb_ocsp_single (resp, idx, &one); idx++)
        for (i = 0; i < n; i++)
          {
            const gfb_cert *issuer = i + 1 < n ? crt[i + 1] : ca;
            const char *bad = NULL;

            if (!gfb_ocsp_covers (resp, idx, crt[i]))
              continue;
            /* It is about this certificate: it has to be right.  */
            if (!signed_for (resp, issuer, now))
              bad = _("bad OCSP response");
            else if (one.this_update <= 0 || now < (uint64_t) one.this_update
                     || (one.next_update > 0
                         ? now >= (uint64_t) one.next_update
                         : now >= (uint64_t) one.this_update
                                  + OCSP_NO_NEXT_SECONDS))
              bad = _("stale OCSP response");
            else if (one.status == GFB_CERT_REVOKED)
              bad = _("revoked");
            else if (one.status != GFB_CERT_GOOD)
              bad = _("OCSP status unknown");
            if (bad != NULL)
              {
                gfb_ocsp_free (resp);
                *why = bad;
                return 0;
              }
            if (i == 0)
              leaf_good = 1;
          }
      gfb_ocsp_free (resp);
    }
  if (t->require_ocsp && !leaf_good)
    {
      *why = _("no OCSP response");
      return 0;
    }
  return 1;
}

int
gf_x509_verify (const gf_x509_trust *t, const gf_key *key, int purpose,
                const char *name, uint64_t now, const char **why)
{
  gfb_cert *crt[GFI_X509_MAX_CHAIN];
  size_t n = 0, i;
  const char *w = NULL;
  enum gfb_chain verdict = GFB_CHAIN_UNTRUSTED;
  const char *oid;
  int r = GF_ERR_HOSTKEY, ok = 0;

  if (why)
    *why = NULL;
  if (t == NULL || key == NULL || key->x509 == NULL
      || (purpose != GF_X509_SERVER && purpose != GF_X509_CLIENT))
    return GF_ERR_INVAL;
  for (i = 0; i < key->x509->n; i++)
    {
      if (load_cert (&crt[i], key->x509->der[i], key->x509->len[i]) != GF_OK)
        {
          w = _("unreadable certificate");
          goto out;
        }
      n++;
    }
  /* Dates by our clock, not the system's, for every certificate and for the
     CA that vouches for the last one.  */
  for (i = 0; i < n; i++)
    if (!in_dates (crt[i], now, &w))
      goto out;
  oid = purpose == GF_X509_SERVER ? OID_SSH_SERVER : OID_SSH_CLIENT;
  if (gfb_trust_verify_chain (t->store, crt, n, oid, &verdict) != GF_OK)
    {
      w = _("chain could not be checked");
      goto out;
    }
  if (verdict != GFB_CHAIN_OK)
    {
      if (verdict == GFB_CHAIN_REVOKED)
        w = _("revoked");
      else if (verdict == GFB_CHAIN_PURPOSE)
        w = _("not for this purpose");
      else if (verdict == GFB_CHAIN_INSECURE)
        w = _("weak algorithm");
      else if (verdict == GFB_CHAIN_UNKNOWN_SIGNER)
        w = _("unknown signer");
      else if (verdict == GFB_CHAIN_NOT_CA)
        w = _("signer is not a CA");
      else
        w = _("chain not trusted");
      goto out;
    }
  /* The CA's dates: some CA in the store that issued the last certificate,
     vouches for the chain by itself and is in its dates.  (The chain was
     found trusted, but perhaps by another certificate of the same CA; time
     was left to us.)  */
  {
    const char *cw = _("no valid CA");
    const gfb_cert *ca;
    size_t pos = 0;

    do
      ca = gfb_trust_issuer (t->store, crt, n, &pos);
    while (ca != NULL && !in_dates (ca, now, &cw));
    if (ca == NULL)
      {
        w = cw;
        goto out;
      }
    /* Revocation by what the server stapled.  */
    if (!check_ocsp (t, key, crt, n, ca, now, &w))
      goto out;
  }
  /* The end certificate's own purposes, if it lists any, must name this one:
     a library may let "any" pass for everything, and here it does not.  */
  {
    int have = 0, mine = 0;
    unsigned idx;

    for (idx = 0;; idx++)
      {
        char eoid[64];
        enum gfb_next er = gfb_cert_purpose (crt[0], idx, eoid, sizeof eoid);

        if (er == GFB_NEXT_END)
          break;
        /* One too long to be any we know counts too, and the list goes on
           after it.  */
        have = 1;
        if (er == GFB_NEXT_OK && strcmp (eoid, oid) == 0)
          mine = 1;
      }
    if (have && !mine)
      {
        w = _("not for this purpose");
        goto out;
      }
  }
  /* The key may sign, if it says what it may do.  */
  if (!gfb_cert_may_sign (crt[0]))
    {
      w = _("key usage lacks digitalSignature");
      goto out;
    }
  if (purpose == GF_X509_SERVER && name != NULL && !name_matches (crt[0], name))
    {
      w = _("name does not match");
      goto out;
    }
  ok = 1;
out:
  for (i = 0; i < n; i++)
    gfb_cert_free (crt[i]);
  if (ok)
    return GF_OK;
  if (why)
    *why = w ? w : _("chain not trusted");
  return r;
}

/* The bytes the control character at S takes, or 0 if there is none there:
   C0 or DEL, or C1 (U+0080 to U+009F, C2 80 to C2 9F in UTF-8).  S ends with
   a NUL.  */
static size_t
control_at (const unsigned char *s)
{
  if (s[0] < 0x20 || s[0] == 0x7f)
    return 1;
  return s[0] == 0xc2 && s[1] >= 0x80 && s[1] <= 0x9f ? 2 : 0;
}

/* Whether the LEN bytes at S, with a NUL after them, can be given out as a
   name: UTF-8, and no control character, the NUL among them.  */
static int
plain_text (const char *s, size_t len)
{
  size_t i;

  for (i = 0; i < len; i++)
    if (control_at ((const unsigned char *) s + i))
      return 0;
  return gf_utf8_valid ((const uint8_t *) s, len);
}

/* OUT, an RFC 4514 string in CAP bytes, with each control character written
   as a backslash and two hex digits for each of its
   bytes, so that a name cannot add a line to a log or send a terminal
   commands.  No library need have done any of it.  */
static int
escape_controls (char *out, size_t cap)
{
  static const char hex[] = "0123456789abcdef";
  size_t len = strlen (out), i = 0, n = 0;
  unsigned char *raw = malloc (len + 1);
  int rc = GF_OK;

  if (raw == NULL)
    return GF_ERR_NOMEM;
  memcpy (raw, out, len + 1);
  while (rc == GF_OK && i < len)
    {
      size_t control = control_at (raw + i);
      size_t end = i + (control ? control : 1);

      for (; rc == GF_OK && i < end; i++)
        if (n + (control ? 3 : 1) >= cap)
          rc = GF_ERR_BUFSIZE;
        else if (control)
          {
            out[n++] = '\\';
            out[n++] = hex[raw[i] >> 4];
            out[n++] = hex[raw[i] & 15];
          }
        else
          out[n++] = (char) raw[i];
    }
  out[n] = '\0';
  free (raw);
  return rc;
}

int
gf_x509_subject (const gf_key *key, char *out, size_t cap)
{
  gfb_cert *crt = NULL;
  int rc;

  if (out == NULL || cap == 0)
    return GF_ERR_INVAL;
  /* No part of a name is left on failure, so that none is printed
     unescaped.  */
  out[0] = '\0';
  if (key == NULL || key->x509 == NULL)
    return GF_ERR_INVAL;
  rc = load_cert (&crt, key->x509->der[0], key->x509->len[0]);
  if (rc != GF_OK)
    return rc;
  rc = gfb_cert_subject (crt, out, cap);
  gfb_cert_free (crt);
  if (rc == GF_OK)
    rc = escape_controls (out, cap);
  if (rc != GF_OK)
    out[0] = '\0';
  return rc;
}

int
gf_x509_san (const gf_key *key, size_t *pos, int *type, char *out, size_t cap)
{
  gfb_cert *crt = NULL;
  int found = 0;

  if (key == NULL || key->x509 == NULL || pos == NULL || type == NULL
      || out == NULL || cap < 2)
    return 0;
  if (load_cert (&crt, key->x509->der[0], key->x509->len[0]) != GF_OK)
    return 0;
  while (!found)
    {
      char buf[512];
      size_t sz = 0;
      int kind = 0;
      enum gfb_next r = gfb_cert_san (crt, (unsigned) *pos, &kind, buf,
                                      sizeof buf - 1, &sz);

      if (r == GFB_NEXT_END)
        break;
      (*pos)++;
      if (r == GFB_NEXT_TOO_LONG)
        continue;
      buf[sz] = '\0';
      /* This is the accessor applications use to map a chain to a user, and
         they log what it gives.  An interior NUL would make the C string a
         prefix of the name (admin\0.attacker.example handed out as
         "admin"); another control character could forge a line or command
         a terminal.  IP addresses are binary.  */
      if (kind != GF_X509_SAN_IP && (sz == 0 || !plain_text (buf, sz)))
        continue;
      if (kind == GF_X509_SAN_IP)
        {
          char text[64];

          if ((sz == 4 && inet_ntop (AF_INET, buf, text, sizeof text))
              || (sz == 16 && inet_ntop (AF_INET6, buf, text, sizeof text)))
            snprintf (buf, sizeof buf, "%s", text);
          else
            continue;
        }
      if (kind != 0 && strlen (buf) + 1 <= cap)
        {
          memcpy (out, buf, strlen (buf) + 1);
          *type = kind;
          found = 1;
        }
    }
  gfb_cert_free (crt);
  return found;
}

#else /* !HAVE_X509 */

int
gfi_x509_parse (gf_key **out, const uint8_t *blob, size_t len, gf_slice name)
{
  (void) out;
  (void) blob;
  (void) len;
  (void) name;
  return GF_ERR_UNAVAILABLE;
}

int
gf_key_with_x509 (const gf_key *key, const uint8_t *const *certs,
                  const size_t *lens, size_t n, gf_key **out)
{
  (void) key;
  (void) certs;
  (void) lens;
  (void) n;
  (void) out;
  return GF_ERR_UNAVAILABLE;
}

int
gf_x509_trust_new (gf_x509_trust **out)
{
  (void) out;
  return GF_ERR_UNAVAILABLE;
}

void
gf_x509_trust_free (gf_x509_trust *t)
{
  (void) t;
}

int
gf_x509_trust_add_ca (gf_x509_trust *t, const uint8_t *der, size_t len)
{
  (void) t;
  (void) der;
  (void) len;
  return GF_ERR_UNAVAILABLE;
}

int
gf_x509_trust_add_crl (gf_x509_trust *t, const uint8_t *der, size_t len)
{
  (void) t;
  (void) der;
  (void) len;
  return GF_ERR_UNAVAILABLE;
}

void
gf_x509_trust_require_ocsp (gf_x509_trust *t, int require)
{
  (void) t;
  (void) require;
}

int
gf_key_with_x509_ocsp (const gf_key *key, const uint8_t *const *certs,
                       const size_t *lens, size_t n, const uint8_t *const *ocsp,
                       const size_t *ocsp_lens, size_t nocsp, gf_key **out)
{
  (void) key;
  (void) certs;
  (void) lens;
  (void) n;
  (void) ocsp;
  (void) ocsp_lens;
  (void) nocsp;
  (void) out;
  return GF_ERR_UNAVAILABLE;
}

int
gf_x509_verify (const gf_x509_trust *t, const gf_key *key, int purpose,
                const char *name, uint64_t now, const char **why)
{
  (void) t;
  (void) key;
  (void) purpose;
  (void) name;
  (void) now;
  (void) why;
  return GF_ERR_UNAVAILABLE;
}

int
gf_x509_subject (const gf_key *key, char *out, size_t cap)
{
  (void) key;
  if (out != NULL && cap > 0)
    out[0] = '\0';
  return GF_ERR_UNAVAILABLE;
}

int
gf_x509_san (const gf_key *key, size_t *pos, int *type, char *out, size_t cap)
{
  (void) key;
  (void) pos;
  (void) type;
  (void) out;
  (void) cap;
  return 0;
}

#endif
