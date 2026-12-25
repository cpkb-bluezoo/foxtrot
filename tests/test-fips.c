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

/* The FIPS profile: what it offers, what it refuses, and that what it
   offers works.  Skipped where the profile cannot be had; with
   GF_EXPECT_FIPS set in the environment that is a failure.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>
#include <foxtrot/policy.h>
#include <foxtrot/kex.h>
#include <foxtrot/kexinit.h>
#include <foxtrot/packet.h>
#include <foxtrot/key.h>
#include <foxtrot/wire.h>
#include <foxtrot/agent.h>

#include "tst-util.h"

static int
kex_approved (enum gf_kex k)
{
  return k == GF_KEX_MLKEM768NISTP256_SHA256
    || k == GF_KEX_MLKEM1024NISTP384_SHA384
    || k == GF_KEX_ECDH_NISTP256_SHA256 || k == GF_KEX_ECDH_NISTP384_SHA384;
}

static int
sig_approved (enum gf_sigalg a)
{
  enum gf_sigalg base = gf_sigalg_base (a);

  return base != GF_SIG_ED25519 && base != GF_SIG_SK_ED25519;
}

static void
test_policy (void)
{
  const enum gf_kex *kex;
  const enum gf_sigalg *sig;
  const enum gf_cipher *ciph;
  size_t n, i;
  int v;

  kex = gf_policy_default_kex (&n);
  CHECK_EQ (n, 4);
  for (i = 0; i < n; i++)
    CHECK (kex_approved (kex[i]));
  sig = gf_policy_default_sigalgs (&n);
  CHECK (n > 0);
  for (i = 0; i < n; i++)
    CHECK (sig_approved (sig[i]));
  sig = gf_policy_user_sigalgs (&n);
  CHECK (n > 0);
  for (i = 0; i < n; i++)
    CHECK (sig_approved (sig[i]));
  ciph = gf_policy_default_ciphers (&n);
  CHECK_EQ (n, 2);
  for (i = 0; i < n; i++)
    CHECK (ciph[i] != GF_CIPHER_CHACHA20_POLY1305);

  /* A name the profile has no use for is a name it does not know.  */
  for (v = GF_KEX_CURVE25519_SHA256; v <= GF_KEX_ECDH_NISTP384_SHA384; v++)
    {
      const char *name = gf_kex_name ((enum gf_kex) v);

      CHECK_EQ (gf_kex_from_name (name, strlen (name)),
                kex_approved ((enum gf_kex) v) ? v : 0);
    }
  for (v = GF_SIG_ED25519; v <= GF_SIG_X509_RSA2048_SHA256; v++)
    {
      const char *name = gf_sigalg_name ((enum gf_sigalg) v);

      CHECK_EQ (gf_sigalg_from_name (name, strlen (name)),
                sig_approved ((enum gf_sigalg) v) ? v : 0);
    }
  for (v = GF_CIPHER_CHACHA20_POLY1305; v <= GF_CIPHER_AES128_GCM; v++)
    {
      const char *name = gf_cipher_name ((enum gf_cipher) v);

      CHECK_EQ (gf_cipher_from_name (name, strlen (name)),
                v == GF_CIPHER_CHACHA20_POLY1305 ? 0 : v);
    }
}

/* A list of the application's own cannot bring back what is left out.  */
static void
test_kexinit (void)
{
  static const enum gf_kex x25519[] = { GF_KEX_CURVE25519_SHA256 };
  static const enum gf_kex hybrid[] = { GF_KEX_MLKEM768X25519_SHA256 };
  static const enum gf_sigalg ed[] = { GF_SIG_ED25519 };
  static const enum gf_cipher chacha[] = { GF_CIPHER_CHACHA20_POLY1305 };
  struct gf_kex_prefs p;
  uint8_t buf[4096];
  size_t n;

  CHECK_EQ (gf_kexinit_make (buf, sizeof buf, &n, 0, 1, NULL), GF_OK);
  memset (&p, 0, sizeof p);
  p.kex = x25519;
  p.nkex = 1;
  CHECK_EQ (gf_kexinit_make (buf, sizeof buf, &n, 0, 1, &p),
            GF_ERR_UNSUPPORTED);
  p.kex = hybrid;
  CHECK_EQ (gf_kexinit_make (buf, sizeof buf, &n, 0, 1, &p),
            GF_ERR_UNSUPPORTED);
  memset (&p, 0, sizeof p);
  p.sigalgs = ed;
  p.nsigalgs = 1;
  CHECK_EQ (gf_kexinit_make (buf, sizeof buf, &n, 0, 1, &p),
            GF_ERR_UNSUPPORTED);
  memset (&p, 0, sizeof p);
  p.ciphers = chacha;
  p.nciphers = 1;
  CHECK_EQ (gf_kexinit_make (buf, sizeof buf, &n, 0, 1, &p),
            GF_ERR_UNSUPPORTED);
}

static void
test_kex (void)
{
  int v;

  for (v = GF_KEX_CURVE25519_SHA256; v <= GF_KEX_ECDH_NISTP384_SHA384; v++)
    {
      enum gf_kex kex = (enum gf_kex) v;
      gf_kex_client *c = NULL;
      gf_kex_secret kc, ks;
      static uint8_t init[2048], reply[2048];
      size_t ilen = 0, rlen = 0;

      if (!kex_approved (kex))
        {
          CHECK_EQ (gf_kex_client_start (&c, kex, init, sizeof init, &ilen),
                    GF_ERR_UNSUPPORTED);
          memset (init, 0, sizeof init);
          CHECK_EQ (gf_kex_server_respond (kex, init, gf_kex_init_len (kex),
                                           reply, sizeof reply, &rlen, &ks),
                    GF_ERR_UNSUPPORTED);
          continue;
        }
      CHECK_EQ (gf_kex_client_start (&c, kex, init, sizeof init, &ilen),
                GF_OK);
      CHECK_EQ (gf_kex_server_respond (kex, init, ilen, reply, sizeof reply,
                                       &rlen, &ks), GF_OK);
      CHECK_EQ (gf_kex_client_finish (c, reply, rlen, &kc), GF_OK);
      CHECK (kc.len == ks.len && memcmp (kc.data, ks.data, kc.len) == 0);
      gf_kex_client_free (c);
    }
}

struct got
{
  int count;
  uint8_t last;
};

static int
on_packet (void *user, const uint8_t *payload, size_t len)
{
  struct got *g = user;

  g->count++;
  g->last = len > 1 ? payload[1] : 0;
  return 0;
}

static void
test_ciphers (void)
{
  static const uint8_t key[64] = { 1, 2, 3 }, iv[12] = { 4, 5, 6 };
  int v;

  for (v = GF_CIPHER_CHACHA20_POLY1305; v <= GF_CIPHER_AES128_GCM; v++)
    {
      enum gf_cipher c = (enum gf_cipher) v;
      gf_packet w, r;
      struct got g = { 0, 0 };
      int i, rc;

      gf_packet_init (&w);
      gf_packet_init (&r);
      rc = gf_packet_set_keys (&w, GF_DIR_WRITE, c, key, gf_cipher_key_len (c),
                               iv, gf_cipher_iv_len (c), 1);
      if (c == GF_CIPHER_CHACHA20_POLY1305)
        CHECK_EQ (rc, GF_ERR_UNSUPPORTED);
      else
        {
          CHECK_EQ (rc, GF_OK);
          CHECK_EQ (gf_packet_set_keys (&r, GF_DIR_READ, c, key,
                                        gf_cipher_key_len (c), iv,
                                        gf_cipher_iv_len (c), 1), GF_OK);
          /* Several, for the nonce to move on from each to the next.  */
          for (i = 0; i < 3; i++)
            {
              uint8_t payload[32] = { 2 }, out[256], *p = out;
              size_t n = 0;

              payload[1] = (uint8_t) i;
              CHECK_EQ (gf_packet_send (&w, payload, sizeof payload, out,
                                        sizeof out, &n), GF_OK);
              CHECK_EQ (gf_packet_receive (&r, &p, &n, on_packet, &g), GF_OK);
              CHECK_EQ (g.count, i + 1);
              CHECK_EQ (g.last, i);
            }
        }
      gf_packet_wipe (&w);
      gf_packet_wipe (&r);
    }
}

static void
test_keys (void)
{
  static const struct
  {
    enum gf_keytype type;
    unsigned bits;
    enum gf_sigalg alg;
  } v[] = {
    { GF_KEY_ECDSA_P256, 0, GF_SIG_ECDSA_NISTP256 },
    { GF_KEY_ECDSA_P384, 0, GF_SIG_ECDSA_NISTP384 },
    { GF_KEY_RSA, 3072, GF_SIG_RSA_SHA2_512 }
  };
  static const uint8_t msg[] = "a message";
  uint8_t sig[GF_SIG_MAX];
  gf_key *k = NULL;
  size_t n, len, i;

  for (i = 0; i < sizeof v / sizeof v[0]; i++)
    {
      CHECK_EQ (gf_key_generate (&k, v[i].type, v[i].bits), GF_OK);
      if (k == NULL)
        continue;
      CHECK_EQ (gf_key_sign (k, v[i].alg, msg, sizeof msg, sig, sizeof sig,
                             &len), GF_OK);
      CHECK_EQ (gf_key_verify (k, v[i].alg, msg, sizeof msg, sig, len), GF_OK);
      gf_key_free (k);
      k = NULL;
    }
  /* An Ed25519 key can be held, and used for nothing.  */
  CHECK_EQ (gf_key_generate (&k, GF_KEY_ED25519, 0), GF_OK);
  if (k != NULL)
    {
      (void) gf_key_sigalgs (k, &n);
      CHECK_EQ (n, 0);
      CHECK_EQ (gf_key_sign (k, GF_SIG_ED25519, msg, sizeof msg, sig,
                             sizeof sig, &len), GF_ERR_UNSUPPORTED);
      memset (sig, 0, sizeof sig);
      CHECK_EQ (gf_key_verify (k, GF_SIG_ED25519, msg, sizeof msg, sig, 83),
                GF_ERR_UNSUPPORTED);
      /* Written out and read back: it loads, though it cannot sign to prove
         its halves agree.  */
      {
        static char pem[4096];
        gf_key *back = NULL;

        CHECK_EQ (gf_key_to_openssh_private (k, pem, sizeof pem, &len), GF_OK);
        CHECK_EQ (gf_key_from_openssh_private (&back, pem, len), GF_OK);
        CHECK (back != NULL && gf_key_equal (back, k));
        gf_key_free (back);
      }
      gf_key_free (k);
    }
}

/* The calls that only write a request or a signature for someone else to
   make or check refuse Ed25519 too.  */
static void
test_elsewhere (void)
{
  static const uint8_t msg[] = "a message", raw[64];
  uint8_t blob[128], out[512];
  const uint8_t *kb;
  gf_key *ed = NULL, *ec = NULL, *sk = NULL;
  gf_writer w;
  size_t n, len;

  CHECK_EQ (gf_key_generate (&ed, GF_KEY_ED25519, 0), GF_OK);
  CHECK_EQ (gf_key_generate (&ec, GF_KEY_ECDSA_P256, 0), GF_OK);
  if (ed == NULL || ec == NULL)
    return;
  CHECK_EQ (gf_agent_sign_request (ed, GF_SIG_ED25519, msg, sizeof msg, out,
                                   sizeof out, &len), GF_ERR_UNSUPPORTED);
  CHECK_EQ (gf_agent_sign_request (ec, GF_SIG_ECDSA_NISTP256, msg, sizeof msg,
                                   out, sizeof out, &len), GF_OK);

  /* A security key's public half: the key on the token is Ed25519.  */
  kb = gf_key_blob (ed, &n);
  gf_writer_init (&w, blob, sizeof blob);
  gf_wr_cstring (&w, "sk-ssh-ed25519@openssh.com");
  gf_wr_string (&w, kb + n - 32, 32);
  gf_wr_cstring (&w, "ssh:");
  CHECK_EQ (gf_key_from_blob (&sk, blob, w.len), GF_OK);
  if (sk != NULL)
    CHECK_EQ (gf_sk_signature_pack (sk, GF_SIG_SK_ED25519, raw, sizeof raw, 1,
                                    1, out, sizeof out, &len),
              GF_ERR_UNSUPPORTED);
  gf_key_free (sk);
  gf_key_free (ed);
  gf_key_free (ec);
}

int
main (void)
{
  int rc = gf_crypto_start (GF_CRYPTO_FIPS);

  if (rc == GF_ERR_UNSUPPORTED && getenv ("GF_EXPECT_FIPS") == NULL)
    return 77;
  CHECK_EQ (rc, GF_OK);
  CHECK_EQ (gf_crypto_active_profile (), GF_CRYPTO_FIPS);
  /* Once running, it is found running.  */
  CHECK_EQ (gf_crypto_start (GF_CRYPTO_DEFAULT), GF_OK);
  CHECK_EQ (gf_crypto_active_profile (), GF_CRYPTO_FIPS);
  test_policy ();
  test_kexinit ();
  test_kex ();
  test_ciphers ();
  test_keys ();
  test_elsewhere ();
  TST_DONE ();
}
