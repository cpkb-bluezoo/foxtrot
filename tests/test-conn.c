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

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>
#include <foxtrot/conn.h>
#include <foxtrot/ident.h>
#include <foxtrot/packet.h>
#include <foxtrot/kex.h>

#include "tst-pair.h"

#define NKEYS 4
static gf_key *keys[NKEYS];	/* ed25519, p256, p384, rsa.  */

/* The type of the first key, which most tests run on.  The FIPS profile has
   no Ed25519, so there it is a second P-256 key.  */
static enum gf_keytype
first_type (void)
{
  return tst_fips () ? GF_KEY_ECDSA_P256 : GF_KEY_ED25519;
}

static void
make_keys (void)
{
  CHECK_EQ (gf_key_generate (&keys[0], first_type (), 0), GF_OK);
  CHECK_EQ (gf_key_generate (&keys[1], GF_KEY_ECDSA_P256, 0), GF_OK);
  CHECK_EQ (gf_key_generate (&keys[2], GF_KEY_ECDSA_P384, 0), GF_OK);
  CHECK_EQ (gf_key_generate (&keys[3], GF_KEY_RSA, 2048), GF_OK);
}

static gf_conn_config
config (int server, size_t nkeys)
{
  gf_conn_config cfg;

  memset (&cfg, 0, sizeof cfg);
  if (server)
    {
      cfg.host_keys = keys;
      cfg.nhost_keys = nkeys;
    }
  return cfg;
}

static void
expect_established (struct pair *p)
{
  CHECK_EQ (p->cl.established, 1);
  CHECK_EQ (p->sv.established, 1);
  CHECK (gf_conn_is_established (p->cl.c));
  CHECK (gf_conn_is_established (p->sv.c));
  CHECK_EQ (p->cl.closed, 0);
  CHECK_EQ (p->sv.closed, 0);
}

/* Every key exchange method, every cipher, every host key type.  */
static void
test_matrix (void)
{
  static const enum gf_kex all_kexes[] = {
    GF_KEX_CURVE25519_SHA256, GF_KEX_MLKEM768X25519_SHA256,
    GF_KEX_MLKEM768NISTP256_SHA256, GF_KEX_MLKEM1024NISTP384_SHA384,
#ifdef HAVE_SNTRUP761
    GF_KEX_SNTRUP761X25519_SHA512,
#endif
    GF_KEX_ECDH_NISTP256_SHA256, GF_KEX_ECDH_NISTP384_SHA384
  };
  static const enum gf_cipher all_ciphers[] = {
    GF_CIPHER_CHACHA20_POLY1305, GF_CIPHER_AES256_GCM, GF_CIPHER_AES128_GCM
  };
  static const enum gf_sigalg all_sigs[] = {
    GF_SIG_ED25519, GF_SIG_ECDSA_NISTP256, GF_SIG_ECDSA_NISTP384,
    GF_SIG_RSA_SHA2_512, GF_SIG_RSA_SHA2_256
  };
  /* The same lists as the FIPS profile has them.  */
  static const enum gf_kex fips_kexes[] = {
    GF_KEX_MLKEM768NISTP256_SHA256, GF_KEX_MLKEM1024NISTP384_SHA384,
    GF_KEX_ECDH_NISTP256_SHA256, GF_KEX_ECDH_NISTP384_SHA384
  };
  static const enum gf_cipher fips_ciphers[] = {
    GF_CIPHER_AES256_GCM, GF_CIPHER_AES128_GCM
  };
  static const enum gf_sigalg fips_sigs[] = {
    GF_SIG_ECDSA_NISTP256, GF_SIG_ECDSA_NISTP384, GF_SIG_RSA_SHA2_512,
    GF_SIG_RSA_SHA2_256
  };
  int fips = tst_fips ();
  const enum gf_kex *kexes = fips ? fips_kexes : all_kexes;
  const enum gf_cipher *ciphers = fips ? fips_ciphers : all_ciphers;
  const enum gf_sigalg *sigs = fips ? fips_sigs : all_sigs;
  size_t nkexes = fips ? sizeof fips_kexes / sizeof fips_kexes[0]
                       : sizeof all_kexes / sizeof all_kexes[0];
  size_t nciphers = fips ? sizeof fips_ciphers / sizeof fips_ciphers[0]
                         : sizeof all_ciphers / sizeof all_ciphers[0];
  size_t nsigs = fips ? sizeof fips_sigs / sizeof fips_sigs[0]
                      : sizeof all_sigs / sizeof all_sigs[0];
  size_t k, c, s;

  for (k = 0; k < nkexes; k++)
    for (c = 0; c < nciphers; c++)
      {
        /* Cover the signature algorithms alongside, not as a full cube.  */
        s = (k + c) % nsigs;
        {
          struct pair p;
          gf_conn_config cc = config (0, 0), sc = config (1, 4);
          uint8_t m[100], reply[100];
          size_t n;

          cc.prefs.kex = sc.prefs.kex = &kexes[k];
          cc.prefs.nkex = sc.prefs.nkex = 1;
          cc.prefs.ciphers = sc.prefs.ciphers = &ciphers[c];
          cc.prefs.nciphers = sc.prefs.nciphers = 1;
          cc.prefs.sigalgs = &sigs[s];
          cc.prefs.nsigalgs = 1;
          CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
          pair_start (&p);
          pump (&p, 0);
          expect_established (&p);
          if (!p.cl.established)
            {
              pair_free (&p);
              continue;
            }
          CHECK_EQ (p.cl.info.kex, kexes[k]);
          CHECK_EQ (p.cl.info.cipher_c2s, ciphers[c]);
          CHECK_EQ (p.sv.info.cipher_s2c, ciphers[c]);
          CHECK_EQ (p.cl.info.hostkey_alg, sigs[s]);
          CHECK_EQ (p.cl.host_key_calls, 1);
          CHECK (p.cl.info.session_id_len > 0);
          CHECK (p.cl.info.session_id_len == p.sv.info.session_id_len);
          CHECK (memcmp (p.cl.info.session_id, p.sv.info.session_id,
                         p.cl.info.session_id_len) == 0);
          CHECK (gf_key_equal (p.cl.info.host_key, p.sv.info.host_key));
          CHECK (gf_slice_equals (p.cl.info.peer_software, "foxtrot_" VERSION));
          /* The host key's signature of the exchange hash, which is the
             session identifier, is there for both ends to hand on (to an
             agent: agent.h).  */
          CHECK (p.cl.info.host_sig_len > 0);
          CHECK (p.cl.info.host_sig_len == p.sv.info.host_sig_len);
          CHECK (p.cl.info.host_sig_len > 0
                 && memcmp (p.cl.info.host_sig, p.sv.info.host_sig,
                            p.cl.info.host_sig_len) == 0);
          CHECK_EQ (gf_key_verify (p.cl.info.host_key, p.cl.info.hostkey_alg,
                                   p.cl.info.session_id,
                                   p.cl.info.session_id_len,
                                   p.cl.info.host_sig,
                                   p.cl.info.host_sig_len), GF_OK);

          /* Data both ways.  */
          n = mkmsg (m, 94, 100, 7);
          CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, n), GF_OK);
          pump (&p, 0);
          CHECK_EQ (p.sv.nmsgs, 1);
          CHECK (p.sv.nmsgs && msg_is (&p.sv.msgs[0], 94, 100, 7));
          n = mkmsg (reply, 95, 31, 9);
          CHECK_EQ (gf_conn_send (p.sv.c, tst_now, reply, n), GF_OK);
          pump (&p, 0);
          CHECK_EQ (p.cl.nmsgs, 1);
          CHECK (p.cl.nmsgs && msg_is (&p.cl.msgs[0], 95, 31, 9));
          pair_free (&p);
        }
      }
}

/* The same handshake and traffic, delivered a byte at a time and in
   assorted odd sizes.  */
static void
test_chunks (void)
{
  static const size_t chunks[] = { 1, 2, 3, 7, 64, 1000, 4097 };
  size_t i;

  for (i = 0; i < sizeof chunks / sizeof chunks[0]; i++)
    {
      struct pair p;
      gf_conn_config cc = config (0, 0), sc = config (1, 1);
      static uint8_t m[GF_MAX_PAYLOAD];
      size_t n, j;

      CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
      pair_start (&p);
      pump (&p, chunks[i]);
      expect_established (&p);
      for (j = 0; j < 4; j++)
        {
          n = mkmsg (m, 100, j == 3 ? GF_MAX_PAYLOAD : 50 + j * 700, (uint8_t) j);
          CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, n), GF_OK);
        }
      pump (&p, chunks[i]);
      CHECK_EQ (p.sv.nmsgs, 4);
      for (j = 0; j < p.sv.nmsgs; j++)
        CHECK (msg_is (&p.sv.msgs[j], 100, j == 3 ? GF_MAX_PAYLOAD : 50 + j * 700,
                       (uint8_t) j));
      pair_free (&p);
    }
}

static void
traffic (struct pair *p, size_t count, size_t size, uint8_t seed)
{
  uint8_t m[GF_MAX_PAYLOAD];
  size_t i;

  for (i = 0; i < count; i++)
    {
      size_t n = mkmsg (m, 120, size, (uint8_t) (seed + i));

      CHECK_EQ (gf_conn_send (p->cl.c, tst_now, m, n), GF_OK);
      n = mkmsg (m, 121, size, (uint8_t) (seed + i + 1));
      CHECK_EQ (gf_conn_send (p->sv.c, tst_now, m, n), GF_OK);
    }
}

static void
test_rekey (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);
  uint8_t sid[64], sig[GF_SIG_MAX];
  size_t sidlen, siglen, i;

  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  expect_established (&p);
  /* RFC 8308 is announced on the first exchange.  */
  CHECK (p.cl.info.ext_info);
  CHECK (p.sv.info.ext_info);
  pair_authenticate (&p);
  sidlen = p.cl.info.session_id_len;
  memcpy (sid, p.cl.info.session_id, sidlen);
  siglen = p.cl.info.host_sig_len;
  CHECK (siglen > 0 && siglen <= sizeof sig);
  memcpy (sig, p.cl.info.host_sig, siglen);

  /* Rekey by the client, then by the server, with traffic going both ways
     while it happens.  */
  for (i = 0; i < 4; i++)
    {
      struct end *who = i % 2 ? &p.sv : &p.cl;
      uint8_t m[40];
      size_t n;

      CHECK_EQ (gf_conn_rekey (who->c, tst_now), GF_OK);
      /* Sent between KEXINIT and NEWKEYS: held and sent after.  */
      n = mkmsg (m, 130, 40, (uint8_t) i);
      CHECK_EQ (gf_conn_send (who->c, tst_now, m, n), GF_OK);
      n = mkmsg (m, 131, 40, (uint8_t) i);
      CHECK_EQ (gf_conn_send (who == &p.cl ? p.sv.c : p.cl.c, tst_now, m, n),
                GF_OK);
      pump (&p, i < 2 ? 0 : 5);
      CHECK_EQ (p.cl.rekeyed, (int) i + 1);
      CHECK_EQ (p.sv.rekeyed, (int) i + 1);
      CHECK_EQ (p.cl.closed + p.sv.closed, 0);
    }
  CHECK_EQ (p.cl.info.session_id_len, sidlen);
  CHECK (memcmp (p.cl.info.session_id, sid, sidlen) == 0);
  CHECK (memcmp (p.sv.info.session_id, sid, sidlen) == 0);
  /* The signature stays the first exchange's, as the session identifier
     does: still the host key's over it, not over a later hash.  */
  CHECK_EQ (p.cl.info.host_sig_len, siglen);
  CHECK (memcmp (p.cl.info.host_sig, sig, siglen) == 0);
  CHECK_EQ (p.sv.info.host_sig_len, siglen);
  CHECK (memcmp (p.sv.info.host_sig, sig, siglen) == 0);
  CHECK_EQ (gf_key_verify (p.cl.info.host_key, p.cl.info.hostkey_alg, sid,
                           sidlen, p.cl.info.host_sig, p.cl.info.host_sig_len),
            GF_OK);
  /* Every message arrived, in order, once.  */
  CHECK_EQ (p.sv.nmsgs + p.cl.nmsgs, 8);
  CHECK_EQ (p.cl.host_key_calls, 1);
  CHECK (p.cl.info.ext_info);
  CHECK (p.sv.info.ext_info);
  pair_free (&p);
}

/* Limits start rekeys by themselves, and the data keeps flowing.  */
static void
test_automatic_rekey (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);
  size_t i;

  /* By packets.  */
  cc.rekey_packets = sc.rekey_packets = 12;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  pair_authenticate (&p);
  for (i = 0; i < 60; i++)
    {
      traffic (&p, 1, 30, (uint8_t) i);
      pump (&p, 0);
    }
  CHECK (p.cl.rekeyed >= 3);
  CHECK_EQ (p.cl.rekeyed, p.sv.rekeyed);
  CHECK_EQ (p.sv.nmsgs, 60);
  CHECK_EQ (p.cl.nmsgs, 60);
  for (i = 0; i < 60; i++)
    CHECK (msg_is (&p.sv.msgs[i], 120, 30, (uint8_t) i)
           && msg_is (&p.cl.msgs[i], 121, 30, (uint8_t) (i + 1)));
  pair_free (&p);

  /* By bytes.  */
  memset (&cc, 0, sizeof cc);
  cc.rekey_bytes = sc.rekey_bytes = 10000;
  sc.rekey_packets = 0;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  pair_authenticate (&p);
  for (i = 0; i < 20; i++)
    {
      traffic (&p, 1, 2000, (uint8_t) i);
      pump (&p, 0);
    }
  CHECK (p.cl.rekeyed >= 2);
  CHECK_EQ (p.sv.nmsgs, 20);
  pair_free (&p);

  /* By time.  */
  memset (&cc, 0, sizeof cc);
  memset (&sc, 0, sizeof sc);
  sc.host_keys = keys;
  sc.nhost_keys = 1;
  cc.rekey_interval_ns = sc.rekey_interval_ns = 5 * TST_SECOND;
  tst_now = TST_EPOCH;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  expect_established (&p);
  pair_authenticate (&p);
  CHECK (gf_conn_timeout (p.cl.c) > tst_now);
  CHECK (gf_conn_timeout (p.cl.c) < tst_now + 6 * TST_SECOND);
  tst_now += 4 * TST_SECOND;
  CHECK_EQ (gf_conn_on_timeout (p.cl.c, tst_now), GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.rekeyed, 0);
  tst_now += 2 * TST_SECOND;
  CHECK_EQ (gf_conn_on_timeout (p.cl.c, tst_now), GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.rekeyed, 1);
  CHECK_EQ (p.sv.rekeyed, 1);
  pair_free (&p);
}

/* Before the user is authenticated nothing rekeys: not by the clock, and not
   when asked.  OpenSSH's sshd takes a KEXINIT there for a protocol error, so
   a client that sent one at the hour would be cut off, and a rekey is a
   key exchange and a signature that nobody has yet earned.  */
static void
test_no_rekey_before_authentication (void)
{
  struct pair p;
  gf_conn_config cc, sc;

  memset (&cc, 0, sizeof cc);
  memset (&sc, 0, sizeof sc);
  sc.host_keys = keys;
  sc.nhost_keys = 1;
  cc.rekey_interval_ns = sc.rekey_interval_ns = 1 * TST_SECOND;
  tst_now = TST_EPOCH;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  expect_established (&p);
  tst_now += 5 * TST_SECOND;
  /* Due, but not to be started, and not to be waited for in a loop.  */
  CHECK_EQ (gf_conn_timeout (p.cl.c), UINT64_MAX);
  CHECK_EQ (gf_conn_timeout (p.sv.c), UINT64_MAX);
  CHECK_EQ (gf_conn_on_timeout (p.cl.c, tst_now), GF_OK);
  CHECK_EQ (gf_conn_on_timeout (p.sv.c, tst_now), GF_OK);
  CHECK_EQ (p.cl.out.len, 0);
  CHECK_EQ (p.sv.out.len, 0);
  CHECK_EQ (gf_conn_rekey (p.cl.c, tst_now), GF_ERR_STATE);
  CHECK_EQ (gf_conn_rekey (p.sv.c, tst_now), GF_ERR_STATE);
  CHECK_EQ (p.cl.out.len, 0);
  CHECK_EQ (p.cl.closed + p.sv.closed, 0);
  /* Once the layer above says the user is in, what was put off starts.  */
  CHECK_EQ (gf_conn_set_authenticated (p.cl.c), GF_OK);
  CHECK_EQ (gf_conn_set_authenticated (p.sv.c), GF_OK);
  CHECK (gf_conn_timeout (p.cl.c) <= tst_now);
  CHECK_EQ (gf_conn_on_timeout (p.cl.c, tst_now), GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.rekeyed, 1);
  CHECK_EQ (p.sv.rekeyed, 1);
  pair_free (&p);

  /* A client takes a rekey the server starts before it has itself
     authenticated, as OpenSSH's does.  */
  memset (&cc, 0, sizeof cc);
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  expect_established (&p);
  CHECK_EQ (gf_conn_set_authenticated (p.sv.c), GF_OK);
  CHECK_EQ (gf_conn_rekey (p.sv.c, tst_now), GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.rekeyed, 1);
  CHECK_EQ (p.sv.rekeyed, 1);
  CHECK_EQ (p.cl.closed + p.sv.closed, 0);
  pair_free (&p);

  /* Not before the first key exchange has finished.  */
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  CHECK_EQ (gf_conn_set_authenticated (p.cl.c), GF_ERR_STATE);
  CHECK_EQ (gf_conn_set_authenticated (NULL), GF_ERR_INVAL);
  pair_free (&p);
}

static void
test_host_key_refused (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);

  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  p.cl.trust = 0;
  pair_start (&p);
  pump (&p, 0);
  CHECK_EQ (p.cl.established, 0);
  CHECK_EQ (p.cl.closed, 1);
  CHECK_EQ (p.cl.close_error, GF_ERR_HOSTKEY);
  CHECK_EQ (p.cl.close_reason, GF_DISCONNECT_HOST_KEY_NOT_VERIFIABLE);
  CHECK_EQ (p.sv.closed, 1);
  CHECK_EQ (p.sv.close_reason, GF_DISCONNECT_HOST_KEY_NOT_VERIFIABLE);
  CHECK_EQ (gf_conn_receive (p.cl.c, tst_now, (const uint8_t *) "x", 1),
            GF_ERR_HOSTKEY);
  CHECK_EQ (gf_conn_send (p.cl.c, tst_now, (const uint8_t *) "\x32", 1),
            GF_ERR_CLOSED);
  pair_free (&p);

  /* A client with no callback trusts nothing.  */
  pair_no_host_key_callback = 1;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_no_host_key_callback = 0;
  pair_start (&p);
  pump (&p, 0);
  CHECK_EQ (p.cl.established, 0);
  CHECK_EQ (p.cl.close_error, GF_ERR_HOSTKEY);
  pair_free (&p);
}

/* An attacker in the middle can alter the (unencrypted) key exchange
   messages, but the server's signature over the exchange hash covers
   everything, and the client must refuse each alteration.  */
static void
test_tampered_exchange (void)
{
  /* Offsets into the REPLY packet: length (4), padding length (1), type
     (1), then K_S, Q_S and the signature, each a string.  */
  static const char *const what[] = { "host key", "server value", "signature" };
  size_t t;

  for (t = 0; t < 3; t++)
    {
      struct pair p;
      gf_conn_config cc = config (0, 0), sc = config (1, 1);
      size_t pl, padlen, off, ks, qs, sg;
      uint8_t *pkt;

      CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
      pair_start (&p);
      /* Deliver the client's messages so that the server answers, but hold
         the server's reply.  */
      deliver (&p.cl, &p.sv, 0);		/* Identification and KEXINIT.  */
      deliver (&p.sv, &p.cl, 0);		/* The server's, and the client's
					   ECDH_INIT is the answer.  */
      deliver (&p.cl, &p.sv, 0);		/* The server replies.  */
      CHECK (p.sv.out.len > 0);
      pkt = p.sv.out.buf;			/* The REPLY comes first.  */
      pl = (size_t) pkt[0] << 24 | pkt[1] << 16 | pkt[2] << 8 | pkt[3];
      padlen = pkt[4];
      CHECK_EQ (pkt[5], 31);
      ks = 6;
      qs = ks + 4 + ((size_t) pkt[ks] << 24 | pkt[ks + 1] << 16
                     | pkt[ks + 2] << 8 | pkt[ks + 3]);
      sg = qs + 4 + ((size_t) pkt[qs] << 24 | pkt[qs + 1] << 16
                     | pkt[qs + 2] << 8 | pkt[qs + 3]);
      /* A byte of the host key's value and one of the signature's: the
         ECDSA blobs of the FIPS profile have more in front of them than the
         Ed25519 ones.  */
      off = t == 0 ? ks + 4 + (tst_fips () ? 59 : 20)
            : t == 1 ? qs + 4 + 3 : sg + 4 + (tst_fips () ? 40 : 30);
      CHECK (sg + 4 + 10 < 4 + pl - padlen);
      pkt[off] ^= 0x10;
      pump (&p, 0);
      if (p.cl.established)
        fprintf (stderr, "altered %s was accepted\n", what[t]);
      CHECK_EQ (p.cl.established, 0);
      CHECK_EQ (p.cl.closed, 1);
      CHECK (p.cl.close_error == GF_ERR_HOSTKEY
             || p.cl.close_error == GF_ERR_CRYPTO
             || p.cl.close_error == GF_ERR_PROTOCOL);
      CHECK_EQ (p.cl.host_key_calls, 0);	/* Never asked to trust it.  */
      pair_free (&p);
    }
}

/* A rekey must be with the same host key.  */
static void
test_rekey_key_change (void)
{
  struct pair p;
  gf_key *other = NULL, *hk[1];
  gf_conn_config cc = config (0, 0), sc = config (1, 1);

  CHECK_EQ (gf_key_generate (&other, first_type (), 0), GF_OK);
  hk[0] = keys[0];
  sc.host_keys = hk;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  expect_established (&p);
  pair_authenticate (&p);
  hk[0] = other;			/* The server now signs with another key.  */
  CHECK_EQ (gf_conn_rekey (p.sv.c, tst_now), GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.rekeyed, 0);
  CHECK_EQ (p.cl.closed, 1);
  CHECK_EQ (p.cl.close_error, GF_ERR_HOSTKEY);
  pair_free (&p);
  gf_key_free (other);
}

static void
test_services_and_extensions (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);

  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  expect_established (&p);
  /* EXT_INFO: the server's user key algorithms.  */
  CHECK (strstr (p.cl.extension, "server-sig-algs=") != NULL);
  if (!tst_fips ())
    CHECK (strstr (p.cl.extension, "ssh-ed25519") != NULL);
  else
    {
      CHECK (strstr (p.cl.extension, "ecdsa-sha2-nistp256") != NULL);
      CHECK (strstr (p.cl.extension, "ed25519") == NULL);
    }
  CHECK (strstr (p.cl.extension, "rsa-sha2-256") != NULL);
  CHECK (strstr (p.cl.extension, "ssh-rsa,") == NULL);
  /* Plain names only: a certificate is signed for with its key's algorithm,
     and the list is read that way by OpenSSH.  */
  CHECK (strstr (p.cl.extension, "cert") == NULL);
  /* And the two security keys, which users have and hosts do not.  */
  if (!tst_fips ())
    CHECK (strstr (p.cl.extension, "sk-ssh-ed25519@openssh.com") != NULL);
  CHECK (strstr (p.cl.extension, "sk-ecdsa-sha2-nistp256@openssh.com") != NULL);

  CHECK_EQ (gf_conn_request_service (p.sv.c, tst_now, "ssh-userauth"),
            GF_ERR_INVAL);
  CHECK_EQ (gf_conn_request_service (p.cl.c, tst_now, "ssh-userauth"), GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.accepted, 1);
  CHECK (strcmp (p.cl.service, "ssh-userauth") == 0);
  CHECK (strcmp (p.sv.service, "ssh-userauth") == 0);

  /* Traffic helpers.  */
  CHECK_EQ (gf_conn_send_ignore (p.cl.c, tst_now, (const uint8_t *) "pad", 3),
            GF_OK);
  CHECK_EQ (gf_conn_send_debug (p.sv.c, tst_now, 1, "hello"), GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.debug_calls, 1);
  CHECK_EQ (p.sv.nmsgs, 0);

  /* A service we do not offer ends the connection.  */
  CHECK_EQ (gf_conn_request_service (p.cl.c, tst_now, "ssh-connection"),
            GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.sv.closed, 1);
  CHECK_EQ (p.sv.close_reason, GF_DISCONNECT_SERVICE_NOT_AVAILABLE);
  CHECK_EQ (p.cl.closed, 1);
  CHECK_EQ (p.cl.close_reason, GF_DISCONNECT_SERVICE_NOT_AVAILABLE);
  pair_free (&p);
}

static void
test_disconnect (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);

  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  CHECK_EQ (gf_conn_disconnect (p.cl.c, tst_now,
                                GF_DISCONNECT_BY_APPLICATION, "bye"), GF_OK);
  CHECK_EQ (p.cl.closed, 1);
  CHECK_EQ (p.cl.close_error, 0);
  pump (&p, 0);
  CHECK_EQ (p.sv.closed, 1);
  CHECK_EQ (p.sv.close_error, 0);
  CHECK_EQ (p.sv.close_reason, GF_DISCONNECT_BY_APPLICATION);
  CHECK_EQ (gf_conn_disconnect (p.cl.c, tst_now, 11, NULL), GF_ERR_CLOSED);
  pair_free (&p);

  /* A disconnect for another reason is an error to the other side.  */
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  CHECK_EQ (gf_conn_disconnect (p.sv.c, tst_now,
                                GF_DISCONNECT_TOO_MANY_CONNECTIONS, NULL),
            GF_OK);
  pump (&p, 0);
  CHECK_EQ (p.cl.closed, 1);
  CHECK_EQ (p.cl.close_error, GF_ERR_CLOSED);
  CHECK_EQ (p.cl.close_reason, GF_DISCONNECT_TOO_MANY_CONNECTIONS);
  CHECK_EQ (gf_conn_receive (p.cl.c, tst_now, (const uint8_t *) "", 0),
            GF_ERR_CLOSED);
  pair_free (&p);

  /* A description too long for the message does not lose the DISCONNECT:
     the peer still hears the reason.  */
  {
    char longtext[400];

    memset (longtext, 'd', sizeof longtext - 1);
    longtext[sizeof longtext - 1] = '\0';
    CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
    pair_start (&p);
    pump (&p, 0);
    CHECK_EQ (gf_conn_disconnect (p.sv.c, tst_now,
                                  GF_DISCONNECT_TOO_MANY_CONNECTIONS, longtext),
              GF_OK);
    pump (&p, 0);
    CHECK_EQ (p.cl.closed, 1);
    CHECK_EQ (p.cl.close_reason, GF_DISCONNECT_TOO_MANY_CONNECTIONS);
    pair_free (&p);
  }
}

static void
test_timeouts (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);

  tst_now = TST_EPOCH;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  CHECK_EQ (gf_conn_timeout (p.cl.c), UINT64_MAX);
  pair_start (&p);
  /* The server never hears from the client.  */
  CHECK_EQ (gf_conn_timeout (p.sv.c), tst_now + 60 * TST_SECOND);
  CHECK_EQ (gf_conn_on_timeout (p.sv.c, tst_now + 59 * TST_SECOND), GF_OK);
  CHECK_EQ (gf_conn_on_timeout (p.sv.c, tst_now + 60 * TST_SECOND), GF_ERR_TIMEOUT);
  CHECK_EQ (p.sv.closed, 1);
  CHECK_EQ (p.sv.close_error, GF_ERR_TIMEOUT);
  CHECK_EQ (gf_conn_timeout (p.sv.c), UINT64_MAX);
  pair_free (&p);

  /* A rekey the peer does not answer.  */
  memset (&cc, 0, sizeof cc);
  cc.kex_timeout_ns = 2 * TST_SECOND;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  pump (&p, 0);
  expect_established (&p);
  pair_authenticate (&p);
  CHECK_EQ (gf_conn_rekey (p.cl.c, tst_now), GF_OK);
  CHECK_EQ (gf_conn_timeout (p.cl.c), tst_now + 2 * TST_SECOND);
  p.cl.out.len = 0;			/* Lost.  */
  CHECK_EQ (gf_conn_on_timeout (p.cl.c, tst_now + 2 * TST_SECOND + 1), GF_ERR_TIMEOUT);
  CHECK_EQ (p.cl.closed, 1);
  pair_free (&p);
}

/* A duration too long to add to the time means never: it must not wrap
   round to a deadline in the past.  */
static void
test_endless_timeouts (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);
  uint64_t later = TST_EPOCH + 1000000 * TST_SECOND;

  tst_now = TST_EPOCH;
  cc.kex_timeout_ns = sc.kex_timeout_ns = UINT64_MAX;
  cc.rekey_interval_ns = sc.rekey_interval_ns = UINT64_MAX;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  pair_start (&p);
  CHECK_EQ (gf_conn_timeout (p.sv.c), UINT64_MAX);
  CHECK_EQ (gf_conn_on_timeout (p.sv.c, later), GF_OK);
  pump (&p, 0);
  expect_established (&p);
  pair_authenticate (&p);
  CHECK_EQ (gf_conn_timeout (p.cl.c), UINT64_MAX);
  CHECK_EQ (gf_conn_on_timeout (p.cl.c, later), GF_OK);
  CHECK_EQ (p.cl.out.len, 0);		/* No rekey was started.  */
  pair_free (&p);
}

/* A public copy of KEY, as a server has whose private key is elsewhere.  */
static gf_key *
public_of (const gf_key *key)
{
  gf_key *pub = NULL;
  size_t n;
  const uint8_t *b = gf_key_blob (key, &n);

  CHECK_EQ (gf_key_from_blob (&pub, b, n), GF_OK);
  CHECK (!gf_key_has_private (pub));
  return pub;
}

/* A pair whose server has only the public half of host key I and, if the
   client is to think about it, asks later.  Started and pumped.  */
static void
deferred_pair (struct pair *p, gf_conn_config *cc, gf_conn_config *sc,
               gf_key *const *hk, size_t i, int sign_mode, int later)
{
  tst_now = TST_EPOCH;
  *cc = config (0, 0);
  *sc = config (1, 1);
  sc->host_keys = hk;
  CHECK_EQ (pair_new (p, cc, sc), GF_OK);
  p->sv.signer = keys[i];
  p->sv.sign_mode = sign_mode;
  p->cl.later = later;
  pair_start (p);
  pump (p, 0);
}

/* Messages still cross, both ways.  */
static void
check_traffic (struct pair *p)
{
  uint8_t m[100];
  size_t n = mkmsg (m, 80, sizeof m, 9), before = p->sv.nmsgs;

  CHECK_EQ (gf_conn_send (p->cl.c, tst_now, m, n), GF_OK);
  CHECK_EQ (gf_conn_send (p->sv.c, tst_now, m, n), GF_OK);
  pump (p, 0);
  CHECK_EQ (p->sv.nmsgs, before + 1);
}

/* The host key signs elsewhere, in its own time.  */
static void
test_sign_later (void)
{
  size_t i;

  for (i = 0; i < NKEYS; i++)
    {
      struct pair p;
      gf_conn_config cc, sc;
      gf_key *pub = public_of (keys[i]);
      gf_key *hk[1] = { pub };
      uint8_t junk[GF_SIG_MAX + 1] = { 0 };
      uint8_t m[64];
      size_t n = mkmsg (m, 80, sizeof m, 3);

      deferred_pair (&p, &cc, &sc, hk, i, 0, 0);
      CHECK_EQ (p.sv.sign_calls, 1);
      CHECK_EQ (p.cl.established, 0);
      CHECK_EQ (p.sv.established, 0);
      CHECK_EQ (gf_conn_timeout (p.sv.c), tst_now + 60 * TST_SECOND);
      /* Answers that are not answers leave it waiting.  */
      CHECK_EQ (gf_conn_sign_respond (p.sv.c, tst_now, junk, 0), GF_ERR_INVAL);
      CHECK_EQ (gf_conn_sign_respond (p.sv.c, tst_now, junk, sizeof junk),
                GF_ERR_INVAL);
      CHECK_EQ (gf_conn_host_key_respond (p.sv.c, tst_now, GF_HOSTKEY_TRUST),
                GF_ERR_STATE);
      CHECK_EQ (gf_conn_sign_respond (p.cl.c, tst_now, junk, 8), GF_ERR_STATE);
      CHECK_EQ (end_sign_answer (&p.sv, keys[i]), GF_OK);
      CHECK_EQ (gf_conn_sign_fail (p.sv.c, tst_now), GF_ERR_STATE);
      pump (&p, 0);
      expect_established (&p);
      check_traffic (&p);

      /* A rekey asks again; what is sent meanwhile is held and arrives.  */
      pair_authenticate (&p);
      CHECK_EQ (gf_conn_rekey (p.cl.c, tst_now), GF_OK);
      pump (&p, 0);
      CHECK_EQ (p.sv.sign_calls, 2);
      CHECK_EQ (p.sv.rekeyed, 0);
      CHECK_EQ (gf_conn_send (p.sv.c, tst_now, m, n), GF_OK);
      CHECK_EQ (p.sv.out.len, 0);
      CHECK_EQ (end_sign_answer (&p.sv, keys[i]), GF_OK);
      pump (&p, 0);
      CHECK_EQ (p.sv.rekeyed, 1);
      CHECK_EQ (p.cl.rekeyed, 1);
      CHECK (p.cl.nmsgs > 0 && msg_is (&p.cl.msgs[p.cl.nmsgs - 1], 80,
                                       sizeof m, 3));
      check_traffic (&p);
      pair_free (&p);
      gf_key_free (pub);
    }
}

static void
test_sign_answers (void)
{
  struct pair p;
  gf_conn_config cc, sc;
  gf_key *pub = public_of (keys[0]);
  gf_key *hk[1] = { pub };
  gf_conn_events ev;
  struct end e;
  gf_conn *c = NULL;

  /* Answered from inside the event.  */
  deferred_pair (&p, &cc, &sc, hk, 0, 1, 0);
  expect_established (&p);
  pair_free (&p);

  /* The event says it cannot.  */
  deferred_pair (&p, &cc, &sc, hk, 0, 2, 0);
  CHECK_EQ (p.sv.closed, 1);
  CHECK_EQ (p.sv.close_error, GF_ERR_HANDLER);
  CHECK_EQ (p.cl.close_reason, GF_DISCONNECT_KEY_EXCHANGE_FAILED);
  pair_free (&p);

  /* The answer says it could not.  */
  deferred_pair (&p, &cc, &sc, hk, 0, 0, 0);
  CHECK_EQ (gf_conn_sign_fail (p.sv.c, tst_now), GF_ERR_HANDLER);
  CHECK_EQ (p.sv.closed, 1);
  CHECK_EQ (gf_conn_sign_fail (p.sv.c, tst_now), GF_ERR_CLOSED);
  pair_free (&p);

  /* A signature by some other key is not sent.  */
  deferred_pair (&p, &cc, &sc, hk, 0, 0, 0);
  {
    gf_key *other = NULL;

    CHECK_EQ (gf_key_generate (&other, first_type (), 0), GF_OK);
    CHECK_EQ (end_sign_answer (&p.sv, other), GF_ERR_CRYPTO);
    gf_key_free (other);
  }
  CHECK_EQ (p.sv.closed, 1);
  pump (&p, 0);
  CHECK_EQ (p.cl.established, 0);
  CHECK_EQ (p.cl.host_key_calls, 0);
  pair_free (&p);

  /* Nobody answers: the key exchange's time runs out.  */
  deferred_pair (&p, &cc, &sc, hk, 0, 0, 0);
  CHECK_EQ (gf_conn_on_timeout (p.sv.c, tst_now + 60 * TST_SECOND),
            GF_ERR_TIMEOUT);
  CHECK_EQ (gf_conn_sign_fail (p.sv.c, tst_now), GF_ERR_CLOSED);
  pair_free (&p);

  /* Without a signer a public key is no host key.  */
  memset (&e, 0, sizeof e);
  ev = end_events (&e);
  CHECK_EQ (gf_conn_server_new (&c, &sc, &ev), GF_ERR_INVAL);
  gf_key_free (pub);
}

/* The client thinks about the host key while the server carries on.  */
static void
test_host_key_later (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);
  size_t chunk;

  for (chunk = 0; chunk < 2; chunk++)
    {
      tst_now = TST_EPOCH;
      CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
      p.cl.later = 1;
      pair_start (&p);
      /* The server's NEWKEYS and EXT_INFO arrive, a byte at a time or all
         at once, before the answer: they wait.  */
      pump (&p, chunk);
      CHECK_EQ (p.cl.host_key_calls, 1);
      CHECK_EQ (p.cl.established, 0);
      CHECK_EQ (p.cl.closed, 0);
      CHECK_EQ (p.cl.out.len, 0);	/* No NEWKEYS yet.  */
      CHECK_EQ (gf_conn_host_key_respond (p.cl.c, tst_now, GF_HOSTKEY_LATER),
                GF_ERR_INVAL);
      CHECK_EQ (gf_conn_host_key_respond (p.cl.c, tst_now, GF_HOSTKEY_TRUST),
                GF_OK);
      CHECK_EQ (p.cl.established, 1);
      CHECK (p.cl.extension[0] != '\0');
      pump (&p, chunk);
      expect_established (&p);
      CHECK_EQ (gf_conn_host_key_respond (p.cl.c, tst_now, GF_HOSTKEY_TRUST),
                GF_ERR_STATE);
      check_traffic (&p);
      pair_free (&p);
    }

  /* No.  */
  tst_now = TST_EPOCH;
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  p.cl.later = 1;
  pair_start (&p);
  pump (&p, 0);
  CHECK_EQ (gf_conn_host_key_respond (p.cl.c, tst_now, GF_HOSTKEY_REFUSE),
            GF_ERR_HOSTKEY);
  CHECK_EQ (p.cl.closed, 1);
  CHECK_EQ (p.cl.established, 0);
  pump (&p, 0);
  CHECK_EQ (p.sv.close_reason, GF_DISCONNECT_HOST_KEY_NOT_VERIFIABLE);
  pair_free (&p);

  /* Both answers from inside the event.  */
  for (chunk = 0; chunk < 2; chunk++)
    {
      CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
      p.cl.later = p.cl.answer_inside = 1;
      p.cl.trust = chunk == 0;
      pair_start (&p);
      pump (&p, 0);
      CHECK_EQ (p.cl.established, chunk == 0);
      CHECK_EQ (p.cl.closed, chunk != 0);
      pair_free (&p);
    }

  /* Too long, and too much held.  */
  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  p.cl.later = 1;
  pair_start (&p);
  pump (&p, 0);
  CHECK_EQ (gf_conn_on_timeout (p.cl.c, tst_now + 60 * TST_SECOND),
            GF_ERR_TIMEOUT);
  pair_free (&p);

  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  p.cl.later = 1;
  pair_start (&p);
  pump (&p, 0);
  {
    static uint8_t flood[65536];
    int i, r = GF_OK;

    for (i = 0; i < 5 && r == GF_OK; i++)
      r = gf_conn_receive (p.cl.c, tst_now, flood, sizeof flood);
    CHECK_EQ (r, GF_ERR_RANGE);
    CHECK (i >= 4);
  }
  CHECK_EQ (p.cl.closed, 1);
  pair_free (&p);
}

static void
test_misuse (void)
{
  struct pair p;
  gf_conn_config cc = config (0, 0), sc = config (1, 1);
  uint8_t m[GF_MAX_PAYLOAD + 10];

  CHECK_EQ (pair_new (&p, &cc, &sc), GF_OK);
  CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, 10), GF_ERR_STATE);
  CHECK_EQ (gf_conn_receive (p.cl.c, tst_now, m, 10), GF_ERR_STATE);
  pair_start (&p);
  CHECK_EQ (gf_conn_start (p.cl.c, tst_now), GF_ERR_STATE);
  CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, 10), GF_ERR_STATE);
  pump (&p, 0);
  expect_established (&p);
  m[0] = 49;
  CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, 10), GF_ERR_INVAL);
  m[0] = 60;
  CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, 0), GF_ERR_INVAL);
  CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, GF_MAX_PAYLOAD + 1),
            GF_ERR_RANGE);
  CHECK_EQ (gf_conn_send (p.cl.c, tst_now, m, GF_MAX_PAYLOAD), GF_OK);
  pair_free (&p);

  /* A server needs host keys; both ends need the write and message
     callbacks.  */
  {
    gf_conn *c;
    gf_conn_events ev;
    struct end e;
    gf_conn_config bare = config (1, 0);

    memset (&e, 0, sizeof e);
    ev = end_events (&e);
    CHECK_EQ (gf_conn_server_new (&c, &bare, &ev), GF_ERR_INVAL);
    ev.message = NULL;
    CHECK_EQ (gf_conn_client_new (&c, &cc, &ev), GF_ERR_INVAL);
  }
}

int
main (void)
{
  gf_crypto_start (GF_CRYPTO_DEFAULT);
  make_keys ();
  test_matrix ();
  test_chunks ();
  test_rekey ();
  test_no_rekey_before_authentication ();
  test_automatic_rekey ();
  test_host_key_refused ();
  test_tampered_exchange ();
  test_rekey_key_change ();
  test_services_and_extensions ();
  test_disconnect ();
  test_timeouts ();
  test_endless_timeouts ();
  test_sign_later ();
  test_sign_answers ();
  test_host_key_later ();
  test_misuse ();
  {
    int i;

    for (i = 0; i < 4; i++)
      gf_key_free (keys[i]);
  }
  TST_DONE ();
}
