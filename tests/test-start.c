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

/* Nothing in the library starts the crypto library except gf_crypto_start:
   until then whatever needs it says GF_ERR_NOT_STARTED, and nothing is
   quietly left out.  This has to be a program of its own, since the crypto
   library cannot be stopped again.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <gcrypt.h>

#include <foxtrot/agent.h>
#include <foxtrot/auth.h>
#include <foxtrot/authkeys.h>
#include <foxtrot/conn.h>
#include <foxtrot/crypto.h>
#include <foxtrot/kex.h>
#include <foxtrot/key.h>
#include <foxtrot/keyfmt.h>
#include <foxtrot/knownhosts.h>
#include <foxtrot/krl.h>
#include <foxtrot/packet.h>
#include <foxtrot/status.h>

#include "tst-util.h"
#include "vectors-key.h"

/* Whatever was just called must not have started libgcrypt on the way.  */
#define NOT_STARTED(call) \
  do { \
    CHECK_EQ (call, GF_ERR_NOT_STARTED); \
    CHECK (!gcry_control (GCRYCTL_INITIALIZATION_FINISHED_P)); \
  } while (0)

static int
count_identity (void *user, const gf_key *key, gf_slice comment)
{
  (void) key;
  (void) comment;
  ++*(int *) user;
  return 0;
}

static void
test_not_started (void)
{
  uint8_t buf[2048], blob[256], key32[64] = { 0 };
  uint8_t agent[512];
  size_t blen, len, bad = 0, skipped = 0, n;
  gf_key *key = NULL;
  gf_hash_ctx *hash = NULL;
  gf_kex_client *kex = NULL;
  gf_kex_secret secret;
  gf_packet pkt;
  gf_conn *conn = NULL;
  gf_conn_config cc;
  gf_conn_events ev;
  gf_krl *krl = NULL;
  gf_knownhosts *kh = NULL;
  gf_authkeys *ak = NULL;
  int identities = 0;

  blen = tst_unhex (vec_ed_blob, blob, sizeof blob);
  len = strlen (vec_ed_private);

  NOT_STARTED (gf_random (buf, 16));
  NOT_STARTED (gf_hash_compute (GF_HASH_SHA256, "a", 1, buf, 32));
  NOT_STARTED (gf_hash_new (&hash, GF_HASH_SHA256));
  NOT_STARTED (gf_kex_client_start (&kex, GF_KEX_CURVE25519_SHA256, buf, sizeof buf,
                                    &n));
  NOT_STARTED (gf_kex_server_respond (GF_KEX_CURVE25519_SHA256, key32, 32, buf,
                                      sizeof buf, &n, &secret));
  NOT_STARTED (gf_key_generate (&key, GF_KEY_ED25519, 0));
  NOT_STARTED (gf_key_from_blob (&key, blob, blen));
  NOT_STARTED (gf_key_from_text (&key, vec_ed_pub, strlen (vec_ed_pub),
                                 NULL));
  NOT_STARTED (gf_key_from_openssh_private (&key, vec_ed_private, len));
  NOT_STARTED (gf_key_from_pem (&key, "x", 1, NULL));
  NOT_STARTED (gf_key_from_rfc4716 (&key, "x", 1, NULL, 0));
  NOT_STARTED (gf_key_from_ppk (&key, "x", 1, NULL, NULL, 0));

  gf_packet_init (&pkt);
  NOT_STARTED (gf_packet_set_keys (&pkt, GF_DIR_WRITE,
                                   GF_CIPHER_CHACHA20_POLY1305, key32, 64,
                                   NULL, 0, 0));

  memset (&cc, 0, sizeof cc);
  memset (&ev, 0, sizeof ev);
  NOT_STARTED (gf_conn_client_new (&conn, &cc, &ev));

  {
    gf_auth_server_config sc;
    gf_auth_server_events se;
    gf_auth_client_config ac;
    gf_auth_client_events ae;
    gf_auth_server *as = NULL;
    gf_auth_client *ag = NULL;

    memset (&sc, 0, sizeof sc);
    memset (&se, 0, sizeof se);
    memset (&ac, 0, sizeof ac);
    memset (&ae, 0, sizeof ae);
    NOT_STARTED (gf_auth_server_new (&as, &sc, &se));
    NOT_STARTED (gf_auth_client_new (&ag, &ac, &ae));
  }

  /* What reads many entries must fail as a whole, not skip them all.  */
  CHECK_EQ (gf_krl_new (&krl), GF_OK);
  NOT_STARTED (gf_krl_load (krl, (const uint8_t *) "x", 1));
  CHECK_EQ (gf_knownhosts_new (&kh), GF_OK);
  NOT_STARTED (gf_knownhosts_load (kh, vec_ed_pub, strlen (vec_ed_pub), &bad));
  CHECK_EQ (gf_authkeys_new (&ak), GF_OK);
  NOT_STARTED (gf_authkeys_load (ak, vec_ed_pub, strlen (vec_ed_pub), &bad));

  {
    gf_writer w;

    gf_writer_init (&w, agent, sizeof agent);
    gf_wr_u8 (&w, GF_AGENT_IDENTITIES_ANSWER);
    gf_wr_u32 (&w, 1);
    gf_wr_string (&w, blob, blen);
    gf_wr_string (&w, "c", 1);
    NOT_STARTED (gf_agent_identities (agent, w.len, count_identity,
                                      &identities, &skipped));
  }
  CHECK_EQ (identities, 0);

  gf_krl_free (krl);
  gf_knownhosts_free (kh);
  gf_authkeys_free (ak);
}

int
main (void)
{
  uint8_t buf[32];
  gf_key *key = NULL;

  CHECK (strcmp (gf_strerror (GF_ERR_NOT_STARTED), "unknown status") != 0);
  test_not_started ();

  CHECK_EQ (gf_crypto_start ((enum gf_crypto_profile) 0), GF_ERR_INVAL);
  CHECK (!gcry_control (GCRYCTL_INITIALIZATION_FINISHED_P));

  /* An application that initializes libgcrypt itself needs no call to
     gf_crypto_start.  */
  CHECK (gcry_check_version (NULL) != NULL);
  gcry_control (GCRYCTL_DISABLE_SECMEM_WARN);
  gcry_control (GCRYCTL_INITIALIZATION_FINISHED, 0);
  CHECK_EQ (gf_random (buf, sizeof buf), GF_OK);
  CHECK_EQ (gf_key_from_openssh_private (&key, vec_ed_private,
                                         strlen (vec_ed_private)), GF_OK);
  gf_key_free (key);
  CHECK_EQ (gf_crypto_start (GF_CRYPTO_DEFAULT), GF_OK);
  CHECK_EQ (gf_crypto_start (GF_CRYPTO_DEFAULT), GF_OK);

  TST_DONE ();
}
