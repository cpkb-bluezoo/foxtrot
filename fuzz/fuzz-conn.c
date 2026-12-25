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

#include <stdlib.h>
#include <string.h>

#include <foxtrot/status.h>
#include <foxtrot/crypto.h>
#include <foxtrot/key.h>
#include <foxtrot/conn.h>

#include "fuzz-common.h"

static gf_key *hostkey, *hostpub;
static enum gf_sigalg host_alg;

/* The answer the transport is waiting for, if any.  */
static int later, asked;
static uint8_t to_sign[64];
static size_t to_sign_len;

int
LLVMFuzzerInitialize (int *argc, char ***argv)
{
  (void) argc;
  (void) argv;
  gf_crypto_start (GF_CRYPTO_DEFAULT);
  /* The FIPS profile has no Ed25519.  */
  if (gf_crypto_active_profile () == GF_CRYPTO_FIPS)
    host_alg = GF_SIG_ECDSA_NISTP256;
  else
    host_alg = GF_SIG_ED25519;
  if (gf_key_generate (&hostkey, host_alg == GF_SIG_ED25519
                       ? GF_KEY_ED25519 : GF_KEY_ECDSA_P256, 0) != GF_OK)
    abort ();
  {
    size_t n;
    const uint8_t *blob = gf_key_blob (hostkey, &n);

    if (gf_key_from_blob (&hostpub, blob, n) != GF_OK)
      abort ();
  }
  return 0;
}

static int
w_write (void *u, const uint8_t *d, size_t n)
{
  (void) u;
  (void) d;
  (void) n;
  return 0;
}

static int
w_message (void *u, const uint8_t *p, size_t n)
{
  (void) u;
  (void) p;
  (void) n;
  return 0;
}

static int
w_host_key (void *u, const gf_key *k)
{
  (void) u;
  (void) k;
  asked = later;
  return later ? GF_HOSTKEY_LATER : 0;
}

static int
w_sign (void *u, const gf_key *k, enum gf_sigalg alg, gf_slice data)
{
  (void) u;
  (void) k;
  (void) alg;
  if (data.len > sizeof to_sign)
    abort ();
  memcpy (to_sign, data.data, data.len);
  to_sign_len = data.len;
  asked = 1;
  return 0;
}

/* Give the answer, a real signature so that what was held gets read.  */
static void
answer (gf_conn *c, int server, uint64_t now)
{
  uint8_t sig[GF_SIG_MAX];
  size_t n;

  asked = 0;
  if (!server)
    (void) gf_conn_host_key_respond (c, now, GF_HOSTKEY_TRUST);
  else if (gf_key_sign (hostkey, host_alg, to_sign, to_sign_len, sig,
                        sizeof sig, &n) != GF_OK)
    abort ();
  else
    (void) gf_conn_sign_respond (c, now, sig, n);
}

/* A transport at the start of its life, as server or client, given bytes in
   pieces: the identification, KEXINIT, the key exchange and whatever else
   a stranger sends.  The first byte says which, whether the application
   answers later, and the second how it is cut.  A seed made of a real
   client's first bytes gets past negotiation.  */
int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  gf_conn *c = NULL;
  gf_conn_config cfg;
  gf_conn_events ev;
  gf_key *keys[1];
  size_t chunk, pos = 0;
  int server, wait = 0;
  uint64_t now = UINT64_C (1700000000) * 1000000000;

  if (size < 3)
    return 0;
  server = data[0] & 1;
  later = (data[0] >> 1) & 1;
  asked = 0;
  chunk = 1 + data[1] % 120;
  data += 2;
  size -= 2;
  memset (&cfg, 0, sizeof cfg);
  memset (&ev, 0, sizeof ev);
  ev.write = w_write;
  ev.message = w_message;
  ev.host_key = w_host_key;
  ev.sign = w_sign;
  if (server)
    {
      keys[0] = later ? hostpub : hostkey;
      cfg.host_keys = keys;
      cfg.nhost_keys = 1;
      if (gf_conn_server_new (&c, &cfg, &ev) != GF_OK)
        abort ();
    }
  else if (gf_conn_client_new (&c, &cfg, &ev) != GF_OK)
    abort ();
  if (gf_conn_start (c, now) != GF_OK)
    abort ();
  while (pos < size && !gf_conn_is_closed (c))
    {
      size_t n = size - pos < chunk ? size - pos : chunk;

      now += 1000;
      if (gf_conn_receive (c, now, data + pos, n) != GF_OK)
        break;
      pos += n;
      /* Let a few pieces pile up first.  */
      if (asked && ++wait == 4)
        {
          wait = 0;
          answer (c, server, now);
        }
    }
  if (asked && !gf_conn_is_closed (c))
    answer (c, server, now);
  (void) gf_conn_on_timeout (c, now + UINT64_C (3600) * 1000000000);
  gf_conn_free (c);
  return 0;
}
