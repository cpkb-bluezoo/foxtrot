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

/* Minimal helpers shared by the test programs.  */

#ifndef GF_TST_UTIL_H
#define GF_TST_UTIL_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <foxtrot/crypto.h>

static int tst_failures;

/* Whether the tests run in the FIPS profile (foxtrot/crypto.h), which has no
   Ed25519, no X25519 and no ChaCha20-Poly1305.  A test of something else
   takes another algorithm there; only what is about one of those three is
   left out.  */
static inline int
tst_fips (void)
{
  return gf_crypto_active_profile () == GF_CRYPTO_FIPS;
}

#define CHECK(cond) \
  do { \
    if (!(cond)) \
      { \
        fprintf (stderr, "%s:%d: check failed: %s\n", \
                 __FILE__, __LINE__, #cond); \
        tst_failures++; \
      } \
  } while (0)

#define CHECK_EQ(a, b) \
  do { \
    long long a_ = (long long) (a), b_ = (long long) (b); \
    if (a_ != b_) \
      { \
        fprintf (stderr, "%s:%d: %s == %s failed (%lld vs %lld)\n", \
                 __FILE__, __LINE__, #a, #b, a_, b_); \
        tst_failures++; \
      } \
  } while (0)

/* Decode HEX (no separators) into OUT; returns the byte count.  */
static inline size_t
tst_unhex (const char *hex, uint8_t *out, size_t cap)
{
  size_t n = 0;

  while (hex[0] && hex[1] && n < cap)
    {
      unsigned v;

      if (sscanf (hex, "%2x", &v) != 1)
        break;
      out[n++] = (uint8_t) v;
      hex += 2;
    }
  return n;
}

/* 1 if the LEN bytes at DATA are the hex string HEX.  */
static inline int
tst_eq_hex (const void *data, size_t len, const char *hex)
{
  uint8_t buf[4096];
  size_t n = tst_unhex (hex, buf, sizeof buf);

  return n == len && (len == 0 || memcmp (buf, data, len) == 0);
}

#define TST_DONE() \
  do { \
    if (tst_failures) \
      fprintf (stderr, "%d failure(s)\n", tst_failures); \
    return tst_failures ? 1 : 0; \
  } while (0)

#endif /* GF_TST_UTIL_H */
