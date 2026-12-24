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

/* Declarations shared between the library's source files.  Nothing here is
   exported: the library exports only gf_ symbols, and these are gfi_.  */

#ifndef GF_INTERNAL_H
#define GF_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

/* 1 if Q (QLEN bytes) is an uncompressed point 0x04 x y on the NIST curve
   CURVE (a libgcrypt curve name such as "NIST P-256") with both
   coordinates reduced, else 0.  libgcrypt's ECDH does not check this
   itself, and an unchecked peer value is an invalid-curve attack.  */
int gfi_ec_point_ok (const char *curve, const uint8_t *q, size_t qlen);

/* Match S (SN bytes) against the pattern PAT (PN bytes), in which '*' stands
   for any run of characters and '?' for any one.  Case sensitive.  */
int gfi_wildmatch (const char *pat, size_t pn, const char *s, size_t sn);

/* One entry E (N bytes) of an address list: an IPv4 or IPv6 address, with
   "/bits" if it is a range.  Sets the family (AF_INET or AF_INET6), the
   address bytes (4 or 16) and the prefix length.  0 if it is neither.  */
int gfi_parse_cidr (const char *e, size_t n, int *family, uint8_t *addr,
                    unsigned *bits);
/* Do the first BITS bits of A and B agree?  */
int gfi_prefix_equal (const uint8_t *a, const uint8_t *b, unsigned bits);
/* The address in ADDRESS (text) as family and bytes; an IPv4-mapped IPv6
   address is the IPv4 one.  0 if it is not an address.  */
int gfi_parse_peer (const char *address, int *family, uint8_t *peer);

/* Base64 (RFC 4648).  Encode IN (N bytes) into OUT, which must hold 4*ceil(N/3)
   characters; PAD nonzero for '=' padding.  No terminating NUL.  Returns the
   length written.  */
size_t gfi_b64_encode (const uint8_t *in, size_t n, char *out, int pad);

/* Decode N characters into OUT (CAP bytes).  Returns the number of bytes, or
   -1 for text that is not base64 or does not fit.  Not STRICT: white space is
   ignored and the padding is not checked, as in PEM bodies.  STRICT: only the
   alphabet, padded to a whole quad, nothing after the padding, and zero
   bits after the data, so that each byte string has exactly one text.  */
long gfi_b64_decode (const char *in, size_t n, uint8_t *out, size_t cap,
                     int strict);

/* The deadline AFTER nanoseconds from NOW; UINT64_MAX, which is never, if
   that is past the end of the range.  */
static inline uint64_t
gfi_deadline (uint64_t now, uint64_t after)
{
  return after > UINT64_MAX - now ? UINT64_MAX : now + after;
}

/* GF_OK if libgcrypt has been started, by gf_crypto_start or by the
   application, and is new enough; else GF_ERR_NOT_STARTED or
   GF_ERR_CRYPTO.  It starts nothing.  */
int gfi_crypto_ready (void);
/* Return that from a function that cannot go on without.  */
#define GFI_NEED_CRYPTO() \
  do \
    { \
      int gfi_ready_ = gfi_crypto_ready (); \
      if (gfi_ready_ != GF_OK) \
        return gfi_ready_; \
    } \
  while (0)

#endif /* GF_INTERNAL_H */
