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

/* Not a fuzz target of foxtrot but a check of driver.c: it counts the
   different inputs the driver gives it, and reports the count at exit for
   check-driver.sh to judge.  */

#ifdef HAVE_CONFIG_H
# include <config.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz-common.h"

/* Which hashes have been seen.  Inputs that share a hash are counted once,
   which only makes the count lower.  */
static unsigned char seen[1 << 16];
static unsigned long different;

static void
report (void)
{
  printf ("%lu\n", different);
}

int
LLVMFuzzerInitialize (int *argc, char ***argv)
{
  (void) argc;
  (void) argv;
  return atexit (report);
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  uint32_t h = 2166136261u;
  size_t i;

  for (i = 0; i < size; i++)
    h = (h ^ data[i]) * 16777619u;
  h = (h ^ h >> 16) & 0xffff;
  if (!seen[h])
    {
      seen[h] = 1;
      different++;
    }
  return 0;
}
