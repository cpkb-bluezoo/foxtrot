# Copyright (C) 2026 Chris Burdess <dog@gnu.org>
#
# This file is part of foxtrot.
#
# foxtrot is free software: you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# foxtrot is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public
# License along with this program.  If not, see
# <https://www.gnu.org/licenses/>.

# What the interoperability scripts that run sshd share.  Source it with
# SSHD set, dir naming the test's own directory, and the trap that removes
# that directory in place.

# The directory without symbolic links or doubled slashes in its name, which
# is how an SFTP server's realpath answers.
dir=$(cd "$dir" && pwd -P) || exit 99

# TIMEOUT SECONDS COMMAND...: GNU timeout, or perl where there is none.  A
# program rather than a shell function, so that variables assigned in front
# of it go to the command and no further.
if command -v timeout >/dev/null 2>&1; then
  TIMEOUT=timeout
elif command -v perl >/dev/null 2>&1; then
  cat > "$dir/timeout" <<'EOT'
#!/bin/sh
exec perl -e 'alarm shift; exec @ARGV or exit 127' "$@"
EOT
  chmod +x "$dir/timeout"
  TIMEOUT=$dir/timeout
else
  echo "neither timeout nor perl; skipping"
  exit 77
fi

# sshd_no_penalties HOSTKEY: print the line of sshd_config that stops sshd
# turning away an address that has failed to authenticate, which these tests
# do on purpose.  OpenSSH 9.8 and later does that; an older sshd does not
# know the option, and for it nothing is printed.
sshd_no_penalties ()
{
  if "$SSHD" -t -f /dev/null -h "$1" -o PerSourcePenalties=no >/dev/null 2>&1
  then
    echo 'PerSourcePenalties no'
  fi
}

# What the profile the crypto library runs leaves to test with: the FIPS
# profile has no X25519 or ChaCha20-Poly1305.
profile=$("$builddir/interop-sign" --profile) || exit 99
if [ "$profile" = fips ]; then
  ciphers="aes256-gcm@openssh.com aes128-gcm@openssh.com"
  kexes="ecdh-sha2-nistp256 ecdh-sha2-nistp384"
else
  ciphers="chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com"
  # Not every crypto library has sntrup761.
  kexes="curve25519-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384"
  test "${have_sntrup761-yes}" = yes \
    && kexes="$kexes sntrup761x25519-sha512@openssh.com"
fi
cipher1=${ciphers%% *}
kex1=${kexes%% *}
