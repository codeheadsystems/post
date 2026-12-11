#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
#
# Imports the codeheadsystems organization's PGP signing key into a new GnuPG
# home for the release workflow (ADR 0054), the same key and the same secrets
# that hofmann-elimination publishes with:
#
#   GPG_PRIVATE_KEY  base64 of the exported secret key (armored or binary)
#   GPG_PASSPHRASE   its passphrase
#   GPG_KEY_ID       the key gpg signs with (a key ID or fingerprint)
#
# It checks that GPG_KEY_ID names a secret key in GPG_PRIVATE_KEY and that
# GPG_PASSPHRASE unlocks it by signing a test message, so a wrong secret
# fails here, by name, before anything is built.
#
# Usage: import-signing-key.sh GNUPGHOME (a directory that does not exist yet)

set -euo pipefail

home=${1:?usage: import-signing-key.sh GNUPGHOME}
for name in GPG_PRIVATE_KEY GPG_PASSPHRASE GPG_KEY_ID; do
  test -n "${!name:-}" || { echo "::error::secret $name is not available to this job" >&2; exit 1; }
done
test ! -e "$home" || { echo "::error::$home exists already" >&2; exit 1; }

mkdir -m 700 -p "$home"
export GNUPGHOME=$home
# Gradle's gpg signatory passes the passphrase on standard input, which needs
# loopback pinentry.
printf 'pinentry-mode loopback\n' > "$home/gpg.conf"
printf 'allow-loopback-pinentry\n' > "$home/gpg-agent.conf"

printf '%s' "$GPG_PRIVATE_KEY" | base64 -d | gpg --batch --quiet --import ||
  { echo "::error::GPG_PRIVATE_KEY is not a base64-encoded PGP secret key" >&2; exit 1; }
gpg --batch --list-secret-keys "$GPG_KEY_ID" > /dev/null 2>&1 ||
  { echo "::error::GPG_PRIVATE_KEY holds no secret key for GPG_KEY_ID" >&2; exit 1; }
printf 'post signing check\n' |
  gpg --batch --yes --local-user "$GPG_KEY_ID" --passphrase-fd 3 --clearsign 3<<< "$GPG_PASSPHRASE" > /dev/null ||
  { echo "::error::GPG_PASSPHRASE does not unlock GPG_KEY_ID" >&2; exit 1; }
# The agent cached the passphrase for the test signature; forget it, so the
# build's signatures prove the passphrase Gradle passes.
gpgconf --kill gpg-agent
echo "Signing key imported and checked:"
gpg --batch --list-secret-keys --keyid-format long "$GPG_KEY_ID" | sed -n '1,2p'
