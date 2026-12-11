# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
"""Prints the Gradle properties for gpg signing (ADR 0054).

Reads GPG_KEY_ID and GPG_PASSPHRASE from the environment and takes the GnuPG
home as its argument. The values are escaped as java.util.Properties reads
them (Gradle reads gradle.properties that way), so any passphrase survives:
backslashes, leading spaces, separators and non-ASCII characters included.

Usage: signing-properties.py GNUPGHOME >> "$GRADLE_USER_HOME/gradle.properties"
"""

import os
import sys


def escape(value: str) -> str:
    out = []
    for i, ch in enumerate(value):
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == " " and i == 0:
            out.append("\\ ")
        elif ch in "\t\n\r\f":
            out.append({"\t": "\\t", "\n": "\\n", "\r": "\\r", "\f": "\\f"}[ch])
        elif ch in "=:#!":
            out.append("\\" + ch)
        elif code < 0x20 or code > 0x7E:
            # \uXXXX, as UTF-16 code units (a surrogate pair above U+FFFF).
            for unit in ch.encode("utf-16-be").hex(" ", 2).split():
                out.append("\\u" + unit)
        else:
            out.append(ch)
    return "".join(out)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    for name in ("GPG_KEY_ID", "GPG_PASSPHRASE"):
        if not os.environ.get(name):
            print(f"::error::secret {name} is not available to this job", file=sys.stderr)
            return 1
    print(f"signing.gnupg.keyName={escape(os.environ['GPG_KEY_ID'])}")
    print(f"signing.gnupg.passphrase={escape(os.environ['GPG_PASSPHRASE'])}")
    print(f"signing.gnupg.homeDir={escape(argv[1])}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
