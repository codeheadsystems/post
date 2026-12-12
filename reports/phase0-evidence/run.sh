#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 The post authors
# SPDX-License-Identifier: MIT
#
# Reproduce the Phase 0 provider checks (see README.md).
# Usage: ./run.sh <empty-work-dir>
# Needs: curl, sha256sum, python3, java (21+), and cargo for the Rust cross-check.
set -euo pipefail

here="$(cd -- "$(dirname -- "$0")" >/dev/null && pwd)"
work="${1:?usage: run.sh <empty-work-dir>}"
mkdir -p "$work/vectors" "$work/lines" "$work/bc"

fetch() { # url file sha256
  curl -sfL --retry 2 -o "$work/vectors/$2" "$1"
  echo "$3  $work/vectors/$2" | sha256sum -c --quiet
}
fetch https://raw.githubusercontent.com/hpkewg/hpke-pq/11b5b9541e9976fc9ce25902011d20dacc089066/test-vectors.json \
  hpke-pq-test-vectors.json 35c59f4a0132e5631e50ac039d8ca3a72e99f5e92dfd94d45338d6ae243f613c
fetch https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json \
  rfc9180-test-vectors.json 61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6
acvp=https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files
fetch $acvp/ML-DSA-keyGen-FIPS204/internalProjection.json ML-DSA-keyGen-FIPS204.json d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c
fetch $acvp/ML-DSA-sigGen-FIPS204/internalProjection.json ML-DSA-sigGen-FIPS204.json ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6
fetch $acvp/ML-DSA-sigVer-FIPS204/internalProjection.json ML-DSA-sigVer-FIPS204.json 4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a
# Trial T1 (ADR 0059): SLH-DSA-SHAKE-256s, used only by tools/provider-vectors/extract.py.
fetch $acvp/SLH-DSA-keyGen-FIPS205/internalProjection.json SLH-DSA-keyGen-FIPS205.json 37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592
fetch $acvp/SLH-DSA-sigGen-FIPS205/internalProjection.json SLH-DSA-sigGen-FIPS205.json 88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347
fetch $acvp/SLH-DSA-sigVer-FIPS205/internalProjection.json SLH-DSA-sigVer-FIPS205.json fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0
wp=https://raw.githubusercontent.com/C2SP/wycheproof/e0df04e0c033f2d25c5051dd06230336c7822358/testvectors_v1
fetch $wp/hkdf_sha384_test.json hkdf_sha384_test.json 69ff6ea3657bb9c1b8cdffbbb4e7832353d08fd15c0d9997b03f7a6b180e3678
fetch $wp/hmac_sha384_test.json hmac_sha384_test.json 28b9776e979dd755d852ca471043ea6cedce8b15f7a28abdf6ea9efd982b43c0
fetch $wp/aes_gcm_test.json aes_gcm_test.json 985e5ecc172e181eaf49e89508b9470dcf478002eb7e8559c707eb42dc97dfe7

bc="$work/bc/bcprov-jdk18on-1.87.jar"
curl -sfL -o "$bc" https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar
echo "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa  $bc" | sha256sum -c --quiet

python3 -I "$here/convert.py" "$work/vectors" "$work/lines"

echo "== HPKE: draft-ietf-hpke-pq-05 vectors and RFC 9180 PSK vectors"
java -cp "$bc" "$here/java/KatCheck.java" "$work/lines/pq.txt" "$work/lines/rfc9180-psk.txt" | grep -v '^done mode=1'
echo "== ML-DSA-87: NIST ACVP"
java -cp "$bc" "$here/java/MldsaCheck.java" "$work/lines/mldsa87.txt" 2>/dev/null
echo "== HKDF-SHA-384, HMAC-SHA-384, AES-256-GCM: Wycheproof"
java -cp "$bc" "$here/java/SymCheck.java" "$work/lines/sym.txt"

if command -v cargo >/dev/null; then
  echo "== PSK mode: Bouncy Castle vs Rust hpke and hpke-rs"
  java -cp "$bc" "$here/java/PskCross.java" "$work/lines/pskx.txt" > "$work/bc-psk.txt"
  cargo run -q --release --manifest-path "$here/rust/Cargo.toml" -- "$work/vectors/hpke-pq-test-vectors.json" | tee "$work/rust.txt" | grep -v PSKHEX
  grep PSKHEX "$work/rust.txt" > "$work/rust-psk.txt"
  diff "$work/bc-psk.txt" "$work/rust-psk.txt" && echo "PSK mode: all three implementations agree"
fi
