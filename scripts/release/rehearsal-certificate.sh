#!/usr/bin/env bash
# Make a code signing certificate that nobody trusts, to try the signing
# scripts with (.github/workflows/rehearse-signing.yml).
#
#   scripts/release/rehearsal-certificate.sh NAME PASSWORD OUT.p12 OUT.cer
set -euo pipefail
NAME=$1 PASSWORD=$2 P12=$3 CER=$4
# macOS: the system's own, whose .p12 files the keychain can read.
ssl=openssl
if [ "$(uname -s)" = Darwin ]; then ssl=/usr/bin/openssl; fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/config" <<EOF
[req]
distinguished_name = name
x509_extensions = usage
prompt = no
[name]
CN = $NAME
[usage]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
EOF
"$ssl" req -x509 -newkey rsa:3072 -sha256 -nodes -days 2 -config "$work/config" \
  -keyout "$work/key" -out "$work/cert"
"$ssl" pkcs12 -export -name rehearsal -inkey "$work/key" -in "$work/cert" -out "$P12" -passout "pass:$PASSWORD"
"$ssl" x509 -in "$work/cert" -outform DER -out "$CER"
