
#!/usr/bin/env bash
set -euo pipefail

# Generates self-signed certs for IdP, SP1, SP2 (development use).
# Run in Git Bash / WSL / macOS terminal from the repo root:
#   bash shared/generate-certs.sh
# Files will be created under idp/certs, sp1/certs, sp2/certs
make_one () {
  local NAME="$1"
  local OUTDIR="$2"
  mkdir -p "$OUTDIR"
  echo ">>> Generating cert for $NAME in $OUTDIR"
  openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
    -keyout "$OUTDIR/${NAME}_key.pem" \
    -out "$OUTDIR/${NAME}_cert.pem" \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=FIM/OU=Dev/CN=localhost"
  echo "SHA-256 fingerprint for $NAME:"
  openssl x509 -in "$OUTDIR/${NAME}_cert.pem" -noout -fingerprint -sha256
  echo
}

make_one "idp" "idp/certs"
make_one "sp1" "sp1/certs"
make_one "sp2" "sp2/certs"

echo "All done. Remember to trust/update fingerprints in configs if you pin them."
