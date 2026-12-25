
#!/usr/bin/env bash

# ============================================================
#
# Script to create ML-DSA self-signed CA, server & client key pair
#
# demo-pki-dsa/
#
# +-- ca/
# |   +-- dsa-ca.key.pem
# |   +-- dsa-ca.cert.pem
# |   +-- dsa-ca.cert.srl
# |
# +-- server/
# |   +-- dsa-server.key.pem
# |   +-- dsa-server.csr.pem
# |   +-- dsa-server.cert.pem
# |   +-- dsa-server.ext
# |   +-- server-keystore.p12
# |   +-- server-truststore.p12
# |
# +-- client/
#     +-- dsa-client.key.pem
#     +-- dsa-client.csr.pem
#     +-- dsa-client.cert.pem
#     +-- dsa-client.ext
# ============================================================

set -Eeuo pipefail

# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR="./demo-pki-dsa"
OPENSSL="${OPENSSL:-openssl}"

PASSWORD="Abcd1234"

# ============================================================
# ERROR HANDLING
# ============================================================

cleanup_on_error() {
    local exit_code=$?

    if [[ $exit_code -ne 0 ]]; then
        echo
        echo "ERROR: PKI generation failed (exit code: $exit_code)."
        echo "Incomplete output directory: $BASE_DIR"
        echo "Inspect or remove it before running again."
    fi

    exit "$exit_code"
}

trap cleanup_on_error ERR

# ============================================================
# CHECK PREREQUISITES
# ============================================================

command -v "$OPENSSL" >/dev/null 2>&1 || {
    echo "ERROR: OpenSSL not found."
    exit 1
}

OPENSSL_VERSION=$("$OPENSSL" version)

echo "Using: $OPENSSL_VERSION"

# Require OpenSSL 3.2+ with Java truststore support

if ! "$OPENSSL" pkcs12 -help 2>&1 | grep -q -- '-jdktrust'; then
    echo "ERROR: OpenSSL does not support -jdktrust."
    echo "Please install OpenSSL 3.2 or newer."
    exit 1
fi

# Require GNU date

if ! date -u -d '+10 years' +%s >/dev/null 2>&1; then
    echo "ERROR: GNU date is required."
    exit 1
fi

# ============================================================
# CERTIFICATE VALIDITY
# ============================================================

START_EPOCH=$(date -u +%s)
END_EPOCH=$(date -u -d '+10 years' +%s)

VALIDITY_DAYS=$(( (END_EPOCH - START_EPOCH) / 86400 ))

echo "Certificate validity: $VALIDITY_DAYS days"
echo "Target expiry date:   $(date -u -d "@$END_EPOCH")"

# ============================================================
# CREATE DIRECTORIES
# ============================================================

if [[ -e "$BASE_DIR" ]]; then
    echo "ERROR: $BASE_DIR already exists."
    echo "Remove or rename it before running again."
    exit 1
fi

umask 077

mkdir -p "$BASE_DIR/ca"
mkdir -p "$BASE_DIR/server"
mkdir -p "$BASE_DIR/client"

CA_DIR="$BASE_DIR/ca"
SERVER_DIR="$BASE_DIR/server"
CLIENT_DIR="$BASE_DIR/client"

echo
echo "Creating Demo PKI..."
echo

echo "=========================================="
echo "1.Creating Demo CA ML-DSA"
echo "=========================================="

"$OPENSSL" genpkey \
    -algorithm ML-DSA-65 \
    -out "$CA_DIR/dsa-ca.key.pem"

chmod 600 "$CA_DIR/dsa-ca.key.pem"

"$OPENSSL" req \
    -new \
    -x509 \
    -key "$CA_DIR/dsa-ca.key.pem" \
    -sha256 \
    -days "$VALIDITY_DAYS" \
    -out "$CA_DIR/dsa-ca.cert.pem" \
    -subj "/CN=Demo DSA CA/O=Demo PKI" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 

echo "DSA Demo CA created."


# ============================================================
# 2. CREATE SERVER CERTIFICATE
# ============================================================

echo
echo "=========================================="
echo "2. Creating Demo Server"
echo "=========================================="

"$OPENSSL" genpkey \
    -algorithm ML-DSA-65 \
    -out "$SERVER_DIR/dsa-server.key.pem"

chmod 600 "$SERVER_DIR/dsa-server.key.pem"

"$OPENSSL" req \
    -new \
    -key "$SERVER_DIR/dsa-server.key.pem" \
    -out "$SERVER_DIR/dsa-server.csr.pem" \
    -subj "/CN=Demo Server DSA/O=Demo PKI"

cat > "$SERVER_DIR/dsa-server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:server1,IP:127.0.0.1
EOF

"$OPENSSL" x509 \
    -req \
    -in "$SERVER_DIR/dsa-server.csr.pem" \
    -CA "$CA_DIR/dsa-ca.cert.pem" \
    -CAkey "$CA_DIR/dsa-ca.key.pem" \
    -CAcreateserial \
    -out "$SERVER_DIR/dsa-server.cert.pem" \
    -days "$VALIDITY_DAYS" \
    -sha256 \
    -extfile "$SERVER_DIR/dsa-server.ext"

echo "Demo Server certificate created."

# ============================================================
# 3. CREATE CLIENT CERTIFICATE
# ============================================================

echo
echo "=========================================="
echo "3. Creating Demo Client"
echo "=========================================="

"$OPENSSL" genpkey \
    -algorithm ML-DSA-65 \
    -out "$CLIENT_DIR/dsa-client.key.pem"

chmod 600 "$CLIENT_DIR/dsa-client.key.pem"

"$OPENSSL" req \
    -new \
    -key "$CLIENT_DIR/dsa-client.key.pem" \
    -out "$CLIENT_DIR/dsa-client.csr.pem" \
    -subj "/CN=Demo Client DSA/O=Demo PKI"

cat > "$CLIENT_DIR/dsa-client.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF

"$OPENSSL" x509 \
    -req \
    -in "$CLIENT_DIR/dsa-client.csr.pem" \
    -CA "$CA_DIR/dsa-ca.cert.pem" \
    -CAkey "$CA_DIR/dsa-ca.key.pem" \
    -CAserial "$CA_DIR/dsa-ca.cert.srl" \
    -out "$CLIENT_DIR/dsa-client.cert.pem" \
    -days "$VALIDITY_DAYS" \
    -sha256 \
    -extfile "$CLIENT_DIR/dsa-client.ext"

echo "Demo Client certificate created."


# ============================================================
# 4. VERIFY CERTIFICATE CHAINS
# ============================================================

echo
echo "=========================================="
echo "8. Verifying Certificates"
echo "=========================================="

"$OPENSSL" verify \
    -CAfile "$CA_DIR/dsa-ca.cert.pem" \
    -purpose sslserver \
    "$SERVER_DIR/dsa-server.cert.pem"

"$OPENSSL" verify \
    -CAfile "$CA_DIR/dsa-ca.cert.pem" \
    -purpose sslclient \
    "$CLIENT_DIR/dsa-client.cert.pem"

# Verify server SAN entries

"$OPENSSL" x509 \
    -in "$SERVER_DIR/dsa-server.cert.pem" \
    -noout \
    -checkhost localhost

"$OPENSSL" x509 \
    -in "$SERVER_DIR/dsa-server.cert.pem" \
    -noout \
    -checkhost server1

"$OPENSSL" x509 \
    -in "$SERVER_DIR/dsa-server.cert.pem" \
    -noout \
    -checkip 127.0.0.1

# ============================================================
# 5. DISPLAY CERTIFICATE INFORMATION
# ============================================================

echo
echo "=========================================="
echo "9. Certificate Information"
echo "=========================================="

echo
echo "--- Demo CA ---"

"$OPENSSL" x509 \
    -in "$CA_DIR/dsa-ca.cert.pem" \
    -noout \
    -subject -issuer -dates

echo
echo "--- Demo Server ---"

"$OPENSSL" x509 \
    -in "$SERVER_DIR/dsa-server.cert.pem" \
    -noout \
    -subject -issuer -dates \
    -ext subjectAltName

echo
echo "--- Demo Client ---"

"$OPENSSL" x509 \
    -in "$CLIENT_DIR/dsa-client.cert.pem" \
    -noout \
    -subject -issuer -dates \
    -ext extendedKeyUsage

# ============================================================
# 6. CREATE SERVER PKCS12 KEYSTORE
# ============================================================

echo
echo "=========================================="
echo "4. update Server PKCS12 Keystore"
echo "=========================================="

"$OPENSSL" pkcs12 -export \
    -name "Demo Server DSA" \
    -inkey "$SERVER_DIR/dsa-server.key.pem" \
    -in "$SERVER_DIR/dsa-server.cert.pem" \
    -certfile "$CA_DIR/dsa-ca.cert.pem" \
    -out "$SERVER_DIR/server-keystore.p12" \
    -passout "pass:$PASSWORD"

# ============================================================
# 7. CREATE SERVER PKCS12 TRUSTSTORE
# ============================================================

echo
echo "=========================================="
echo "5. update Server PKCS12 Truststore"
echo "=========================================="

"$OPENSSL" pkcs12 -export \
    -nokeys \
    -jdktrust anyExtendedKeyUsage \
    -caname "Demo CA DSA" \
    -in "$CA_DIR/dsa-ca.cert.pem" \
    -out "$SERVER_DIR/server-truststore.p12" \
    -passout "pass:$PASSWORD"

echo "All operations completed successfully."
