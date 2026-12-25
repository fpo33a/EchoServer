
#!/usr/bin/env bash

# ============================================================
#
# Script to create RSA self-signed CA, server & client key pair
#
# demo-pki/
#
# +-- ca/
# |   +-- ca.key.pem
# |   +-- ca.cert.pem
# |   +-- ca.cert.srl
# |
# +-- server/
# |   +-- server.key.pem
# |   +-- server.csr.pem
# |   +-- server.cert.pem
# |   +-- server.ext
# |   +-- server-keystore.p12
# |   +-- server-truststore.p12
# |
# +-- client/
#     +-- client.key.pem
#     +-- client.csr.pem
#     +-- client.cert.pem
#     +-- client.ext
#     +-- client-keystore.p12
#     +-- client-truststore.p12
# ============================================================

set -Eeuo pipefail

# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR="./demo-pki"
OPENSSL="${OPENSSL:-openssl}"

KEY_SIZE=4096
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

# ============================================================
# 1. CREATE SELF-SIGNED CA
# ============================================================

echo "=========================================="
echo "1. Creating Demo CA"
echo "=========================================="

"$OPENSSL" genpkey \
    -algorithm RSA \
    -pkeyopt rsa_keygen_bits:$KEY_SIZE \
    -out "$CA_DIR/ca.key.pem"

chmod 600 "$CA_DIR/ca.key.pem"

"$OPENSSL" req \
    -new \
    -x509 \
    -key "$CA_DIR/ca.key.pem" \
    -sha256 \
    -days "$VALIDITY_DAYS" \
    -out "$CA_DIR/ca.cert.pem" \
    -subj "/CN=Demo CA/O=Demo PKI" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash"

echo "Demo CA created."

# ============================================================
# 2. CREATE SERVER CERTIFICATE
# ============================================================

echo
echo "=========================================="
echo "2. Creating Demo Server"
echo "=========================================="

"$OPENSSL" genpkey \
    -algorithm RSA \
    -pkeyopt rsa_keygen_bits:$KEY_SIZE \
    -out "$SERVER_DIR/server.key.pem"

chmod 600 "$SERVER_DIR/server.key.pem"

"$OPENSSL" req \
    -new \
    -key "$SERVER_DIR/server.key.pem" \
    -out "$SERVER_DIR/server.csr.pem" \
    -subj "/CN=Demo Server/O=Demo PKI"

cat > "$SERVER_DIR/server.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:server1,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

"$OPENSSL" x509 \
    -req \
    -in "$SERVER_DIR/server.csr.pem" \
    -CA "$CA_DIR/ca.cert.pem" \
    -CAkey "$CA_DIR/ca.key.pem" \
    -CAcreateserial \
    -out "$SERVER_DIR/server.cert.pem" \
    -days "$VALIDITY_DAYS" \
    -sha256 \
    -extfile "$SERVER_DIR/server.ext"

echo "Demo Server certificate created."

# ============================================================
# 3. CREATE CLIENT CERTIFICATE
# ============================================================

echo
echo "=========================================="
echo "3. Creating Demo Client"
echo "=========================================="

"$OPENSSL" genpkey \
    -algorithm RSA \
    -pkeyopt rsa_keygen_bits:$KEY_SIZE \
    -out "$CLIENT_DIR/client.key.pem"

chmod 600 "$CLIENT_DIR/client.key.pem"

"$OPENSSL" req \
    -new \
    -key "$CLIENT_DIR/client.key.pem" \
    -out "$CLIENT_DIR/client.csr.pem" \
    -subj "/CN=Demo Client/O=Demo PKI"

cat > "$CLIENT_DIR/client.ext" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

"$OPENSSL" x509 \
    -req \
    -in "$CLIENT_DIR/client.csr.pem" \
    -CA "$CA_DIR/ca.cert.pem" \
    -CAkey "$CA_DIR/ca.key.pem" \
    -CAserial "$CA_DIR/ca.cert.srl" \
    -out "$CLIENT_DIR/client.cert.pem" \
    -days "$VALIDITY_DAYS" \
    -sha256 \
    -extfile "$CLIENT_DIR/client.ext"

echo "Demo Client certificate created."

# ============================================================
# 4. CREATE SERVER PKCS12 KEYSTORE
# ============================================================

echo
echo "=========================================="
echo "4. Creating Server PKCS12 Keystore"
echo "=========================================="

"$OPENSSL" pkcs12 -export \
    -name "Demo Server" \
    -inkey "$SERVER_DIR/server.key.pem" \
    -in "$SERVER_DIR/server.cert.pem" \
    -certfile "$CA_DIR/ca.cert.pem" \
    -out "$SERVER_DIR/server-keystore.p12" \
    -passout "pass:$PASSWORD"

# ============================================================
# 5. CREATE SERVER PKCS12 TRUSTSTORE
# ============================================================

echo
echo "=========================================="
echo "5. Creating Server PKCS12 Truststore"
echo "=========================================="

"$OPENSSL" pkcs12 -export \
    -nokeys \
    -jdktrust anyExtendedKeyUsage \
    -name "Demo CA" \
    -in "$CA_DIR/ca.cert.pem" \
    -out "$SERVER_DIR/server-truststore.p12" \
    -passout "pass:$PASSWORD"

# ============================================================
# 6. CREATE CLIENT PKCS12 KEYSTORE
# ============================================================

echo
echo "=========================================="
echo "6. Creating Client PKCS12 Keystore"
echo "=========================================="

"$OPENSSL" pkcs12 -export \
    -name "Demo Client" \
    -inkey "$CLIENT_DIR/client.key.pem" \
    -in "$CLIENT_DIR/client.cert.pem" \
    -certfile "$CA_DIR/ca.cert.pem" \
    -out "$CLIENT_DIR/client-keystore.p12" \
    -passout "pass:$PASSWORD"

# ============================================================
# 7. CREATE CLIENT PKCS12 TRUSTSTORE
# ============================================================

echo
echo "=========================================="
echo "7. Creating Client PKCS12 Truststore"
echo "=========================================="

"$OPENSSL" pkcs12 -export \
    -nokeys \
    -jdktrust anyExtendedKeyUsage \
    -name "Demo CA" \
    -in "$CA_DIR/ca.cert.pem" \
    -out "$CLIENT_DIR/client-truststore.p12" \
    -passout "pass:$PASSWORD"

# ============================================================
# 8. VERIFY CERTIFICATE CHAINS
# ============================================================

echo
echo "=========================================="
echo "8. Verifying Certificates"
echo "=========================================="

"$OPENSSL" verify \
    -CAfile "$CA_DIR/ca.cert.pem" \
    -purpose sslserver \
    "$SERVER_DIR/server.cert.pem"

"$OPENSSL" verify \
    -CAfile "$CA_DIR/ca.cert.pem" \
    -purpose sslclient \
    "$CLIENT_DIR/client.cert.pem"

# Verify server SAN entries

"$OPENSSL" x509 \
    -in "$SERVER_DIR/server.cert.pem" \
    -noout \
    -checkhost localhost

"$OPENSSL" x509 \
    -in "$SERVER_DIR/server.cert.pem" \
    -noout \
    -checkhost server1

"$OPENSSL" x509 \
    -in "$SERVER_DIR/server.cert.pem" \
    -noout \
    -checkip 127.0.0.1

# ============================================================
# 9. DISPLAY CERTIFICATE INFORMATION
# ============================================================

echo
echo "=========================================="
echo "9. Certificate Information"
echo "=========================================="

echo
echo "--- Demo CA ---"

"$OPENSSL" x509 \
    -in "$CA_DIR/ca.cert.pem" \
    -noout \
    -subject -issuer -dates

echo
echo "--- Demo Server ---"

"$OPENSSL" x509 \
    -in "$SERVER_DIR/server.cert.pem" \
    -noout \
    -subject -issuer -dates \
    -ext subjectAltName

echo
echo "--- Demo Client ---"

"$OPENSSL" x509 \
    -in "$CLIENT_DIR/client.cert.pem" \
    -noout \
    -subject -issuer -dates \
    -ext extendedKeyUsage

# ============================================================
# 10. VERIFY PKCS12 FILES
# ============================================================

echo
echo "=========================================="
echo "10. Verifying PKCS12 Files"
echo "=========================================="

for FILE in \
    "$SERVER_DIR/server-keystore.p12" \
    "$SERVER_DIR/server-truststore.p12" \
    "$CLIENT_DIR/client-keystore.p12" \
    "$CLIENT_DIR/client-truststore.p12"
do
    echo
    echo "Checking: $FILE"

    "$OPENSSL" pkcs12 \
        -in "$FILE" \
        -info \
        -noout \
        -passin "pass:$PASSWORD"
done

# ============================================================
# 11. FINAL SUMMARY
# ============================================================

echo
echo "=========================================="
echo "Demo PKI successfully created!"
echo "=========================================="

echo
echo "Directory: $BASE_DIR"
echo "Password:  $PASSWORD"
echo "Key size:  $KEY_SIZE bits RSA"
echo "Validity:  10 calendar years (approximately)"

echo
echo "CA:"
echo "  $CA_DIR/ca.key.pem"
echo "  $CA_DIR/ca.cert.pem"

echo
echo "SERVER:"
echo "  $SERVER_DIR/server.key.pem"
echo "  $SERVER_DIR/server.cert.pem"
echo "  $SERVER_DIR/server-keystore.p12"
echo "  $SERVER_DIR/server-truststore.p12"

echo
echo "CLIENT:"
echo "  $CLIENT_DIR/client.key.pem"
echo "  $CLIENT_DIR/client.cert.pem"
echo "  $CLIENT_DIR/client-keystore.p12"
echo "  $CLIENT_DIR/client-truststore.p12"

echo
echo "All operations completed successfully."
