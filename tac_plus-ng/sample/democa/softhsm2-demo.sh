#!/bin/sh
#
# Remember to
#  sudo apt install softhsm2 opensc pkcs11-provider openssl make python3
#

set -e

make 2>/dev/null

if [ "$1" = "-d" ]
then
	DEBUG=1
fi

ARCH=`python3 -c "import sysconfig; print(sysconfig.get_config_var('MULTIARCH') or sysconfig.get_config_var('HOST_GNU_TYPE'))"`

SOFTHSM2_DIR=$PWD/softhsm2
rm -rf "$SOFTHSM2_DIR" server-pkcs11.csr server-pkcs11.crt
export SOFTHSM2_CONF="$SOFTHSM2_DIR/softhsm2.conf"
export OPENSSL_CONF="$PWD/openssl-pkcs11.cnf"
PKCS11_MOD="/usr/lib/softhsm/libsofthsm2.so"
TOKEN="myTLSToken"
PIN=1234
CERT_ID=01
CERT_CHAIN_ID=02
CA_ID=03
CERT_LABEL="cert"
KEY_LABEL="key"
CERT_CHAIN_LABEL="chain"
CA_LABEL="ca"

mkdir -p "$SOFTHSM2_DIR/tokens"
cat <<EOF > "$SOFTHSM2_CONF"
directories.tokendir = ${SOFTHSM2_DIR}/tokens
objectstore.backend = file
log.level = INFO
slots.removable = false
EOF

cat <<EOF > "$OPENSSL_CONF"
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /usr/lib/$ARCH/ossl-modules/pkcs11.so
pkcs11-module-path = $PKCS11_MOD
activate = 1
EOF

echo "$DEBUG"

softhsm2-util --init-token --slot 0 --label $TOKEN --pin $PIN --so-pin 123456
[ -n "$DEBUG" ] && softhsm2-util --show-slots

pkcs11-tool --module "$PKCS11_MOD" --token-label $TOKEN --login --pin $PIN \
	--keypairgen --key-type RSA:2048 --label $KEY_LABEL --id $CERT_ID

openssl req -new -sha256 \
	-provider-path "/usr/lib/$ARCH/ossl-modules" -provider pkcs11 \
	-config server.cnf \
	-key "pkcs11:token=$TOKEN;object=$KEY_LABEL;type=private;pin-value=$PIN" \
	-out server-pkcs11.csr

openssl x509 -req -in server-pkcs11.csr -CA intermediate.crt -CAkey intermediate.key -CAcreateserial \
 	-days 365 -extfile server.cnf -extensions server_cert -out server-pkcs11.crt

pkcs11-tool --module "$PKCS11_MOD" --token-label $TOKEN --login --pin $PIN \
	--write-object server-pkcs11.crt --type cert --label $CERT_LABEL --id $CERT_ID

pkcs11-tool --module "$PKCS11_MOD" --token-label $TOKEN --login --pin $PIN \
	--write-object intermediate.crt --type cert --label $CERT_CHAIN_LABEL --id $CERT_CHAIN_ID

pkcs11-tool --module "$PKCS11_MOD" --token-label $TOKEN --login --pin $PIN \
	--write-object root.crt --type cert --label $CERT_CHAIN_LABEL --id $CERT_CHAIN_ID

pkcs11-tool --module "$PKCS11_MOD" --token-label $TOKEN --login --pin $PIN \
	--write-object intermediate.crt --type cert --label $CA_LABEL --id $CA_ID

[ -n "$DEBUG" ] && pkcs11-tool --module "$PKCS11_MOD" --token-label $TOKEN --list-objects

cat << EOF


# Add the following at top level (above the "spawnd" block):
setenv SOFTHSM2_CONF = "$SOFTHSM2_CONF"
setenv OPENSSL_CONF = "$OPENSSL_CONF"

# Add the following to the "tac_plus-ng" block:
tls key-file = "pkcs11:token=$TOKEN;object=$KEY_LABEL;id=%$CERT_ID;type=private"
tls cert-file = "pkcs11:token=$TOKEN;object=$CERT_LABEL;id=%$CERT_ID;type=cert"
tls cert-chain = "pkcs11:token=$TOKEN;object=$CERT_CHAIN_LABEL;id=%$CERT_CHAIN_ID;type=cert"
tls ca-file = "pkcs11:token=$TOKEN;object=$CA_LABEL;id=%$CA_ID;type=cert"
tls passphrase = "$PIN" # in real life, make this an environment variable
EOF
