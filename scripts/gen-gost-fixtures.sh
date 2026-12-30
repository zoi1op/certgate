#!/usr/bin/env bash
# Генерит ГОСТ-фикстуры через OpenSSL 3 + gost-engine.
# Использование: scripts/gen-gost-fixtures.sh [outdir]
# По умолчанию outdir - testdata/gostengine.
set -euo pipefail

OUT="${1:-testdata/gostengine}"
OPENSSL="${OPENSSL:-openssl}"

if ! command -v "$OPENSSL" >/dev/null 2>&1; then
	echo "openssl not found" >&2
	exit 127
fi

case "$("$OPENSSL" version)" in
*"OpenSSL 3."*) ;;
*)
	echo "need OpenSSL 3, got: $("$OPENSSL" version)" >&2
	exit 1
	;;
esac

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT/2012" "$OUT/mixed"

GOST_SO="${GOST_ENGINE:-}"
if [ -z "$GOST_SO" ]; then
	GOST_SO="$(find /usr/lib /usr/lib64 /usr/local/lib /opt -name gost.so 2>/dev/null | head -n 1 || true)"
fi
if [ -z "$GOST_SO" ] || [ ! -f "$GOST_SO" ]; then
	echo "gost.so not found, set GOST_ENGINE=/path/to/gost.so" >&2
	exit 1
fi

cat >"$TMP/openssl.cnf" <<EOF
openssl_conf = openssl_init
[openssl_init]
engines = engine_section
providers = provider_section
[engine_section]
gost = gost_section
[gost_section]
engine_id = gost
dynamic_path = $GOST_SO
default_algorithms = ALL
[provider_section]
default = default_section
[default_section]
activate = 1
EOF
export OPENSSL_CONF="$TMP/openssl.cnf"

if ! "$OPENSSL" engine gost >/dev/null 2>&1; then
	echo "openssl cannot load gost engine from $GOST_SO" >&2
	"$OPENSSL" engine gost 2>&1 >&2 || true
	exit 1
fi

ENG=(-engine gost)

cat >"$TMP/root.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:2
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF
cat >"$TMP/inter.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
cat >"$TMP/client.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
cat >"$TMP/server.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

gen_gost_key() { # algo out
	"$OPENSSL" genpkey "${ENG[@]}" -algorithm "$1" -pkeyopt paramset:A -out "$2"
}

gost_req() { # key out csr md
	"$OPENSSL" req "${ENG[@]}" -new -key "$1" -md "$4" -subj "/CN=$2" -out "$3"
}

gost_sign() { # csr ca cert ca key out serial days md ext
	"$OPENSSL" x509 "${ENG[@]}" -req -in "$1" -CA "$2" -CAkey "$3" \
		-set_serial "$4" -days "$5" -md "$6" -extfile "$7" -out "$8"
}

# --- ГОСТ 2012: корень 512 -> промежуточный 256 -> листья 256/512 ---
D="$OUT/2012"
gen_gost_key gost2012_512 "$D/root.key"
"$OPENSSL" req "${ENG[@]}" -new -x509 -key "$D/root.key" -md md_gost12_512 \
	-subj "/CN=certgate OpenSSL Root 512" -days 3650 \
	-addext "basicConstraints=critical,CA:TRUE,pathlen:2" \
	-addext "keyUsage=critical,keyCertSign,cRLSign" \
	-out "$D/root.pem"

gen_gost_key gost2012_256 "$D/inter.key"
gost_req "$D/inter.key" "certgate OpenSSL Inter 256" "$D/inter.csr" md_gost12_256
gost_sign "$D/inter.csr" "$D/root.pem" "$D/root.key" 0x1002 3650 md_gost12_512 "$TMP/inter.ext" "$D/inter.pem"

gen_gost_key gost2012_256 "$D/leaf-client.key"
gost_req "$D/leaf-client.key" "client-2012" "$D/leaf-client.csr" md_gost12_256
gost_sign "$D/leaf-client.csr" "$D/inter.pem" "$D/inter.key" 0x2001 365 md_gost12_256 "$TMP/client.ext" "$D/leaf-client.pem"

gen_gost_key gost2012_512 "$D/leaf-client512.key"
gost_req "$D/leaf-client512.key" "client-512" "$D/leaf-client512.csr" md_gost12_512
gost_sign "$D/leaf-client512.csr" "$D/inter.pem" "$D/inter.key" 0x2002 365 md_gost12_256 "$TMP/client.ext" "$D/leaf-client512.pem"

gen_gost_key gost2012_256 "$D/leaf-server.key"
gost_req "$D/leaf-server.key" "server-2012" "$D/leaf-server.csr" md_gost12_256
gost_sign "$D/leaf-server.csr" "$D/inter.pem" "$D/inter.key" 0x2003 365 md_gost12_256 "$TMP/server.ext" "$D/leaf-server.pem"

gen_gost_key gost2012_256 "$D/leaf-expired.key"
gost_req "$D/leaf-expired.key" "client-expired" "$D/leaf-expired.csr" md_gost12_256
gost_sign "$D/leaf-expired.csr" "$D/inter.pem" "$D/inter.key" 0x2004 1 md_gost12_256 "$TMP/client.ext" "$D/leaf-expired.pem"

cat "$D/root.pem" "$D/inter.pem" >"$D/bundle.pem"
rm -f "$D"/*.csr

# --- Смешанная цепочка: RSA-корень -> ГОСТ-промежуточный -> ГОСТ-лист ---
M="$OUT/mixed"
"$OPENSSL" genrsa -out "$M/root-rsa.key" 2048 >/dev/null 2>&1
"$OPENSSL" req -new -x509 -key "$M/root-rsa.key" -sha256 \
	-subj "/CN=certgate OpenSSL RSA Root" -days 3650 \
	-addext "basicConstraints=critical,CA:TRUE,pathlen:2" \
	-addext "keyUsage=critical,keyCertSign,cRLSign" \
	-out "$M/root-rsa.pem"

gen_gost_key gost2012_256 "$M/inter-gost.key"
gost_req "$M/inter-gost.key" "certgate OpenSSL GOST Inter" "$M/inter-gost.csr" md_gost12_256
"$OPENSSL" x509 "${ENG[@]}" -req -in "$M/inter-gost.csr" -CA "$M/root-rsa.pem" -CAkey "$M/root-rsa.key" \
	-set_serial 0x3002 -days 3650 -sha256 -extfile "$TMP/inter.ext" -out "$M/inter-gost.pem"

gen_gost_key gost2012_256 "$M/leaf-client.key"
gost_req "$M/leaf-client.key" "client-mixed" "$M/leaf-client.csr" md_gost12_256
gost_sign "$M/leaf-client.csr" "$M/inter-gost.pem" "$M/inter-gost.key" 0x3003 365 md_gost12_256 "$TMP/client.ext" "$M/leaf-client.pem"

gen_gost_key gost2012_256 "$M/leaf-server.key"
gost_req "$M/leaf-server.key" "server-mixed" "$M/leaf-server.csr" md_gost12_256
gost_sign "$M/leaf-server.csr" "$M/inter-gost.pem" "$M/inter-gost.key" 0x3004 365 md_gost12_256 "$TMP/server.ext" "$M/leaf-server.pem"

cat "$M/root-rsa.pem" "$M/inter-gost.pem" >"$M/bundle.pem"
rm -f "$M"/*.csr

echo "done: $OUT"
