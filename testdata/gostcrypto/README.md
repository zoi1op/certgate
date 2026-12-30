# GOST test certificates

Copied from github.com/tarantool/go-gostcrypto v0.2.0 (x509gost/testdata/certs, BSD-2-Clause) and generated with OpenSSL 3 + gost-engine 3.0.3. Public certificates only, no private keys.

- ca.crt, server_gost.crt, server_gost2001.crt - RSA CA and RSA-signed certs with a GOST public key
- gost256_selfsigned.crt, gost512_selfsigned.crt - GOST-signed self-signed certs (R 34.10-2012 256/512)
- ca512.crt + leaf256_signedby512.crt - 512-bit GOST CA with a 256-bit leaf (serverAuth EKU)
- rfc4491_2001.crt - GOST R 34.10-2001 cert from RFC 4491
