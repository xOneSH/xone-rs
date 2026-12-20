# ML-DSA test certificates for `tests/tls_mldsa_certs.rs`

Lab fixtures. The private keys here are test keys with a 100-year validity: never use them for
anything real. The test runs with `--features tls-mldsa`:

```sh
cargo test -p pq-lab --features tls-mldsa --test tls_mldsa_certs -- --nocapture
```

Two sets, `mldsa65/` and `mldsa87/`, each with `ca`, `server`, `client` (server and client signed
by `ca`) and `bad-ca` plus `bad-client` (a second CA and a client certificate from it, for the
wrong-CA refusal). CA, leaf keys and signatures are all the named ML-DSA parameter set (pure mode,
no context, RFC 9881). Key usage follows RFC 9881 section 5: the CA has `keyCertSign` and
`cRLSign`; leaves have `digitalSignature` only. The server certificate has `IP:127.0.0.1` and
`DNS:localhost` as subject alternative names. Keys are PKCS#8 PEM as OpenSSL 3.5 writes them (seed
and expanded key).

## Tool

OpenSSL 3.0 cannot make ML-DSA keys. These were made with OpenSSL 3.5.4, built from the release
tarball in a scratch directory and removed afterwards:

```sh
curl -sLO https://github.com/openssl/openssl/releases/download/openssl-3.5.4/openssl-3.5.4.tar.gz
echo "967311f84955316969bdb1d8d4b983718ef42338639c621ec4c34fddef355e99  openssl-3.5.4.tar.gz" | sha256sum -c
tar xzf openssl-3.5.4.tar.gz && cd openssl-3.5.4
./Configure --prefix="$SCRATCH/ossl" --libdir=lib no-docs no-tests
make -j2 && make install_sw
export PATH="$SCRATCH/ossl/bin:$PATH" LD_LIBRARY_PATH="$SCRATCH/ossl/lib"
```

`install_sw` installs no `openssl.cnf`, so `OPENSSL_CONF` points at the small file next to this
README.

## Commands

Run from this directory for each of `ML-DSA-65` (`ALG`, directory `mldsa65`) and `ML-DSA-87`
(directory `mldsa87`):

```sh
export OPENSSL_CONF="$PWD/openssl-mint.cnf"
ALG=ML-DSA-65; D=mldsa65; mkdir -p $D && cd $D
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n' > server.ext
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > client.ext
for ca in ca bad-ca; do
  openssl req -x509 -newkey $ALG -noenc -keyout $ca.key -out $ca.pem -days 36500 \
    -subj "/CN=xone lab $ALG $ca" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign"
done
issue() { # name, issuing CA, extension file
  openssl req -newkey $ALG -noenc -keyout $1.key -out $1.csr -subj "/CN=xone lab $ALG $1"
  openssl x509 -req -in $1.csr -CA $2.pem -CAkey $2.key -CAcreateserial -out $1.pem -days 36500 -extfile $3
  rm $1.csr
}
issue server ca server.ext
issue client ca client.ext
issue bad-client bad-ca client.ext
rm -f *.srl *.ext
cd ..
```

Check one: `openssl x509 -in mldsa65/client.pem -noout -text` shows `Signature Algorithm: ML-DSA-65`.
The test copies the files to a temporary directory with mode 0600 on the keys, because the key
loaders refuse a group- or world-readable key file.
