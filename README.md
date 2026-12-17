# crypto-backend-ironclad

Ironclad backend for:

- [`crypto-protocol`](https://github.com/egao1980/crypto-protocol) — digest / HMAC / AEAD / `seal` / **sign/verify**
- [`secrets-protocol`](https://github.com/egao1980/secrets-protocol) — CSPRNG / tokens / UUID v4+v7 / password KDFs

One ASDF system, one instance bound to both `*crypto-backend*` and `*secrets-backend*`.

```lisp
(asdf:load-system "crypto-backend-ironclad")
(stack-crypto:seal pt :key (stack-secrets:random-bytes 32))
(stack-secrets:hash-password "s3cret")                       ; argon2id, 19 MiB, 2 passes
(stack-secrets:hash-password "s3cret" :algorithm :argon2i)   ; argon2i, 19 MiB, 3 passes
;; after a successful verify-password: T for an older algorithm or a lower cost
(stack-secrets:password-needs-rehash stored)                 ; then hash again and store
```

Password hashes are `alg$params$salt$digest`: `argon2id` (m=19456 KiB, t=2,
the OWASP minimum), `argon2i` (m=19456, t=3), `pbkdf2-sha256` (i=600000).
`verify-password` reads hashes from older versions; a malformed or
out-of-bounds stored hash (m over 256 MiB, t over 16, i over 2M) signals
`secrets-error`. `password-needs-rehash` is T when the stored hash uses
another algorithm than the one asked for (default `:argon2id`) or a parameter
below the cost above. On ABCL prefer Argon2id: PBKDF2 at 600k takes minutes
there (#31). AEAD tags (`aead-decrypt :tag`) must be 16 octets.

Signatures: `:ed25519`, `:rsa-pss-sha256`, `:ecdsa-p256-sha256`, `:ecdsa-p384-sha384`,
`:ecdsa-p521-sha512`, `:rsa-pkcs1-sha256` (JWT aliases `:eddsa` / `:ps256` /
`:es256` / `:es384` / `:es512` / `:rs256`). Known-answer: RFC 8032
Ed25519 (see `tests/vectors/PROVENANCE.md`).

`generate-key-pair` (defaults from crypto-protocol 0.4.0, 2026-12): `:rsa` (or an
RSA signature name) with `:bits`, default 3072; under 2048 crypto-protocol signals
`crypto-weak-key` (restart `continue` makes it anyway); `:ec` with `:curve`
`:p-256` / `:p-384` (default) / `:p-521`. Post-quantum (`:ml-dsa-*`,
`:slh-dsa-*`, ML-KEM) is not in Ironclad: those calls signal `crypto-unsupported`
naming crypto-backend-openssl.
Any other option signals `crypto-unsupported`. Since 0.4.0 `generate-key-pair`
returns crypto-protocol `private-key` / `public-key` objects (RSA with e = 65537).
`sign` / `verify` take those, keys from `load-private-key` / certificates,
Ironclad keys, or raw Ed25519 octets; a key of the wrong type signals
`crypto-key-error`. Also `:ed448`, `:rsa-pss-sha384` / `-sha512`,
`:rsa-pkcs1-sha1` … `-sha512`.

## Certificates, key files, PKCS#12 (0.4.0)

crypto-protocol 0.5.0 parses and builds X.509, CSRs, PKCS#8 and PKCS#12 in
Lisp; this backend gives it the math (signatures, SHA, PBKDF2, AES / 3DES CBC,
random bytes). So on every OS, with no native library:

```lisp
(let* ((key  (stack-crypto:generate-key-pair :ec))          ; P-384
       (cert (stack-crypto:make-self-signed-certificate
              key :subject '(("CN" . "localhost"))
                  :subject-alt-names '((:dns "localhost") (:ip "127.0.0.1")))))
  (stack-crypto:verify-certificate-signature cert cert)
  (stack-crypto:encode-pkcs12 :private-key key :certificate cert :password "pw"))
```

**Not constant-time.** Ironclad's RSA and ECDSA are plain Lisp bignum code:
timing can leak key bits. Loading and verifying certificates is fine; a
server that signs under load (TLS, JWT issuing) should use
[crypto-backend-openssl](https://github.com/egao1980/crypto-backend-openssl).

Tests: the [Java](tests/java/) gold (JDK + Bouncy Castle 1.87) is the main
reference, PyCA the second. Java-made certificates, CSR, PKCS#8 (plain and
PBES2), JDK KeyStore and keytool PKCS#12 load here and match the JDK field by
field; Java signatures (ECDSA DER and P1363, RSA PKCS#1 and PSS, Ed25519)
verify. Lisp-made ones (`tests/fixtures/lisp-made/`) are read and verified by
the JDK (`java-gold.sexp`, `java-verify.sexp`); `tests/java/check.sh` re-runs
that in CI. ML-DSA is OpenSSL-only: `crypto-unsupported` here.

OCI: `ghcr.io/egao1980/cl-systems/crypto-backend-ironclad:0.6.0`

## Changes

- 0.6.0: needs crypto-protocol 0.11.0 and secrets-protocol 0.2.0.
  `password-needs-rehash` (#32). The backend's own default is `:argon2id`, like
  the protocol's. UUIDs come from secrets-protocol's default `backend-uuid` (same
  bits, Ironclad's CSPRNG); no internal protocol calls. babel dropped (unused).

- 0.5.0 (2026-12 review fixes): `aead-decrypt` refuses tags that are not 16
  octets with `crypto-authentication-error` (Ironclad's GCM accepted a short or
  empty tag, #26). Password hashing: new `:argon2id`; new hashes cost 19 MiB
  (argon2i was 16 KiB, 2 passes), PBKDF2 600k (was 100k); old hashes still
  verify (#27). Key errors name the key's type and size, never its octets (#28).
  `verify-password` on a malformed stored hash signals `secrets-error`, interns
  nothing and caps the cost parameters (#29). Java (BC) + PyCA vectors for
  Argon2, PBKDF2 and AES-GCM.
- 0.4.0: certificates, CSRs, key files and PKCS#12 through crypto-protocol 0.5.0
  (PBKDF2, CBC, random bytes, public-key derivation here). `generate-key-pair`
  returns crypto-protocol key objects; `sign` / `verify` accept them (crypto-protocol#18).
  More hashes for RSA, Ed448, every ECDSA curve / SHA pair (crypto-protocol 0.5.1).
  Java + PyCA gold tests.
- 0.3.0: new keys RSA 3072 / EC P-384 (`:rsa`, `:ec :curve`); ECDSA P-384 / P-521;
  post-quantum calls signal `crypto-unsupported`. Needs crypto-protocol 0.4.0.
- 0.2.3: `generate-key-pair :bits` for RSA; unknown options, crypto-protocol key
  objects and wrong key types signal crypto conditions (#20).

## License

MIT
