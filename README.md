# crypto-backend-ironclad

Ironclad backend for:

- [`crypto-protocol`](https://github.com/egao1980/crypto-protocol) — digest / HMAC / AEAD / `seal` / **sign/verify**
- [`secrets-protocol`](https://github.com/egao1980/secrets-protocol) — CSPRNG / tokens / UUID v4+v7 / password KDFs

One ASDF system, one instance bound to both `*crypto-backend*` and `*secrets-backend*`.

```lisp
(asdf:load-system "crypto-backend-ironclad")
(stack-crypto:seal pt :key (stack-secrets:random-bytes 32))
(stack-secrets:hash-password "s3cret")
```

Signatures: `:ed25519`, `:rsa-pss-sha256`, `:ecdsa-p256-sha256`, `:rsa-pkcs1-sha256`
(JWT aliases `:eddsa` / `:ps256` / `:es256` / `:rs256`). Known-answer: RFC 8032
Ed25519 (see `tests/vectors/PROVENANCE.md`).

`generate-key-pair` options: `:bits` for RSA (integer >= 2048, default 2048).
Any other option signals `crypto-unsupported`. `sign` / `verify` take Ironclad
keys (or raw Ed25519 octets); a crypto-protocol `private-key` / `public-key`
(from `load-private-key` or crypto-backend-openssl) signals `crypto-unsupported`,
a key of the wrong type `crypto-key-error`.

OCI: `ghcr.io/egao1980/cl-systems/crypto-backend-ironclad:0.2.3`

## Changes

- 0.2.3: `generate-key-pair :bits` for RSA; unknown options, crypto-protocol key
  objects and wrong key types signal crypto conditions (#20).

## License

MIT
