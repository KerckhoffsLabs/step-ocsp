# step-ocsp

[![GitHub release](https://img.shields.io/github/release/KerckhoffsLabs/step-ocsp.svg)](https://github.com/KerckhoffsLabs/step-ocsp/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/KerckhoffsLabs/step-ocsp)](go.mod)
[![codecov](https://codecov.io/gh/KerckhoffsLabs/step-ocsp/graph/badge.svg)](https://codecov.io/gh/KerckhoffsLabs/step-ocsp)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=KerckhoffsLabs_step-ocsp&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=KerckhoffsLabs_step-ocsp)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/KerckhoffsLabs/step-ocsp/badge)](https://scorecard.dev/viewer/?uri=github.com/KerckhoffsLabs/step-ocsp)

An OCSP responder ([RFC 6960](https://www.rfc-editor.org/rfc/rfc6960), with the GET form of
[RFC 5019](https://www.rfc-editor.org/rfc/rfc5019)) for a [step-ca](https://github.com/smallstep/certificates)
intermediate. step-ca has no OCSP responder of its own. step-ocsp answers from step-ca's PostgreSQL database,
which it only reads, and signs with a key held in a KMS (AWS KMS, or a key file for tests).

## How it answers

For each request the responder looks the serial up in step-ca's tables, as decimal text, with
`SELECT nvalue FROM <table> WHERE nkey = $1` and nothing else:

| Database | Reply |
|----------|-------|
| serial in `revoked_x509_certs` | signed `revoked`, with the revocation time and reason |
| else serial in `x509_certs` | signed `good` |
| else, or the CertID names another issuer | unsigned `unauthorized` |
| any database error | unsigned `tryLater` (an error never becomes `good`) |

- Replies are signed with the responder certificate's key, which the certificate embeds; the responder ID is the
  responder certificate's subject name (`byName`). `thisUpdate` is one minute in the past, and `nextUpdate` is `response.validity` later (default 15 minutes).
- SHA-1 and SHA-256 CertIDs are accepted. Request nonces are ignored. The responder keeps no cache, so a revocation is visible to
  the next request that reaches it. Replies carry `Cache-Control: public, max-age` up to `nextUpdate`, so an HTTP cache
  in between may hold one for up to about 14 minutes.
- A request with several CertIDs is answered for the first one only.
- `POST /ocsp` (`application/ocsp-request`) and `GET /ocsp/{base64}` are served on `server.listen`; the body is limited
  to 10 KiB. `/healthz` and `/readyz` are on a separate listener, `server.health_listen`.

At startup the responder certificate must be signed by the issuer, carry the `OCSPSigning` extended key usage, be within
its validity, and have the signer's public key. Otherwise step-ocsp exits 1 and the log names the check.

## Run

```sh
step-ocsp run --config config.yaml
```

Every key, with its default, is in [docs/configuration.md](docs/configuration.md); a complete example is
[config.example.yaml](config.example.yaml). The database password comes from `STEP_OCSP_DB_PASSWORD` or
`STEP_OCSP_DB_PASSWORD_FILE`. Grant the database user `SELECT` on the two tables and nothing more.

The responder certificate is an ordinary certificate from the intermediate with `extKeyUsage: ocspSigning` (and, per RFC
6960, the `id-pkix-ocsp-nocheck` extension `1.3.6.1.5.5.7.48.1.5`). `test/e2e/run.sh` makes one with a `step` template.

## Operating notes

- **No rate limiting yet.** It is a follow-up. Until it lands, keep the endpoint source-restricted (network policy,
  security group, or a proxy in front), because every request costs a signature and up to two queries. Anyone who can reach `/ocsp` makes step-ocsp sign
  on the account's KMS quota, which step-ca's certificate issuance shares: restrict the source ranges.
- **Renew the responder certificate more than `response.validity` before it expires.** `nextUpdate` is capped at the responder certificate's `NotAfter`, so replies get shorter and
  then clients cannot verify them, and a restart is needed to load a renewed
  certificate and key. After `NotAfter`, `/readyz` fails.
- **Only the first CertID of a request is answered.**
- The KMS key is never exported. Revoking the responder certificate cannot be signalled by OCSP (`nocheck`), so give it a
  validity of one year and renew it yearly, more than `response.validity` before it expires.

## Test

```sh
go test ./...
bash test/e2e/run.sh   # needs docker, openssl, python3, curl and the step CLI
```

The end-to-end script builds a PKI, starts PostgreSQL in a container on port 55432, and has `openssl ocsp` check a
`good` and then a `revoked` reply, verifying each signature against the root.

## Security

See [SECURITY.md](SECURITY.md). Licensed under [LICENSE](LICENSE).
