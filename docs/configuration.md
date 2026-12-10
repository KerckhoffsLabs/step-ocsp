# Configuration

step-ocsp reads one YAML file (default `config.yaml`, override with `step-ocsp run --config`, or `-c`). Copy
[`config.example.yaml`](../config.example.yaml) and adjust. Unknown keys are an error, so a misspelt setting cannot be
silently ignored, and the file must hold exactly one YAML document.

| Key | Default | Meaning |
|-----|---------|---------|
| `server.listen` | `:8080` | OCSP: `POST /ocsp`, `GET /ocsp/{base64}` |
| `server.health_listen` | `:8081` | `GET /healthz` (up) and `GET /readyz` (database answers and the responder certificate is within its validity) |
| `server.shutdown_delay` | `10s` | on SIGTERM, `/readyz` fails at once and the listeners stay open for this long, so a load balancer stops routing here before they close; `0s` to `60s`. Keep it above the target group's deregistration delay or health-check interval |
| `database.host` | required | PostgreSQL host of step-ca's database |
| `database.port` | `5432` | |
| `database.name` | `stepca` | |
| `database.user` | `stepocsp` | needs `SELECT` on `x509_certs` and `revoked_x509_certs` only |
| `database.password` | empty | prefer the environment or a file. Overridden by `STEP_OCSP_DB_PASSWORD` |
| `database.password_file` | empty | file holding the password; overridden by `STEP_OCSP_DB_PASSWORD_FILE`. Not with `password` |
| `database.sslmode` | `require` | any libpq mode. `require` encrypts but does not verify the server: in production use `verify-full` with `sslrootcert` |
| `database.sslrootcert` | empty | PEM file of the CAs that sign the database server's certificate, for example the [RDS bundle](https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem). Needed by `verify-ca` and `verify-full` |
| `database.max_conns` | `4` | size of the connection pool, `1` to `100` (not the node's CPU count) |
| `database.query_timeout` | `2s` | per lookup; on expiry the reply is `tryLater` |
| `signer.kms` | required | KMS URI, for example `awskms:region=eu-west-1`, or `softkms:` for a key file |
| `signer.key` | required | key URI, for example `awskms:key-id=...` or `softkms:path=/path/key.pem` |
| `certificates.responder` | required | PEM responder certificate (first certificate of the file) |
| `certificates.issuer` | required | PEM certificate of the intermediate whose certificates are answered |
| `response.validity` | `15m` | `nextUpdate` minus `thisUpdate`; between `1m` and `24h`. Renew the responder certificate more than this before it expires |
| `logging.output` | `stdout` | `stdout`, `stderr`, or a file path (opened for append) |
| `logging.format` | `json` | `json` or `text`; anything else is an error |
| `logging.level` | `info` | `debug`, `info`, `warn` or `error`; anything else is an error |

## Environment

| Variable | Effect |
|----------|--------|
| `STEP_OCSP_DB_PASSWORD` | the database password; replaces `database.password` and `database.password_file` |
| `STEP_OCSP_DB_PASSWORD_FILE` | file holding the password; replaces the same two |

## Limits

Both listeners use `ReadHeaderTimeout` 5s, `ReadTimeout` 10s, `WriteTimeout` 10s and a 16 KiB header limit. The
request body is limited to 10 KiB. On SIGTERM `/readyz` fails for `server.shutdown_delay`, then the listeners drain for up to 10s.
