#!/usr/bin/env bash
# End-to-end check: a real PKI made with the step CLI, step-ca's two tables in a
# throwaway PostgreSQL container, the step-ocsp binary with a software KMS, and
# openssl as the client. openssl verifies each reply's signature and the
# responder's chain to the root (-CAfile), so a status alone is not enough.
#
# Needs: go, docker, openssl, the step CLI, python3, curl. Set STEP to the step
# binary if it is not on PATH.
set -euo pipefail

STEP=${STEP:-step}
PG_PORT=${PG_PORT:-55432}
OCSP_ADDR=127.0.0.1:18080
HEALTH_ADDR=127.0.0.1:18081
CONTAINER=step-ocsp-e2e-$$
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
SERVER_PID=

cleanup() {
	[[ -n "$SERVER_PID" ]] && kill "$SERVER_PID" 2>/dev/null || true
	docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

psql() { docker exec -i "$CONTAINER" psql -q -v ON_ERROR_STOP=1 -U postgres -d stepca "$@"; }

cd "$WORK"

echo "== PKI"
"$STEP" certificate create "e2e root" root.crt root.key --profile root-ca --no-password --insecure --kty EC >/dev/null
"$STEP" certificate create "e2e intermediate" int.crt int.key --profile intermediate-ca \
	--ca root.crt --ca-key root.key --no-password --insecure --kty EC >/dev/null
cat >responder.tpl <<'TPL'
{
	"subject": {{ toJson .Subject }},
	"keyUsage": ["digitalSignature"],
	"extKeyUsage": ["ocspSigning"],
	"extensions": [{"id": "1.3.6.1.5.5.7.48.1.5", "value": "BQA="}]
}
TPL
"$STEP" certificate create "e2e responder" responder.crt responder.key --template responder.tpl \
	--ca int.crt --ca-key int.key --no-password --insecure --kty EC >/dev/null
"$STEP" certificate create "leaf.example.test" leaf.crt leaf.key --san leaf.example.test \
	--ca int.crt --ca-key int.key --no-password --insecure --kty EC >/dev/null

# step-ca keys its tables by the serial in decimal.
SERIAL_HEX=$(openssl x509 -in leaf.crt -noout -serial | cut -d= -f2)
SERIAL=$(python3 -I -c 'import sys; print(int(sys.argv[1], 16))' "$SERIAL_HEX")

echo "== PostgreSQL"
docker run -d --name "$CONTAINER" -e POSTGRES_PASSWORD=e2e -e POSTGRES_DB=stepca \
	-p "127.0.0.1:$PG_PORT:5432" postgres:17-alpine >/dev/null
for _ in $(seq 60); do
	docker exec "$CONTAINER" pg_isready -q -U postgres -d stepca && break
	sleep 1
done
# The server restarts once while initializing: wait until a query works.
for _ in $(seq 30); do
	echo 'SELECT 1' | psql >/dev/null 2>&1 && break
	sleep 1
done
psql <<SQL
CREATE TABLE x509_certs (nkey BYTEA CHECK (length(nkey) > 0), nvalue BYTEA, PRIMARY KEY (nkey));
CREATE TABLE revoked_x509_certs (nkey BYTEA CHECK (length(nkey) > 0), nvalue BYTEA, PRIMARY KEY (nkey));
INSERT INTO x509_certs VALUES (convert_to('$SERIAL', 'UTF8'), '\x00');
SQL

echo "== step-ocsp"
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/step-ocsp" ./cmd/step-ocsp)
cat >config.yaml <<YAML
server: {listen: "$OCSP_ADDR", health_listen: "$HEALTH_ADDR"}
database: {host: 127.0.0.1, port: $PG_PORT, name: stepca, user: postgres, sslmode: disable}
signer: {kms: "softkms:", key: "softkms:path=$WORK/responder.key"}
certificates: {responder: $WORK/responder.crt, issuer: $WORK/int.crt}
logging: {output: $WORK/step-ocsp.log, format: text}
YAML
STEP_OCSP_DB_PASSWORD=e2e ./step-ocsp run -c config.yaml &
SERVER_PID=$!
for _ in $(seq 30); do
	curl -sf "http://$HEALTH_ADDR/readyz" >/dev/null && break
	kill -0 "$SERVER_PID" 2>/dev/null || { cat step-ocsp.log >&2; fail "step-ocsp exited"; }
	sleep 1
done
curl -sf "http://$HEALTH_ADDR/readyz" >/dev/null || { cat step-ocsp.log >&2; fail "step-ocsp is not ready"; }

# check STATE: query the responder and require a verified reply with that status.
check() {
	local want=$1 out
	out=$(openssl ocsp -issuer int.crt -cert leaf.crt -url "http://$OCSP_ADDR/ocsp" \
		-CAfile root.crt -resp_text 2>&1) || { echo "$out" >&2; fail "openssl ocsp failed (wanted $want)"; }
	echo "$out" | grep -q 'Response verify OK' || { echo "$out" >&2; fail "reply not verified (wanted $want)"; }
	echo "$out" | grep -q "^leaf.crt: $want\$" || { echo "$out" >&2; fail "status is not $want"; }
	echo "$out" | grep -E '^leaf.crt:|Response verify|This Update|Next Update|Revocation'
}

echo "== good"
check good

echo "== revoked, without restarting"
psql <<SQL
INSERT INTO revoked_x509_certs VALUES (convert_to('$SERIAL', 'UTF8'),
  convert_to('{"RevokedAt":"2026-01-02T03:04:05Z","ReasonCode":1}', 'UTF8'));
SQL
check revoked

echo "== GET form"
REQ=$(openssl ocsp -issuer int.crt -cert leaf.crt -reqout - | base64 -w0 | sed 's/+/%2B/g; s/\//%2F/g; s/=/%3D/g')
curl -sf -o get.der "http://$OCSP_ADDR/ocsp/$REQ"
openssl ocsp -respin get.der -issuer int.crt -cert leaf.crt -CAfile root.crt 2>&1 | grep -q '^leaf.crt: revoked$' \
	|| fail "GET reply is not revoked"

echo "PASS: good, then revoked, replies verified against the root"
