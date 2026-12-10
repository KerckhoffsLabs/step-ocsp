# Security policy

## Scope

In scope:

- the `step-ocsp` command (`cmd/step-ocsp` and the `internal/` packages it is built from);
- replies: a `good` reply for a certificate that is revoked or unknown, a signed reply for a certificate of another
  issuer, or a database error that ends in anything but `tryLater`;
- the signature: a reply signed by a key other than the configured one, or by a responder certificate that
  failed the startup checks;
- the database access: anything beyond `SELECT nvalue FROM <table> WHERE nkey = $1` on step-ca's two tables;
- secret handling: the database password ends up in logs, error messages or anywhere else outside the process;
- request parsing: a request that crashes the process or exhausts its resources despite the limits in
  `docs/configuration.md`;
- the workflows that build and test the responder.

Out of scope:

- vulnerabilities in step-ca, PostgreSQL, the KMS or their SDKs: report those to their maintainers. A vulnerable
  dependency version that this project should move off is in scope;
- findings that require an already-compromised host, or access to the responder's configuration, environment or KMS key;
- request floods: rate limiting is a planned follow-up, and until then the endpoint must be source-restricted, as the
  README says;
- deployments that go against the documentation, such as a database user with more than `SELECT` on the two tables;
- the code under `test/`, which does not ship, unless it compromises CI.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/KerckhoffsLabs/step-ocsp/security/advisories/new)
(Security, then Advisories, then *Report a vulnerability*). It is the only channel: reports by email are not accepted.

Please include:

- the affected version or commit, the Go version it was built with, the operating system and architecture;
- the step-ca version and the relevant part of its database schema;
- a description and, where possible, a minimal reproduction (`test/e2e/run.sh` shows how to run the responder against a
  throwaway database);
- the impact you foresee.

Never include real secrets, keys or certificates of a production CA in a report: use placeholders or a test PKI.

## What to expect

- **Acknowledgement** within 10 working days.
- An initial assessment and a severity (CVSS) within 15 working days.
- Coordinated disclosure: the fix and the advisory are published together, with a CVE requested through GitHub when one
  is warranted. You are credited unless you prefer to remain anonymous.

## Supported versions

Only the latest release receives security fixes, as a new release. Until the first release, fixes land on `main`.
