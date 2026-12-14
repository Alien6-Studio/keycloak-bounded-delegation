# Contributing

This project maintains a Keycloak extension and prepares a focused contribution
to native Keycloak. Start with the [architecture](docs/architecture.md) and
[roadmap](docs/roadmap.md). Raise design
questions in Discussions and use issue templates for reproducible bugs/proposals.
Security and conduct reports use [SECURITY.md](SECURITY.md) and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

Include the extension revision, Keycloak/JDK versions, cache topology and a
synthetic configuration in reports. Alien6 Studio maintains this experimental
project on a best-effort basis; [CODEOWNERS](.github/CODEOWNERS) identifies the
maintainer. Maintainers review scope, compatibility and release evidence through
pull requests. Upstream Keycloak acceptance follows its own contribution process.

The Apache-2.0 source was extracted from `hankoshell-operator` at
[`7df9282`](https://github.com/Alien6-Studio/hankoshell-operator/commit/7df9282fa27b55c0af6186564d53ccf6c1de5942)
with subtree history and DCO sign-offs preserved. The original commit signature
remains in that repository; standalone changes use separately signed commits.

## Local development

Use JDK 21, Chrome for console tests, and the pinned Maven wrapper. Run SDK variants sequentially locally:

```sh
./mvnw spotless:apply
./mvnw verify
make integration-test KEYCLOAK_VERSION=26.7.5
make integration-test KEYCLOAK_VERSION=26.8.0
make integration-test KEYCLOAK_VERSION=26.8.1
make integration-test KEYCLOAK_VERSION=26.8.2
make release-dry-run KEYCLOAK_VERSION=26.8.2
```

The Java import-order, unused-import and wildcard checks follow the reviewed
Keycloak Spotless rules.
Native tests use Keycloak's own framework with real distributions and native
Admin/OAuth APIs. Keep the kernel small and independent; add functional regression
cases for changed issuance, policy, expiry, depth, replay and alternate routes.
Do not add mocking frameworks. Consumer tests are optional and separate.

## Qualification

`make integration-test KEYCLOAK_VERSION=VERSION` runs the unit tests and the
native functional suite with the official Keycloak test framework against a real
distribution: native clients, policies and grants, actual OAuth tokens, and a
Chrome console case (Selenium Manager resolves the driver; set
`SE_AVOID_STATS=true` to disable its statistics). The runner rejects absent,
failed, duplicate or skipped tests listed in [compatibility.json](compatibility.json)
and writes `target/VERSION/qualification/`, bound to source revision, SDK and JAR
SHA-256. CI requires clean committed source.

`make cluster-test KEYCLOAK_VERSION=VERSION` (Docker) starts two Keycloak nodes
on shared PostgreSQL from [digest-pinned images](cluster-images.json) with the
`stateless` feature. It checks cross-node replay, 1/10/100-request fan-out,
inherited limits, acknowledged policy withdrawal, kill/restart/rejoin, a
cache-only partition and task approval/cancellation, and records timings in
`qualification/cluster.json`. These are bounded lab samples, not a throughput SLA.

`make lifecycle-test KEYCLOAK_VERSION=VERSION` replaces both nodes' provider with
the pinned 0.1.0 baseline ([lifecycle-baseline.json](lifecycle-baseline.json);
rebuilt from signed source for SDKs 0.1.0 never shipped) and back, then removes
and reinstalls it, checking exchanges, replay evidence and guarded removal.

The optional [consumer workflow](.github/workflows/consumer-interop.yml) runs
Hanko's pinned harness against the built JAR; see
[Hanko integration](docs/integrations/hanko.md).

Install Python policy dependencies with `python3 -m pip install -r scripts/requirements.txt`.
Run `make hook-tools hooks-check policy-check`. Install the commit hook using
`python3 .tools/hook-tools/pre-commit.pyz install`. CI also checks the complete
SDK inventory, Maven/wrapper metadata, repository policy and release validation.

## Pull requests and certification

Explain the concrete behavior, compatibility and migration effect. Link the issue
or design decision, include qualification evidence and disclose AI-agent
assistance when applicable. Preserve the software-v1 wire contract unless a new
version and migration plan are reviewed. Adding an SDK requires real native tests;
changing a version string alone is insufficient.

Use signed commits with an author-matching DCO trailer (`git commit -s`). The PR
check examines every commit in the exact base/head range. GitHub Verified
Dependabot and GitHub Verified web-flow commits are the documented automation
exceptions. Squash merges retain contributor sign-offs and one matching the
resulting author. Verify GitHub's signature after integration.

Completed implementation tickets close at the implementation push with exact
commit/evidence references. Qualification tickets close only after all runtime
criteria pass. Do not describe the upstream proposal as accepted or the
experimental extension as stable.

## Releases

One project version covers the extension contract; each qualified SDK gets its
own JAR with sources, Javadoc, SBOM, qualification/cluster/lifecycle evidence,
checksums and provenance attestations. GitHub drafts are the only distribution;
Maven Central is not configured. Tags and published assets are never moved or
overwritten. Rehearse with `make release-dry-run KEYCLOAK_VERSION=VERSION`.

1. In a reviewed PR, update the POM version, `release.stable_version` in
   `compatibility.json`, CHANGELOG.md, README badges and the support policy.
2. After merge, push a **signed annotated** tag for that exact GitHub-Verified
   main commit, then run `gh workflow run release.yml --ref main -f tag=vVERSION`
   while main still points at it.
3. The workflow verifies signatures and ancestry, requalifies every SDK on that
   revision, rechecks hashes and creates a draft in the `release` environment.
4. Review the draft's evidence and limitations before publishing it. If a draft or
   tag already exists, the workflow fails instead of overwriting; a new release
   source needs a new reviewed commit and tag.

## Contributing to official Keycloak

Follow [Keycloak's current guide](https://github.com/keycloak/keycloak/blob/main/CONTRIBUTING.md)
and refresh the [reviewed baseline](upstream.json). Open an Ideas discussion with
the focused problem, native overlap and evidence before any issue or patch; port an agreed small scope to current upstream main using its native test
helpers and documentation. The prototype's administrative writer protocol is not
an upstream API proposal. All contributions remain Apache-2.0; the submitting
maintainer is responsible for understanding the code and responding to review.
