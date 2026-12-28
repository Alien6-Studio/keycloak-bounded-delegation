# Changelog

## Unreleased

- Pin the Hanko consumer harness to operator 1.3.0, which accepts extension 0.1.3, and cover Keycloak 26.7.5 and 26.8.4.

## 0.1.3

- Qualify and publish JARs for the stable Keycloak 26.7.5 and 26.8.4 SDKs only, and make 26.8.4 the default SDK. 26.8.4 supersedes 26.8.2 and carries the security fixes of 26.8.3 and 26.8.4; the 0.1.2 JAR for 26.8.2 remains available.
- State the operator compatibility boundary: Hanko operator 1.2.5 accepts extension 0.1.2 at most, and 0.1.3 needs an operator build that explicitly accepts it. The pinned consumer harness covers Keycloak 26.7.5 until such an operator is pinned.
- Update Surefire and Failsafe to 3.7.0, the source plugin to 3.5.0, the Maven wrapper to 3.4.0 and PyYAML to 6.0.5. RESTEasy stays on 6.2.19.Final, the version shipped by Keycloak; its major updates are no longer proposed separately.
- No change to the software-v1 wire contract, grant schema or administrative API. The lifecycle baseline keeps the published 0.1.0 JAR for 26.7.5 and uses the source-built 0.1.0 for 26.8.4.

## 0.1.2

- Qualify and publish JARs for the stable Keycloak 26.7.5 and 26.8.2 SDKs only. 26.8.0 and 26.8.1 are superseded by 26.8.2; their 0.1.1 JARs remain available.
- State the operator compatibility boundary correctly in generated release notes: Hanko operator 1.2.4 accepts extension 0.1.1 at most, and 0.1.2 needs an operator build that explicitly accepts it.
- Pin the Hanko consumer harness to operator 1.2.4.
- Consolidate the documentation: installation and administration move into the README, configuration and task authorization get dedicated pages, and superseded RFC, testing, release and upstream-proposal pages are removed.
- Extend unit coverage of the provider, administration and task-context paths.
- Update Maven to 3.10.3, Spotless to 3.12.0 and build-helper to 3.9.0. CI caches the Maven wrapper distribution and retries Central with backoff.
- No change to the software-v1 wire contract, grant schema or administrative API. The lifecycle baseline keeps the published 0.1.0 JAR for 26.7.5 and the source-built 0.1.0 for 26.8.2.

## 0.1.1

- Qualify Keycloak 26.8.2 alongside 26.7.5, 26.8.0 and 26.8.1 and make it the default SDK; pin its official image digest for the two-node lab.
- Use the published 0.1.0 binaries as the SHA-256-pinned lifecycle baseline. Keycloak 26.8.2 has no 0.1.0 binary: its baseline is the signed 0.1.0 source rebuilt for that SDK, recorded as `source-built` and refused if a published binary exists.
- Update Maven to 3.10.1, Spotless to 3.11.0, build-helper to 3.8.0, Surefire/Failsafe to 3.6.1, PyYAML to 6.0.4 and the SHA-pinned Java and Go setup actions.
- Keycloak 26.8.2 accepts Admin REST API tokens only when issued with its built-in `kc-admin-api` client scope. Automation that manages bounded delegations with its own service account must be assigned that scope; the native regression covers both the refusal and the scoped path.
- No change to the software-v1 wire contract, grant schema or administrative API.

## 0.1.0

- Publish a qualified software-service-account release for exact Keycloak 26.7.5, 26.8.0 and 26.8.1 SDKs; retain the initial-development protocol marker and optional task authorization.
- Require native/console, two-node database-state and lifecycle qualification on every exact release JAR. Exercise coordinated upgrade and rollback using the actual published rc.2 baseline binaries.
- Admit only the reviewed stable 0.1.0 version through the signed-tag release guard; keep source signatures, clean-source hashes, complete SDK evidence and provenance requirements.
- Add download-first installation and an explicit support policy, including the operator 1.1.0/rc.2 compatibility boundary.
- Preserve the original console-test exception if screenshot capture or browser shutdown also fails.

## 0.1.0-rc.2

- Fix the release guard's repository API endpoint, which rejected the unpublished rc.1 candidate before asset creation. Retain its signed tag unchanged.
- Require the exact signed service-account subject UUID at protected exchange and task endpoints; deleting and recreating a client name cannot revive the previous identity's bearer.
- Create disposable lab credentials exclusively with mode 0600 inside a private parent; mount only TLS material into the owned test containers.
- Update Maven to 3.10.0, Spotless to 3.10.4, build-helper to 3.6.2, CycloneDX to 2.9.3 and the SHA-pinned Python setup action to 7.1.0.
- Harden selected-profile routing and reject unsupported bounded-exchange form fields without standard-exchange fallback; preserve unselected native realms.
- Add HTTPS native regressions for separate protected audiences, mapper/duplicate-field refusal, fresh fan-out, replay and disabled inputs.
- Add digest-pinned two-node PostgreSQL/native database-state replay, chain, partition and recovery qualification for every supported SDK, with mandatory release evidence and measured limits.
- Add optional issuer-controlled task authorization for Hanko 1.1.0: one-use approvals bound to exact native inputs, signed context, cancellation and authenticated online recipient decisions. Preserve default software-v1 discovery and wire bytes; use an explicit legacy-refusal journal discriminator for task-required audiences.
- Refuse previously issued subject inputs after their client becomes public.
- Add native console forms and component Admin API for bounded software delegations, shared server validation, realm-scoped diagnostics, withdrawal safeguards and browser tests.
- Qualify Keycloak 26.8.1 alongside 26.7.5 and 26.8.0; update Maven test/build tools, JUnit, PyYAML hashes and Node 24 Actions.
- Simplify the README around installation and administration, with CI/license/Java/SDK/status badges.

- Reframe the project around Keycloak-native integration and a focused upstream proposal.
- Add standalone real-server tests using the official Keycloak framework; separate consumer interoperability.
- Add a pinned Maven wrapper, native formatting rules, packaged version metadata, sources/Javadoc and release SBOMs.
- Prepare signed-tag eligibility, asset/checksum verification, provenance attestations and draft-prerelease publication.
- Document installation, architecture, support, governance, roadmap and the current native downscoping overlap.

- Extract the experimental software-only bounded delegation extension from Hanko
  while preserving component history and source provenance.
- Qualify Java and real HTTPS interoperability on Keycloak 26.7.5 and 26.8.0.
- Add independent CI, DCO, repository protection auditing and dependency updates.

Maven Central publication is not configured. Historical prerelease assets and signed tags remain unchanged.
