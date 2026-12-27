# Security policy

## Support policy

Version `0.1.3` is the qualified release. Each JAR supports only its exact Keycloak
SDK listed in [compatibility.json](compatibility.json), with Java 21. Every release
JAR must pass, on the exact signed source, the native/console cases, two-node
database-state cases and lifecycle invariants listed there, plus class-byte, SBOM,
checksum and provenance checks. There is no LTS branch or response-time SLA.

Qualified scope: explicit realm activation, distinct confidential service-account
clients, native Authorization Services permission intersection, bounded audience,
lifetime and depth, replay refusal, console/Admin API administration, optional
task authorization, the two-node shared-PostgreSQL `stateless` topology and
coordinated 0.1.0-to-0.1.3 replacement, rollback and guarded removal.

The 0.x administrative contract is still in initial development and its discovery
marker `experimental: true` stays part of the wire contract. Breaking changes need
a new contract version and migration notes. Human delegation, cache-only state,
mixed-version rolling upgrades, other topologies and sustained production load are
outside qualification. Hanko operator 1.2.5 accepts up to extension
0.1.2, operator 1.2.4 up to 0.1.1 and earlier operators rc.2 and 0.1.0 at most;
0.1.3 needs a later operator that explicitly accepts it.

## Reporting

Report vulnerabilities through the [private reporting form](https://github.com/Alien6-Studio/keycloak-bounded-delegation/security/advisories/new).
If unavailable, contact [contact@alien6.com](mailto:contact@alien6.com) to request
a secure channel before sharing details. Include the affected revision, exact
Keycloak version, cache topology, impact and a synthetic reproducer. Exclude
credentials, raw tokens, private keys and customer data.

## Runtime boundaries

The software-only profile requires explicit realm activation and administrator
configuration. It does not qualify human consent or impersonation. Offline JWTs
remain valid until their bounded expiry; instant resource-side revocation is not
claimed. Remaining gaps are tracked in the [roadmap](docs/roadmap.md). Consumer
deployment tests remain with consumers. See the
[configuration reference](docs/configuration.md#withdrawal-upgrade-and-removal)
for safe withdrawal.

## Administration

Console-managed grants use native component Admin API permissions: `view-realm`
for reads and `manage-realm` for writes, scoped to the target realm. Enable native
administrative events to audit changes. The authenticated diagnostics endpoint
exposes structural state, never tokens or credentials; the public discovery
endpoint retains its limited seven-field contract. External-writer documents are
not overwritten or silently merged. Actor protection remains after withdrawal.
See the [configuration reference](docs/configuration.md) for writer ownership, same-entry
concurrency and the administrator's expiry confirmation before disabling enforcement.

## Repository protections

[Default-branch](.github/rulesets/default-branch.json) and
[tag](.github/rulesets/release-tags.json) rulesets require signed commits, linear
history, squash PRs, resolved review threads and the up-to-date `Extension checks`
aggregate bound to GitHub Actions. CodeQL blocks errors and high-or-higher
security findings. Force pushes and deletion are blocked, with no bypass actors.
No independent approving reviewer is currently
required; [CODEOWNERS](.github/CODEOWNERS) identifies the maintainer.

`make policy-check` checks the reviewed exports. `python3 scripts/check-rulesets.py
--live` compares the actual GitHub configuration using read-only requests.
The weekly CI audit checks all visible policy and explicitly warns when GitHub
hides bypass lists from its read-only token. A full administrator audit must
confirm those lists; an omitted list is never treated as empty.

Actions receive read-only repository permissions and cannot approve PRs.
Dependencies and Actions have weekly Dependabot updates; secret scanning, push
protection, dependency alerts and private vulnerability reporting are enabled.
The release workflow can create a draft release only after verified-tag and
complete SDK qualification gates. Stable publication requires the exact reviewed version/support policy and the
complete native, two-node database-state and pinned-0.1.0-baseline lifecycle evidence. It never creates tags or deploys to Maven Central; see
[CONTRIBUTING.md](CONTRIBUTING.md#releases).

The draft release publisher uses the [reviewed `release` environment](.github/release-environment.json), restricted to workflow
runs from main. It rechecks GitHub-Verified source/tag identity and artifact hashes
before attestation and draft creation. Build jobs remain read-only; OIDC/provenance and actual downloaded files must be verified before public
publication. Downloaded
artifact integrity and SDK/version matching are required before installation.
