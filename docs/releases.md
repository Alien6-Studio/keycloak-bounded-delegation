# Releases

## Version and scope

Version **0.1.1** is the qualified software-service-account release
under the [support policy](support-policy.md). The stable publisher accepts only
the exact `release.stable_version` declared in `compatibility.json`, with its
reviewed support document. SNAPSHOTs and unreviewed stable versions are refused.
Prereleases remain explicitly classified as prereleases.

The 0.x administrative contract retains its initial-development marker and
existing wire bytes. Qualification covers the recorded exact SDKs and native
database-backed topology; it does not establish human delegation, sustained-load
SLAs, cache-only recovery or mixed-version rolling upgrade support.

The published 0.1.0 binaries are the immutable lifecycle baseline, pinned by
SHA-256 for each SDK they exist for. An SDK first qualified by this version
(26.8.2) has no earlier binary: its baseline is the signed 0.1.0 source rebuilt
for that SDK, and its evidence records `source-built` instead of `published`.
The rc.1 tag remains an unpublished historical candidate.
Existing tags and published assets are never moved, reused or overwritten.

One project version covers the extension contract. Every qualified Keycloak SDK
gets its own binary; private-SPI compatibility is never inferred from a shared
project version. Breaking grant-schema changes require a new contract/profile and
migration notes. Update the Maven version in a reviewed commit; packaged discovery
metadata is generated from that version.

## Distribution

Each SDK cell supplies:

- `bounded-delegation-VERSION-keycloak-SDK.jar`: thin provider, license and NOTICE.
- `...-sources.jar` and `...-javadoc.jar`.
- `...-sbom.json`: CycloneDX inventory including provided Keycloak dependencies,
  excluding test dependencies. These provided libraries are not shaded into the JAR.
- `...-qualification.json`: clean source/SDK identity, exact native outcomes and JAR SHA256.
- `...-cluster-qualification.json`: exact two-node topology, pinned images, JAR SHA256 and failure measurements.
- `...-lifecycle-qualification.json`: baseline/candidate JAR identities, persistent native graph, coordinated upgrade/rollback and guarded removal/reinstall checks.
- `release-SDK.json`: asset hashes and matrix-cell identity.

The complete bundle adds LICENSE, NOTICE, the exact committed source archive,
release notes and SHA256SUMS. GitHub provenance attestations cover every final
file, including the checksum list. An SBOM is an inventory, and an attestation
binds build identity/content; neither establishes absence of vulnerabilities.
This workflow publishes GitHub draft assets only. Maven Central namespace,
signing and publication are not configured or claimed; identical Maven
coordinates must never be overwritten with different SDK builds.

## Rehearse without publication

```sh
make release-dry-run KEYCLOAK_VERSION=26.7.5
make release-dry-run KEYCLOAK_VERSION=26.8.0
make release-dry-run KEYCLOAK_VERSION=26.8.1
make release-dry-run KEYCLOAK_VERSION=26.8.2
```

Each command runs native, two-node database-state and provider lifecycle qualification, generates all SDK assets and checks the
provider's Java 21 bytecode, packaged version/licenses, SDK inventory and hashes.
CI also downloads all immutable SDK candidates and exercises the full bundle
assembly. Candidate manifests are explicitly non-releasable. Local/CI rehearsal
does not exercise production GitHub OIDC signing or remote publication.

## Cut a qualified release

1. Review the roadmap, compatibility window, dependency/security findings and
   release notes. Close only qualification work supported by actual evidence.
2. Prepare a PR changing the POM and `release.stable_version` to the new version, reviewing CHANGELOG.md and updating
   README release status/badges and the supported-version security policy. Keep
   the complete SDK matrix and required `Extension checks` / CodeQL gates green.
3. Merge through protected main. Create a **signed annotated** tag such as
   `v0.1.1` for that exact GitHub-Verified source commit and push the tag.
   Both source and tag must be GitHub Verified; lightweight, foreign and moved
   tag identities are rejected. The workflow never creates or rewrites tags.
   Start the workflow while main still identifies that exact tagged commit.
   Eligibility runs its checker from the immutable workflow commit, never from
   unverified tag code, and requires the tag to match it. This also keeps the
   attested workflow/source identity equal to the actual artifact source.
4. Run the `Draft release` workflow **from main**, supplying that existing tag:

   ```sh
   gh workflow run release.yml --ref main -f tag=v0.1.1
   ```

5. Eligibility verifies tag/source signatures, protected-main ancestry and POM
   version. Source policy and every native SDK cell rerun on the exact revision.
   The publisher downloads only this run's SDK artifacts, verifies the complete
   inventory/hashes and rechecks the tag before attesting and creating a draft.
6. Review the draft's evidence, assets, notes and known limitations; publish it
   when ready. The workflow classifies the draft as stable or prerelease from
   the verified version; it never makes a release public automatically. If a draft/tag already exists, creation fails rather than
   overwriting existing release assets; inspect the earlier run before retrying.
   A retry of the original workflow run retains its source identity. Starting a
   new run after main advances requires a new reviewed release source; do not move tags.

Only the final draft job has content/attestation write permissions. It uses the
`release` environment restricted to workflows running from main. Build/test jobs
are read-only. These environment settings complement the versioned main/tag
rulesets; administration changes require review.

## Verify a download

```sh
sha256sum -c SHA256SUMS
gh attestation verify bounded-delegation-VERSION-keycloak-SDK.jar \
  --repo Alien6-Studio/keycloak-bounded-delegation
```

Match the attested source and exact SDK to the intended release. Copy only its
provider JAR to Keycloak's providers directory and rebuild the server. Review
[activation and safe withdrawal](installation.md) before installing or removing it. Published Hanko operators accept extension rc.2 and 0.1.0 at most; a consumer build
explicitly accepting 0.1.1 is needed before upgrading that deployment.
