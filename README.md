# Keycloak Bounded Delegation

[![CI](https://github.com/Alien6-Studio/keycloak-bounded-delegation/actions/workflows/ci.yml/badge.svg)](https://github.com/Alien6-Studio/keycloak-bounded-delegation/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Java 21](https://img.shields.io/badge/Java-21-007396)](CONTRIBUTING.md)
[![Keycloak compatibility](https://img.shields.io/badge/Keycloak-26.7.5%20%7C%2026.8.4-4d4d4d)](compatibility.json)
[![Contract: 0.x](https://img.shields.io/badge/contract-initial%20development-orange)](SECURITY.md#support-policy)
[![Release 0.1.3](https://img.shields.io/badge/release-0.1.3-blue)](https://github.com/Alien6-Studio/keycloak-bounded-delegation/releases/tag/v0.1.3)

Identity and bounded delegation for **agentic infrastructure**, built on
Keycloak's software service accounts.

Keycloak authenticates each agent or workload under its own identity. This
extension lets one act on behalf of another with **bounded permissions, audience,
lifetime and delegation depth**. A protected tool or API can distinguish who is
acting, for whom, and which operations the resulting token permits.

This is an independent Apache-2.0 extension maintained by Alien6 Studio. A focused
contribution to native Keycloak is planned; nothing has been submitted or
accepted upstream (see the [roadmap](docs/roadmap.md)).

## What it brings

- **Distinct software identities.** Agents, workers and protected services use
  native Keycloak clients and service accounts. The extension verifies separate
  actor and subject identities against their current native bindings.
- **Permission limited to the requested work.** Delegated resource/scope
  permissions must be allowed by both input tokens, current native authorization
  policies and an explicit grant. The output targets one audience, with bounded
  expiry and depth.
- **Who acts for whom.** The signed token keeps the subject and the acting
  identity in `act`, including inherited actor history across chained delegation.
- **Optional approval for a particular task.** A trusted task authority binds a
  single-use approval to exact inputs, audience, permissions and operation
  parameters; the recipient checks the task online before each operation. See
  [task authorization](docs/task-authorization.md).

For example, an orchestrator can delegate reading one invoice to a worker through
an MCP tool for **30 seconds and one hop**. Writing the invoice or using that
token at a different API is refused.

```mermaid
flowchart LR
  A["Delegating service / agent A"] -->|"Authenticated assignment"| X["Trusted adapter / task authority"]
  B["Worker agent B"] -->|"Own authenticated identity"| X
  X -->|"Actor + subject evidence"| K["Keycloak + Bounded Delegation"]
  K -->|"Signed, bounded access token"| X
  X -->|"Tool call with token"| T["MCP tool / protected API"]
  T -->|"Online check for task-required calls"| K
```

The adapter keeps credentials and tokens outside model prompts and outputs. A2A
and MCP handling live in the integrating services; the extension supplies
protocol-independent delegation controls. See the [architecture](docs/architecture.md).

## Install

Use the JAR matching the exact Keycloak server version (**26.7.5** or
**26.8.4**) with Java 21. For Keycloak 26.8.4:

```sh
gh release download v0.1.3 --repo Alien6-Studio/keycloak-bounded-delegation \
  --pattern bounded-delegation-0.1.3-keycloak-26.8.4.jar --pattern SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify bounded-delegation-0.1.3-keycloak-26.8.4.jar \
  --repo Alien6-Studio/keycloak-bounded-delegation
cp bounded-delegation-0.1.3-keycloak-26.8.4.jar "$KEYCLOAK_HOME/providers/"
"$KEYCLOAK_HOME/bin/kc.sh" build --features=stateless,declarative-ui
```

Restart every node with the same features. `stateless` keeps single-use state in
the database (the qualified two-node topology uses shared PostgreSQL);
`declarative-ui` enables the console forms and can be omitted for API-only use.
Never install the sources or Javadoc JARs in `providers/`. To build from source:
`./mvnw -Dkeycloak.version=26.8.4 verify` produces
`target/26.8.4/bounded-delegation-keycloak-26.8.4.jar`.

Keycloak 26.8.0 to 26.8.3 are superseded by 26.8.4, which carries security fixes:
upgrade Keycloak. Until then, extension 0.1.2 still covers 26.8.2, and 0.1.1 covers
26.8.0 and 26.8.1. No release covers 26.8.3.

Hanko operator 1.2.5 accepts up to extension 0.1.2, operator 1.2.4 up to 0.1.1 and
earlier operators rc.2 and 0.1.0 at most. Extension 0.1.3 needs a later operator
that explicitly accepts it: upgrade the operator first (see
[Hanko integration](docs/integrations/hanko.md)).

## Configure

In a realm dedicated to software delegation:

1. Create confidential OIDC actor and subject clients with service accounts, and
   enable standard token exchange on the actor.
2. Make the audience an Authorization Services resource server in enforcing mode,
   with resources, scopes and native policies authorizing both clients.
3. Activate **Realm settings → Bounded delegation**.
4. Open **Bounded delegations**, select actor, subject and audience, enter the
   resource and scopes, and set lifetime (≤ 600 s) and depth (≤ 4).

The same configuration is available through the component Admin API; see the
[configuration reference](docs/configuration.md) and
[examples/administrative-grant.json](examples/administrative-grant.json).

The requester then calls the realm's standard token endpoint:

```sh
curl -s "$KEYCLOAK_URL/realms/$REALM/protocol/openid-connect/token" \
  -u "$ACTOR_CLIENT_ID:$ACTOR_CLIENT_SECRET" \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$SUBJECT_TOKEN" \
  -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d actor_token="$ACTOR_TOKEN" \
  -d actor_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=api
```

Keep tokens and client secrets out of shell history and logs.

## What it enforces

- Resource/scope permissions shared by both input tokens, the grant and current native policies.
- One declared audience, at most **600 seconds** and **four inherited hops**.
- Actor replay protection; refusal of stale identity bindings and changed ancestor grants.
- Console/API administration with native permissions, validation and admin events.

The current profile supports **software service accounts and UMA permissions**.
Human delegation, sustained production load and unlisted cache topologies are not
qualified. Withdrawing a grant stops future issuance; already issued offline JWTs
remain valid until expiry. See [SECURITY.md](SECURITY.md).

## Develop and contribute

Build with **JDK 21** and the Maven wrapper (`./mvnw verify`), then run the
functional and console tests against a real Keycloak distribution with
`make integration-test KEYCLOAK_VERSION=26.8.4`. See [CONTRIBUTING.md](CONTRIBUTING.md)
for the test matrix and release process.
