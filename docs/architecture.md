# Architecture

## Components

| Component | Responsibility |
| --- | --- |
| `Authority`, `Bounds` | Immutable authority intersection, minimum expiry and depth decision |
| `BoundedTokenExchangeProvider` | Verify native inputs, evaluate current native policies, constrain the output before signing |
| `GrantDocument`, `SoftwareProfile` | Strict grant schema and deployment limits |
| `ChainState` | Expiring inherited-chain evidence and atomic actor consumption |
| `TaskContext` | Optional [task authorization](task-authorization.md) endpoints and state |
| `AdministrativeGrants`, `DelegationPage`, `DelegationSettings` | Component storage, server validation and console forms |
| `AdministrationResource`, `CapabilityResource` | Authenticated diagnostics and public discovery |

The kernel does not depend on Kubernetes, an operator or a token broker. The
bridge uses private Keycloak APIs, so each supported SDK gets its own build.

## Issuance

1. The realm administrator selects `software-v1`.
2. The requester authenticates with a native confidential client method and sends
   actor and subject access tokens.
3. Keycloak verifies both tokens. The provider resolves one committed grant for
   requester, subject and audience and rechecks the bound client identities.
4. Current native service-account memberships and Authorization Services policies
   must allow the requested resource/scope permissions for both parties.
5. The provider intersects input authority, grant and live policy; inherited chain
   evidence constrains depth and TTL. Empty intersections, alternate routes,
   unsupported token types and sender constraints are refused.
6. The actor JTI is consumed atomically. Keycloak signs an access token with one
   audience, bounded expiry, attenuated permissions and `act`. Private expiring
   evidence records the inherited limits, never raw tokens.

A failure after actor consumption can burn the input without returning a token;
callers obtain a new actor token. Issuance is not exactly-once.

## State and clustering

Single-use actor and chain records use Keycloak's single-use object store. The
qualified topology enables `stateless` so they live in a shared PostgreSQL
database. Other cache topologies, including cache-only state, are not qualified.

## Configuration storage

Console-managed grants are one native component each, so independent entries never
overwrite a shared document. The generated grant snapshot is deterministic across
JVMs, so ancestor hashes are stable. Changing or removing a grant invalidates
further chaining from tokens issued under it. External writers use the attribute
protocol described in the [configuration reference](configuration.md#external-writers).

## Revocation

Withdrawal prevents future issuance and further exchange of recorded descendant
chains. Issued, offline-validated tokens are bounded by expiry, not revoked
instantly. Task-bound tokens add a mandatory online check that honours cancellation.
