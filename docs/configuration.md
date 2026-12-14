# Configuration reference

## Realm prerequisites

- Keep standard token exchange V2 enabled and build every node with the same
  features (`stateless`; `declarative-ui` for the console).
- Use a realm dedicated to the software profile. Activation sets the realm
  attribute `oauth.bounded-delegation.profile=software-v1`. Unknown or blank values
  refuse bounded requests; only removing the attribute restores native exchange.
- Actor and subject are distinct, enabled, confidential OIDC clients with service
  accounts. Enable standard token exchange on the actor.
- The audience is an enabled confidential Authorization Services resource server
  in enforcing mode. Its native resources, scopes and policies must authorize both
  clients; a bounded grant never adds native permissions.
- Enable **Realm settings → Events → Admin events** to audit grant changes.

## Console

1. In **Realm settings → Bounded delegation**, enable the software profile and save.
2. In **Bounded delegations**, choose **Create item** and give the delegation a name.
3. Select actor, subject and audience; enter the exact resource name from the
   audience's **Authorization → Resources** and existing scope names.
4. Set maximum lifetime (1–600 seconds) and inherited depth (1–4), enable and save.
5. Edit an entry to change scopes or limits; disable or delete it to withdraw
   future issuance.

One resource is supported per actor/subject/audience pair. Client and resource
UUIDs are bound at creation: renaming a client keeps its grant, while a replacement
client reusing the name inherits nothing. Changing identities requires a new entry.

## Admin API

| Operation | Endpoint | Permission |
| --- | --- | --- |
| List | `GET /admin/realms/REALM/components?type=org.keycloak.services.ui.extend.UiPageProvider&providerId=Bounded%20delegations` | `view-realm` |
| Create | `POST /admin/realms/REALM/components` | `manage-realm` |
| Read / update / delete | `GET`, `PUT`, `DELETE /admin/realms/REALM/components/COMPONENT_ID` | `view-realm` / `manage-realm` |
| Diagnostics | `GET /admin/realms/REALM/bounded-delegation` | `view-realm` |
| Discovery (public) | `GET /realms/REALM/bounded-delegation` | none |

[examples/administrative-grant.json](../examples/administrative-grant.json) is a
complete create payload. Create returns 201 with the component location; update
and delete return 204. Read the full component before updating it and keep its
server-generated identity fields. Same-entry updates use Keycloak's
last-committed-write semantics; conflicting grants that make actor/subject
selection ambiguous fail closed at issuance. Since Keycloak 26.8.2, a service
account automating this API needs the built-in `kc-admin-api` client scope.

Diagnostics report each grant as `configured`, `disabled`, `invalid_configuration`
or `external_writer_conflict`. `configured` is structural; native authorization is
evaluated again at issuance with the actual input tokens. Discovery exposes the
contract, versions, limits and activation state, never grants, identities or tokens.

## External writers

Automation may instead write the grant document directly. The audience attribute
`oauth.bounded-delegation.v1` holds a version-1 grant document
([examples/grant.json](../examples/grant.json); parser:
[GrantDocument.java](../src/main/java/io/alien6/keycloak/delegation/GrantDocument.java)).
Only phase `Committed` executes. Each binding names a native client UUID and an
administrator-controlled attribute/value that must still match at issuance.
Unknown fields, duplicate keys and oversized documents are rejected.

The actor attribute `oauth.bounded-delegation.actor.v1` prevents omitting
`actor_token` from falling through to ordinary exchange. Writers own its lifecycle
and must preserve other writers' values. An audience owned by an external document
is refused by the console and API and never overwritten or merged; diagnostics
report a conflict if both appear.

## Exchange request

The requester authenticates normally and posts to the realm token endpoint with
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token`,
`actor_token`, both token types `urn:ietf:params:oauth:token-type:access_token`
and the declared `audience`. Inputs must carry overlapping UMA permissions; each
signed `sub` must equal the current service-account user UUID. Refresh tokens,
undeclared resource indicators, excess scopes and unsupported options are refused.

## Withdrawal, upgrade and removal

Withdrawing a grant stops future issuance and further chaining; issued offline
JWTs stay valid until expiry. The actor guard remains after withdrawal.

To disable the profile, withdraw every grant through its owner, wait the maximum
remaining token lifetime, then disable it in the settings form, which requires
explicit expiry confirmation. Remove the JAR only afterwards, in a rebuilt image.
Never uninstall the provider as an immediate revocation mechanism.

Upgrade in a coordinated maintenance window with a JAR built for the destination
SDK, preserving the database. Mixed-version rolling upgrades are not qualified.
