# Task authorization

Optional, experimental extension of `software-v1`: a trusted task authority
approves one exact delegated operation, and the recipient checks it online before
acting. The default software profile is unchanged when it is not enabled.

## Trust boundary

The task authority is a confidential service account distinct from actor, subject
and recipient. It authenticates the real assignment before registering it; agent
cards, task IDs, prompts and tool descriptions never grant authority. The extension
contains no A2A or MCP codec.

## Configuration

- Realm attributes: `oauth.bounded-delegation.task.profile=task-bound-software`
  and `oauth.bounded-delegation.task.issuer` set to a strict client binding
  (id, attribute, value) resolving to the authority's service account.
- Native database-backed single-use state (`stateless`) is mandatory.
- Task-required audiences store `version: 2`, `profile: task-bound-software` in
  `oauth.bounded-delegation.v1`, so legacy parsers refuse them. Only `Committed`
  executes; task grants allow one hop. Version-1 audiences are unaffected.

## Protocol

Private operations require HTTPS and a confidential service-account token whose
sole audience is `bounded-delegation-task-context`. Responses are `no-store` and
errors return bounded reasons without request bodies or token material.

| Operation | Caller | Effect |
| --- | --- | --- |
| `GET /realms/REALM/bounded-delegation/task-context` | anyone | Public discovery (`bounded-delegation/task-reference-v1`) |
| `POST .../task-context/contexts` | task authority | Register audience, grant, exact actor/subject JTIs and subjects, permission subset, SHA-256 of operation parameters and TTL (1–600 s); returns context and approval references |
| token exchange with `task_context` | requester | Consumes the approval (≤ 30 s, single use) with the exact inputs |
| `POST .../task-context/check` | recipient | Online decision for reference, output JTI, parameters hash, resource and scope |
| `DELETE .../task-context/contexts/{reference}` | originating authority | Cancels the context |

The issuer computes the policy fingerprint; references are independent 256-bit
random values and native state stores no token or token hash. The output carries
`urn:alien6:bounded-delegation:task` with contract version, context reference,
parameters hash and fingerprint.

The recipient first verifies signature, issuer, audience, expiry and permissions,
then calls `check` before each protected operation. The check re-evaluates the
context, identities, live native policies, cancellation and expiry; missing state
refuses.

## Limits

Approval is single-use for issuance; the online check authorizes, it does not make
business execution exactly-once. An operation admitted before a cancellation may
finish, and offline verification alone ignores cancellation. Further hops need a
new authorization.

To opt out, withdraw task grants, cancel contexts, keep actor guards and wait the
remaining lifetimes before restoring an older schema or provider. A version-2
document is never reinterpreted as version 1.
