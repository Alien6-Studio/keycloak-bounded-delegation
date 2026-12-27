# Hanko consumer integration

Hanko is an external consumer of this generic Keycloak extension. Its operator
resolves Kubernetes references and ownership, writes administrative grants and
recovers its Prepared/Applied/Verified/Committed transaction. Those concerns are
not dependencies of the provider or the proposed native Keycloak controls.

[compatibility.json](../../compatibility.json) records the exact reviewed
consumer harness revision and named outcomes. To run its optional real HTTPS
interop tests, provide a clean checkout of that revision:

```sh
make consumer-test KEYCLOAK_VERSION=26.7.5 QUALIFICATION_DIR=/path/to/pinned/hankoshell-operator
```

The extension source and JAR are built here. The Go/race/controller harness runs
in the consumer checkout and records both revisions and the artifact hash.
The consumer workflow is manual/weekly; the main extension CI needs no checkout
or credentials for Hanko. Installed Kubernetes and consumer workload qualification
remain tracked in [Hanko #71](https://github.com/Alien6-Studio/hankoshell-operator/issues/71).

Hanko pins its own reviewed extension commit. A release here does not silently
upgrade or enable a consumer's deployment. The software-v1 administrative wire
contract is retained while the upstream design is discussed independently.

The pinned harness (operator 1.2.5) covers Keycloak **26.7.5** among the SDKs
qualified here and explicitly accepts extension rc.2, 0.1.0, 0.1.1 and 0.1.2 with
every existing software/task guard. It refuses 0.1.3 and has no Keycloak 26.8.4
fixture until a later operator revision is pinned. Its window is
recorded separately under `integrations.hanko.keycloak`. Unsupported consumer
SDKs are rejected before build or Docker access.

**Hanko operator 1.2.5 accepts up to extension 0.1.2**, so 0.1.3 needs a later
operator; operator 1.2.4 accepts up to 0.1.1 and earlier published operators rc.2
and 0.1.0 at most (operator 1.1.0: rc.2 only). Installing an extension does not
upgrade an operator's compiled capability checks: upgrade the operator first, or
keep an accepted extension version. Preserve the database, native identities and journals
through a coordinated maintenance window; no mixed-version rolling upgrade is
qualified.
