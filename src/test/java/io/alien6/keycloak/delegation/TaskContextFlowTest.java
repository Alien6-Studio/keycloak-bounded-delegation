/* SPDX-License-Identifier: Apache-2.0 */
package io.alien6.keycloak.delegation;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.keycloak.common.Profile;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.idm.authorization.Permission;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static io.alien6.keycloak.delegation.FakeRealm.code;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaskContextFlowTest {
    private static final String HASH = "a".repeat(64);
    private static final Map<String, Set<String>> READ = Map.of("invoice", Set.of("read"));
    private static final String ISSUER = "{\"id\":\"issuer\",\"attribute\":\"@keycloak.client.uuid\",\"value\":\"issuer\"}";
    private static final String DOCUMENT = """
            {"version":2,"profile":"task-bound-software","phase":"Committed","ownerUID":"owner","revision":"r","realmID":"realm",
             "audience":{"id":"api","attribute":"@keycloak.client.uuid","value":"api"},"grants":[{"name":"read",
             "actor":{"id":"actor","attribute":"@keycloak.client.uuid","value":"actor"},
             "subject":{"id":"subject","attribute":"@keycloak.client.uuid","value":"subject"},
             "conditions":[{"kind":"role","id":"delegate"}],
             "authority":{"scopes":[],"realmRoles":[],"clientRoles":{},"permissions":{"invoice":["read"]}},"maxDepth":1,"maxTTLSeconds":30}]}
            """;

    private final FakeRealm world = new FakeRealm();
    private FakeRealm.Client issuer;
    private FakeRealm.Client api;

    @BeforeEach void enableTaskProfile() {
        Profile.init(Profile.ProfileName.DEFAULT, Map.of(Profile.Feature.STATELESS, true, Profile.Feature.TOKEN_EXCHANGE_STANDARD_V2, true));
        world.attributes.put(GrantDocument.REALM_ATTRIBUTE, SoftwareProfile.ID);
        world.attributes.put(TaskContext.PROFILE_ATTRIBUTE, TaskContext.PROFILE);
        world.attributes.put(TaskContext.ISSUER_ATTRIBUTE, ISSUER);
        issuer = world.software("issuer");
        world.software("actor");
        world.software("subject");
        api = world.client("api");
        api.attributes.put(GrantDocument.ATTRIBUTE, DOCUMENT);
    }

    @AfterEach void resetProfile() {
        Profile.reset();
    }

    private static TaskContext.Registration registration(String grant, String actorSubject, Map<String, Set<String>> permissions) {
        return new TaskContext.Registration("api", grant, "actor-jti", "subject-jti", actorSubject, "subject-user", permissions, HASH, 60);
    }

    private TaskContext.Created created() {
        return TaskContext.create(world.session, world.realm, "issuer", registration("read", "actor-user", READ), 1000);
    }

    private static AccessToken token(String id, String subject) {
        AccessToken token = new AccessToken();
        token.id(id);
        token.subject(subject);
        return token;
    }

    private TaskContext.Admission admission(String approval, String actorJti) {
        GrantDocument document = GrantDocument.parse(DOCUMENT);
        return new TaskContext.Admission(document, DOCUMENT, document.grants().getFirst(), token(actorJti, "actor-user"),
                token("subject-jti", "subject-user"), new Authority(Set.of(), Set.of(), Map.of(), READ), approval);
    }

    @Test void capabilityRequiresEveryRealmAndServerPrerequisite() {
        assertTrue(TaskContext.enabled(world.session, world.realm));
        assertEquals("issuer", TaskContext.issuer(world.session, world.realm).id());
        assertFalse(TaskContext.enabled(null, world.realm));
        assertFalse(TaskContext.enabled(world.session, null));
        for (String attribute : List.of(GrantDocument.REALM_ATTRIBUTE, TaskContext.PROFILE_ATTRIBUTE, TaskContext.ISSUER_ATTRIBUTE)) {
            String value = world.attributes.remove(attribute);
            assertEquals("task_capability_unavailable", code(() -> TaskContext.issuer(world.session, world.realm)));
            world.attributes.put(attribute, value);
        }
        for (Profile.Feature feature : List.of(Profile.Feature.STATELESS, Profile.Feature.TOKEN_EXCHANGE_STANDARD_V2)) {
            Profile.reset();
            Map<Profile.Feature, Boolean> features = new EnumMap<>(Map.of(Profile.Feature.STATELESS, true, Profile.Feature.TOKEN_EXCHANGE_STANDARD_V2, true));
            features.put(feature, false);
            Profile.init(Profile.ProfileName.DEFAULT, features);
            assertFalse(TaskContext.enabled(world.session, world.realm));
        }
    }

    @Test void issuerMustBeAnEnabledConfidentialServiceAccount() {
        world.attributes.put(TaskContext.ISSUER_ATTRIBUTE, "{");
        assertEquals("task_input_invalid", code(() -> TaskContext.issuer(world.session, world.realm)));
        world.attributes.put(TaskContext.ISSUER_ATTRIBUTE, ISSUER);
        issuer.publicClient = true;
        assertEquals("task_identity_unavailable", code(() -> TaskContext.issuer(world.session, world.realm)));
        issuer.publicClient = false;
        issuer.serviceAccounts = false;
        assertEquals("task_identity_unavailable", code(() -> TaskContext.issuer(world.session, world.realm)));
        issuer.serviceAccounts = true;
        world.users.get("issuer-user").enabled = false;
        assertEquals("task_identity_unavailable", code(() -> TaskContext.issuer(world.session, world.realm)));
        world.users.remove("issuer-user");
        assertEquals("task_identity_unavailable", code(() -> TaskContext.issuer(world.session, world.realm)));
    }

    @Test void registrationsAreNamedHashedAndBounded() {
        Map<String, Set<String>> wide = IntStream.range(0, 17).boxed().collect(Collectors.toMap(i -> "r" + i, i -> Set.of("read")));
        List<Runnable> invalid = List.of(
                () -> TaskContext.parse("{\"grant\":\"read\",\"ttlSeconds\":60}", TaskContext.Registration.class),
                () -> new TaskContext.Registration("api", "read", "a", "s", "a", "s", READ, HASH, 0),
                () -> new TaskContext.Registration("api", "read", "a", "s", "a", "s", READ, HASH, 601),
                () -> new TaskContext.Registration("api", "read", "a", "s", "a", "s", READ, null, 60),
                () -> new TaskContext.Registration("api", "read", "a", "s", "a", "s", READ, "A".repeat(64), 60),
                () -> new TaskContext.Registration("api", "read", "a", "s", "a", "s", Map.of(), HASH, 60),
                () -> new TaskContext.Registration("api", "read", "a", "s", "a", "s", wide, HASH, 60),
                () -> TaskContext.parse(null, TaskContext.Registration.class),
                () -> TaskContext.parse(" ".repeat(32769), TaskContext.Registration.class));
        invalid.forEach(action -> assertEquals("task_input_invalid", code(action)));
    }

    @Test void creationBindsTheIssuerGrantAndServiceAccounts() {
        assertEquals("task_issuer_required", code(() -> TaskContext.create(world.session, world.realm, "actor", registration("read", "actor-user", READ), 1000)));
        assertEquals("task_grant_unavailable", code(() -> TaskContext.create(world.session, world.realm, "issuer", registration("write", "actor-user", READ), 1000)));
        assertEquals("task_binding_invalid", code(() -> TaskContext.create(world.session, world.realm, "issuer", registration("read", "subject-user", READ), 1000)));
        assertEquals("task_binding_invalid", code(() -> TaskContext.create(world.session, world.realm, "issuer",
                registration("read", "actor-user", Map.of("invoice", Set.of("write"))), 1000)));
        var other = new TaskContext.Registration("missing", "read", "a", "s", "a", "s", READ, HASH, 60);
        assertEquals("task_grant_unavailable", code(() -> TaskContext.create(world.session, world.realm, "issuer", other, 1000)));
        api.enabled = false;
        assertEquals("task_grant_unavailable", code(this::created));
    }

    @Test void creationRefusesSoftwareProfileDocumentsAndStorageFailures() {
        api.attributes.put(GrantDocument.ATTRIBUTE, DOCUMENT.replace("\"version\":2,\"profile\":\"task-bound-software\",", "\"version\":1,")
               .replace("\"maxDepth\":1", "\"maxDepth\":2"));
        assertEquals("task_grant_unavailable", code(this::created));
        api.attributes.put(GrantDocument.ATTRIBUTE, DOCUMENT.replace("\"realmID\":\"realm\"", "\"realmID\":\"other\""));
        assertEquals("task_grant_unavailable", code(this::created));
        api.attributes.put(GrantDocument.ATTRIBUTE, DOCUMENT);
        world.replaceFails = true;
        assertEquals("task_state_unavailable", code(this::created));
        world.replaceFails = false;
        world.storageFails = true;
        assertEquals("native_state_unavailable", code(this::created));
        assertTrue(world.rolledBack);
    }

    @Test void contextsExpireOnCancellationTimeAndPolicyChange() {
        var created = created();
        assertEquals(1030, created.expiresAt());
        assertEquals("issuer", TaskContext.current(world.session, world.realm, created.reference(), 1000).issuer().id());
        assertEquals("task_unavailable", code(() -> TaskContext.current(world.session, world.realm, "unknown", 1000)));
        assertEquals("task_input_invalid", code(() -> TaskContext.current(world.session, world.realm, " ", 1000)));
        assertEquals("task_inactive", code(() -> TaskContext.current(world.session, world.realm, created.reference(), 1030)));
        api.attributes.put(GrantDocument.ATTRIBUTE, DOCUMENT.replace("\"revision\":\"r\"", "\"revision\":\"changed\""));
        assertEquals("task_policy_stale", code(() -> TaskContext.current(world.session, world.realm, created.reference(), 1000)));
        api.attributes.put(GrantDocument.ATTRIBUTE, DOCUMENT);
        assertEquals("task_issuer_required", code(() -> TaskContext.cancel(world.session, world.realm, "actor", created.reference(), 1000)));
        TaskContext.cancel(world.session, world.realm, "issuer", created.reference(), 1000);
        assertEquals("task_inactive", code(() -> TaskContext.current(world.session, world.realm, created.reference(), 1000)));
    }

    @Test void admissionSpendsTheApprovalOnceForTheBoundTokens() {
        GrantDocument software = new GrantDocument(1, "Committed", "owner", "r", FakeRealm.ID,
                new GrantDocument.Binding("api", AdministrativeGrants.NATIVE_ID, "api"), GrantDocument.parse(DOCUMENT).grants().stream()
                .map(g -> new GrantDocument.Grant(g.name(), g.actor(), g.subject(), g.authority(), g.conditions(), 1, 30)).toList(), null);
        var plain = admission(null, "actor-jti");
        var v1 = new TaskContext.Admission(software, DOCUMENT, plain.grant(), plain.actor(), plain.subject(), plain.requested(), null);
        assertNull(TaskContext.admit(world.session, world.realm, v1, 1000));
        var v1Approved = new TaskContext.Admission(software, DOCUMENT, plain.grant(), plain.actor(), plain.subject(), plain.requested(), "x");
        assertEquals("task_profile_required", code(() -> TaskContext.admit(world.session, world.realm, v1Approved, 1000)));

        var created = created();
        assertEquals("task_approval_required", code(() -> TaskContext.admit(world.session, world.realm, admission("unknown", "actor-jti"), 1000)));
        assertEquals("task_binding_invalid", code(() -> TaskContext.admit(world.session, world.realm, admission(created.approval(), "other-jti"), 1000)));
        var stored = TaskContext.admit(world.session, world.realm, admission(created.approval(), "actor-jti"), 1000);
        assertEquals(created.reference(), stored.reference());
        assertEquals("task_approval_replayed", code(() -> TaskContext.admit(world.session, world.realm, admission(created.approval(), "actor-jti"), 1000)));
    }

    @Test void recipientsCheckTheExactOperationOfAnIssuedToken() {
        var created = created();
        var stored = TaskContext.current(world.session, world.realm, created.reference(), 1000);
        AccessToken output = token("out", "subject-user");
        output.exp(1020L);
        AccessToken.Authorization authorization = new AccessToken.Authorization();
        authorization.setPermissions(List.of(new Permission("invoice", Set.of("read"))));
        output.setAuthorization(authorization);
        TaskContext.bindOutput(world.session, world.realm, stored, output, 1000);
        assertEquals(created.reference(), ((Map<?, ?>) output.getOtherClaims().get(TaskContext.CLAIM)).get("reference"));
        AccessToken empty = token("empty", "subject-user");
        empty.exp(1020L);
        TaskContext.bindOutput(world.session, world.realm, stored, empty, 1000);

        String reference = created.reference();
        for (var invalid : Map.of(
                "actor", new TaskContext.Check(reference, "out", HASH, "invoice", "read"),
                "api", new TaskContext.Check(reference, "out", "b".repeat(64), "invoice", "read")).entrySet()) {
            assertEquals("task_recipient_invalid", code(() -> TaskContext.check(world.session, world.realm, invalid.getKey(), invalid.getValue(), 1000)));
        }
        assertEquals("task_recipient_invalid", code(() -> TaskContext.check(world.session, world.realm, "api", new TaskContext.Check(reference, "out", HASH, "invoice", "write"), 1000)));
        assertEquals("task_recipient_invalid", code(() -> TaskContext.check(world.session, world.realm, "api", new TaskContext.Check(reference, "out", HASH, "other", "read"), 1000)));
        assertEquals("task_token_invalid", code(() -> TaskContext.check(world.session, world.realm, "api", new TaskContext.Check(reference, "unknown", HASH, "invoice", "read"), 1000)));
        assertEquals("task_token_invalid", code(() -> TaskContext.check(world.session, world.realm, "api", new TaskContext.Check(reference, "out", HASH, "invoice", "read"), 1025)));
        assertEquals("task_operation_denied", code(() -> TaskContext.check(world.session, world.realm, "api", new TaskContext.Check(reference, "empty", HASH, "invoice", "read"), 1000)));
        // The actor no longer satisfies the grant conditions; native policy evaluation is covered by the integration tests.
        assertEquals("grant_principal_denied", code(() -> TaskContext.check(world.session, world.realm, "api", new TaskContext.Check(reference, "out", HASH, "invoice", "read"), 1000)));
        assertEquals("task_state_unavailable", code(() -> TaskContext.bindOutput(world.session, world.realm, stored, output, 1020)));
    }

    private static final String AUDIENCE = "\"audience\":{\"id\":\"api\",\"attribute\":\"@keycloak.client.uuid\",\"value\":\"api\"}";
    private static final String OTHER_AUDIENCE = AUDIENCE.replace("api", "other");

    @Test void requestBodiesAndReferencesAreBounded() {
        var check = new TaskContext.Check("r", "t", HASH, "invoice", "read");
        String body = "{\"reference\":\"r\",\"tokenId\":\"t\",\"parametersHash\":\"" + HASH + "\",\"resource\":\"invoice\",\"scope\":\"read\"}";
        assertEquals(check, TaskContext.read(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), TaskContext.Check.class));
        InputStream broken = new InputStream() {
            @Override public int read() throws IOException { throw new IOException("reset"); }
        };
        for (InputStream input : List.of(new ByteArrayInputStream(new byte[16385]), broken)) {
            assertEquals("task_input_invalid", code(() -> TaskContext.read(input, TaskContext.Check.class)));
        }
        for (String reference : List.of("x".repeat(513), "a\u0001b")) {
            assertEquals("task_input_invalid", code(() -> TaskContext.current(world.session, world.realm, reference, 1000)));
        }
    }

    @Test void creationRefusesOverlappingIssuersAndForeignDocuments() {
        var swapped = new TaskContext.Registration("api", "read", "actor-jti", "subject-jti", "actor-user", "actor-user", READ, HASH, 60);
        assertEquals("task_binding_invalid", code(() -> TaskContext.create(world.session, world.realm, "issuer", swapped, 1000)));
        for (String party : List.of("actor", "subject")) {
            world.attributes.put(TaskContext.ISSUER_ATTRIBUTE, ISSUER.replace("issuer", party));
            assertEquals("task_binding_invalid", code(() -> TaskContext.create(world.session, world.realm, party, registration("read", "actor-user", READ), 1000)));
        }
        world.attributes.put(TaskContext.ISSUER_ATTRIBUTE, ISSUER);
        world.client("other");
        for (String document : List.of(DOCUMENT.replace("Committed", "Prepared"), DOCUMENT.replace(AUDIENCE, OTHER_AUDIENCE))) {
            api.attributes.put(GrantDocument.ATTRIBUTE, document);
            assertEquals("task_grant_unavailable", code(this::created));
        }
    }

    @Test void contextsRequireTheirStoredValueAndIssuer() {
        var created = created();
        world.software("successor");
        world.attributes.put(TaskContext.ISSUER_ATTRIBUTE, ISSUER.replace("issuer", "successor"));
        assertEquals("task_inactive", code(() -> TaskContext.current(world.session, world.realm, created.reference(), 1000)));
        world.attributes.put(TaskContext.ISSUER_ATTRIBUTE, ISSUER);
        world.records.replaceAll((key, value) -> key.startsWith("bounded-task/context/") ? Map.of() : value);
        assertEquals("task_unavailable", code(() -> TaskContext.current(world.session, world.realm, created.reference(), 1000)));
    }

    @Test void admissionMatchesEveryRegisteredBinding() {
        var created = created();
        var valid = admission(created.approval(), "actor-jti");
        GrantDocument document = valid.document();
        GrantDocument.Grant grant = valid.grant();
        GrantDocument.Binding issuerBinding = TaskContext.issuer(world.session, world.realm);
        List<GrantDocument.Grant> grants = List.of(
                new GrantDocument.Grant("other", grant.actor(), grant.subject(), grant.authority(), grant.conditions(), 1, 30),
                new GrantDocument.Grant("read", issuerBinding, grant.subject(), grant.authority(), grant.conditions(), 1, 30),
                new GrantDocument.Grant("read", grant.actor(), issuerBinding, grant.authority(), grant.conditions(), 1, 30));
        List<TaskContext.Admission> invalid = new ArrayList<>(grants.stream().map(other ->
                new TaskContext.Admission(document, DOCUMENT, other, valid.actor(), valid.subject(), valid.requested(), valid.approval())).toList());
        invalid.add(new TaskContext.Admission(document, DOCUMENT + " ", grant, valid.actor(), valid.subject(), valid.requested(), valid.approval()));
        invalid.add(new TaskContext.Admission(GrantDocument.parse(DOCUMENT.replace(AUDIENCE, OTHER_AUDIENCE)), DOCUMENT, grant,
                valid.actor(), valid.subject(), valid.requested(), valid.approval()));
        for (AccessToken[] tokens : List.of(new AccessToken[] {token("actor-jti", "other"), valid.subject()},
                new AccessToken[] {valid.actor(), token("other-jti", "subject-user")},
                new AccessToken[] {valid.actor(), token("subject-jti", "other")})) {
            invalid.add(new TaskContext.Admission(document, DOCUMENT, grant, tokens[0], tokens[1], valid.requested(), valid.approval()));
        }
        invalid.add(new TaskContext.Admission(document, DOCUMENT, grant, valid.actor(), valid.subject(),
                new Authority(Set.of(), Set.of(), Map.of(), Map.of("invoice", Set.of("write"))), valid.approval()));
        for (var admission : invalid) {
            assertEquals("task_binding_invalid", code(() -> TaskContext.admit(world.session, world.realm, admission, 1000)));
        }
        assertEquals(created.reference(), TaskContext.admit(world.session, world.realm, valid, 1000).reference());
    }

    @Test void checksRequireTheTokenIssuedForTheSameContext() {
        var first = created();
        var second = created();
        AccessToken output = token("out", "subject-user");
        output.exp(1020L);
        TaskContext.bindOutput(world.session, world.realm, TaskContext.current(world.session, world.realm, first.reference(), 1000), output, 1000);
        assertEquals("task_token_invalid", code(() -> TaskContext.check(world.session, world.realm, "api",
                new TaskContext.Check(second.reference(), "out", HASH, "invoice", "read"), 1000)));
        world.records.replaceAll((key, value) -> key.startsWith("bounded-task/issued/") ? Map.of() : value);
        assertEquals("task_token_invalid", code(() -> TaskContext.check(world.session, world.realm, "api",
                new TaskContext.Check(first.reference(), "out", HASH, "invoice", "read"), 1000)));
    }
}
