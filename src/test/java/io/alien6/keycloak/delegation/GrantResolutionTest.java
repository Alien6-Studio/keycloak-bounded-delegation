/* SPDX-License-Identifier: Apache-2.0 */
package io.alien6.keycloak.delegation;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.keycloak.models.GroupModel;

import org.junit.jupiter.api.Test;

import static io.alien6.keycloak.delegation.FakeRealm.code;
import static io.alien6.keycloak.delegation.FakeRealm.fake;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GrantResolutionTest {
    private static final Authority READ = new Authority(Set.of(), Set.of(), Map.of(), Map.of("invoice", Set.of("read")));
    private static final GrantDocument.Binding ACTOR = new GrantDocument.Binding("actor", AdministrativeGrants.NATIVE_ID, "actor");
    private static final GrantDocument.Binding SUBJECT = new GrantDocument.Binding("subject", AdministrativeGrants.NATIVE_ID, "subject");
    private static final List<GrantDocument.Condition> ROLE = List.of(new GrantDocument.Condition("role", "role-id", null, null));

    private final FakeRealm world = new FakeRealm();

    private static GrantDocument.Grant grant(String name, List<GrantDocument.Condition> conditions) {
        return new GrantDocument.Grant(name, ACTOR, SUBJECT, READ, conditions, 1, 60);
    }

    private static GrantDocument document(int version, String phase, String profile, List<GrantDocument.Grant> grants,
                                          List<GrantDocument.Binding> retired) {
        return new GrantDocument(version, phase, "owner", "revision", FakeRealm.ID, ACTOR, grants, retired, profile);
    }

    private GrantDocument.Binding attribute(String value) {
        return new GrantDocument.Binding("api", "owner", value);
    }

    @Test void bindingsResolveOnlyEnabledOidcClientsWithTheirOwnerMarker() {
        assertEquals("stale_identity", code(() -> ACTOR.resolve(world.session, world.realm)));
        var actor = world.client("actor");
        assertSame(actor.model, ACTOR.resolve(world.session, world.realm));
        assertEquals("stale_identity", code(() -> new GrantDocument.Binding("actor", AdministrativeGrants.NATIVE_ID, "other").resolve(world.session, world.realm)));
        assertEquals("stale_identity", code(() -> attribute("api-uid").resolve(world.session, world.realm)));
        var api = world.client("api");
        assertEquals("stale_identity", code(() -> attribute("api-uid").resolve(world.session, world.realm)));
        api.attributes.put("owner", "api-uid");
        assertSame(api.model, attribute("api-uid").resolve(world.session, world.realm));
        api.protocol = "saml";
        assertEquals("stale_identity", code(() -> attribute("api-uid").resolve(world.session, world.realm)));
        api.protocol = "openid-connect";
        api.enabled = false;
        assertEquals("stale_identity", code(() -> attribute("api-uid").resolve(world.session, world.realm)));
    }

    @Test void conditionsAreTypedAndNamed() {
        for (String kind : new String[] {null, "user"}) {
            assertThrows(IllegalArgumentException.class, () -> new GrantDocument.Condition(kind, "id", "a", "v"));
        }
        assertThrows(IllegalArgumentException.class, () -> new GrantDocument.Condition("client", "id", null, "v"));
        assertThrows(IllegalArgumentException.class, () -> new GrantDocument.Condition("group", "id", "a", null));
        for (String name : new String[] {null, " ", "x".repeat(513), "a\nb"}) {
            assertThrows(IllegalArgumentException.class, () -> new GrantDocument.Condition("role", name, null, null));
        }
    }

    @Test void conditionsReadCurrentNativeMembership() {
        var actor = world.software("actor");
        var other = world.software("other");
        var user = world.users.get("actor-user");
        var client = new GrantDocument.Condition("client", "actor", AdministrativeGrants.NATIVE_ID, "actor");
        assertTrue(client.allows(world.session, world.realm, actor.model, user.model));
        assertFalse(client.allows(world.session, world.realm, other.model, user.model));

        var role = ROLE.getFirst();
        assertFalse(role.allows(world.session, world.realm, actor.model, user.model));
        var model = world.role("role-id", "reader");
        assertFalse(role.allows(world.session, world.realm, actor.model, user.model));
        user.roles.add(model);
        assertTrue(role.allows(world.session, world.realm, actor.model, user.model));

        var group = new GrantDocument.Condition("group", "group-id", "team", "billing");
        assertFalse(group.allows(world.session, world.realm, actor.model, user.model));
        Map<String, String> attributes = new java.util.HashMap<>(Map.of("team", "other"));
        GroupModel nativeGroup = fake(GroupModel.class, Map.of("getId", a -> "group-id", "getFirstAttribute", a -> attributes.get((String) a[0])));
        world.groups.put("group-id", nativeGroup);
        assertFalse(group.allows(world.session, world.realm, actor.model, user.model));
        attributes.put("team", "billing");
        assertFalse(group.allows(world.session, world.realm, actor.model, user.model));
        user.groups.add(fake(GroupModel.class, Map.of("getId", a -> "unrelated")));
        user.groups.add(nativeGroup);
        assertTrue(group.allows(world.session, world.realm, actor.model, user.model));
    }

    @Test void grantsAuthorizeWhenAnyConditionHolds() {
        var actor = world.software("actor");
        var user = world.users.get("actor-user");
        var grant = grant("read", ROLE);
        assertEquals(new Bounds.Grant(READ, 1, 60), grant.bounds());
        assertEquals("grant_principal_denied", code(() -> grant.authorize(world.session, world.realm, actor.model, user.model)));
        user.roles.add(world.role("role-id", "reader"));
        grant.authorize(world.session, world.realm, actor.model, user.model);
    }

    @Test void grantsRefuseUnboundIdentitiesConditionsAndProfileLimits() {
        var empty = new Authority(Set.of(), Set.of(), Map.of(), Map.of());
        List<Runnable> invalid = List.of(
                () -> new GrantDocument.Grant("g", null, SUBJECT, READ, ROLE, 1, 60),
                () -> new GrantDocument.Grant("g", ACTOR, null, READ, ROLE, 1, 60),
                () -> new GrantDocument.Grant("g", ACTOR, ACTOR, READ, ROLE, 1, 60),
                () -> new GrantDocument.Grant("g", ACTOR, SUBJECT, READ, null, 1, 60),
                () -> new GrantDocument.Grant("g", ACTOR, SUBJECT, READ, List.of(), 1, 60),
                () -> new GrantDocument.Grant("g", ACTOR, SUBJECT, READ, Collections.nCopies(129, ROLE.getFirst()), 1, 60),
                () -> new GrantDocument.Grant("g", ACTOR, SUBJECT, READ, ROLE, SoftwareProfile.MAX_DEPTH + 1, 60),
                () -> new GrantDocument.Grant("g", ACTOR, SUBJECT, READ, ROLE, 1, SoftwareProfile.MAX_TTL_SECONDS + 1),
                () -> new GrantDocument.Grant("g", ACTOR, SUBJECT, empty, ROLE, 1, 60));
        invalid.forEach(action -> assertThrows(IllegalArgumentException.class, action::run));
    }

    @Test void documentsRequireAKnownVersionPhaseAndBoundedInventory() {
        var grants = List.of(grant("read", ROLE));
        assertEquals(List.of(), document(1, "Applied", null, grants, null).retiredActors());
        assertEquals(TaskContext.PROFILE, document(2, "Verified", TaskContext.PROFILE, grants, List.of()).profile());
        List<Runnable> invalid = List.of(
                () -> document(1, "Committed", TaskContext.PROFILE, grants, null),
                () -> document(2, "Committed", null, grants, null),
                () -> document(3, "Committed", null, grants, null),
                () -> document(1, null, null, grants, null),
                () -> document(1, "Pending", null, grants, null),
                () -> new GrantDocument(1, "Committed", "owner", "revision", FakeRealm.ID, null, grants, null),
                () -> document(1, "Committed", null, null, null),
                () -> document(1, "Committed", null, List.of(), null),
                () -> document(1, "Committed", null, Collections.nCopies(129, grants.getFirst()), null),
                () -> document(1, "Committed", null, List.of(grant("read", ROLE), grant("read", ROLE)), null),
                () -> document(1, "Committed", null, grants, Collections.nCopies(129, ACTOR)));
        invalid.forEach(action -> assertThrows(IllegalArgumentException.class, action::run));
        assertEquals("grant_unavailable", code(() -> GrantDocument.parse(null)));
        assertEquals("grant_unavailable", code(() -> GrantDocument.parse(" ".repeat(128 * 1024 + 1))));
    }
}
