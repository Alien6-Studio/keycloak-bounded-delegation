/* SPDX-License-Identifier: Apache-2.0 */
package io.alien6.keycloak.delegation;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.keycloak.representations.AccessToken;
import org.keycloak.representations.idm.authorization.Permission;
import org.keycloak.representations.idm.authorization.PolicyEnforcementMode;

import org.junit.jupiter.api.Test;

import static io.alien6.keycloak.delegation.FakeRealm.code;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class NativeCurrentAuthorityTest {
    private static final Authority NONE = new Authority(Set.of(), Set.of(), Map.of(), Map.of());
    private final FakeRealm world = new FakeRealm();

    private static AccessToken token() {
        AccessToken token = new AccessToken();
        token.setRealmAccess(new AccessToken.Access().roles(Set.of("reader", "writer", "gone")));
        token.addAccess("api").roles(Set.of("view", "edit", "gone"));
        token.addAccess("disabled").roles(Set.of("view"));
        token.addAccess("missing").roles(Set.of("view"));
        return token;
    }

    private static Set<String> names(int count) {
        return IntStream.range(0, count).mapToObj(i -> "n" + i).collect(Collectors.toSet());
    }

    @Test void readsAbsentAndPartialTokenAuthorityAsEmpty() {
        AccessToken token = new AccessToken();
        token.setRealmAccess(new AccessToken.Access());
        token.addAccess("api");
        token.setAuthorization(new AccessToken.Authorization());
        assertEquals(NONE, NativeAuthority.fromToken(token));
        assertEquals(Set.of(), NativeAuthority.scopes(" "));
        assertEquals(Set.of("a", "b"), NativeAuthority.scopes(" a  b "));
        assertEquals("scope_limit", code(() -> NativeAuthority.scopes("a".repeat(8193))));
    }

    @Test void ignoresIncompletePermissionsAndBoundsTheirSize() {
        AccessToken token = new AccessToken();
        AccessToken.Authorization authorization = new AccessToken.Authorization();
        Permission noScopes = new Permission("r", null);
        noScopes.setScopes(null);
        authorization.setPermissions(List.of(new Permission(null, Set.of("read")), noScopes, new Permission("r", Set.of()),
                new Permission("r", Set.of("read")), new Permission("r", Set.of("write"))));
        token.setAuthorization(authorization);
        assertEquals(Map.of("r", Set.of("read", "write")), NativeAuthority.fromToken(token).permissions());
        authorization.setPermissions(new ArrayList<>(Collections.nCopies(257, new Permission("r", Set.of("read")))));
        assertEquals("permission_limit", code(() -> NativeAuthority.fromToken(token)));
        authorization.setPermissions(List.of(new Permission("r", names(1000)), new Permission("r", names(1025))));
        assertEquals("scope_limit", code(() -> NativeAuthority.fromToken(token)));
    }

    @Test void currentAuthorityKeepsOnlyRolesTheIdentityStillHolds() {
        var api = world.software("api");
        var disabled = world.client("disabled");
        disabled.enabled = false;
        var user = world.users.get("api-user");
        user.roles.add(world.role("r1", "reader"));
        world.role("r2", "writer");
        var view = FakeRealm.fake(org.keycloak.models.RoleModel.class, Map.of("getName", a -> "view"));
        api.roles.put("view", view);
        api.roles.put("edit", FakeRealm.fake(org.keycloak.models.RoleModel.class, Map.of("getName", a -> "edit")));
        user.roles.add(view);
        assertEquals("resource_server_unavailable", code(() -> NativeAuthority.current(world.session, world.realm, api.model, api.model, user.model, token(), NONE)));
        var server = world.server("api");
        server.mode = PolicyEnforcementMode.PERMISSIVE;
        assertEquals("resource_server_unavailable", code(() -> NativeAuthority.current(world.session, world.realm, api.model, api.model, user.model, token(), NONE)));
        // The native policy evaluation itself needs a running Keycloak and is covered by the integration tests.
    }

    @Test void currentAuthorityRequiresAdministratorResourcesWithEveryScope() {
        var api = world.software("api");
        var user = world.users.get("api-user");
        var server = world.server("api");
        server.resource("owned", "owned", true, Set.of(), "read");
        server.resource("invoice", "invoice", false, Set.of(), "read");
        for (var entry : Map.of("absent", "resource_unavailable", "owned", "resource_unavailable").entrySet()) {
            var grant = new Authority(Set.of(), Set.of(), Map.of(), Map.of(entry.getKey(), Set.of("read")));
            assertEquals(entry.getValue(), code(() -> NativeAuthority.current(world.session, world.realm, api.model, api.model, user.model, new AccessToken(), grant)));
        }
        var wider = new Authority(Set.of(), Set.of(), Map.of(), Map.of("invoice", Set.of("read", "write")));
        assertEquals("resource_scope_unavailable", code(() -> NativeAuthority.current(world.session, world.realm, api.model, api.model, user.model, new AccessToken(), wider)));
    }

    @Test void authorityRefusesMalformedOrOversizedDimensions() {
        Map<String, Set<String>> nullValue = new HashMap<>();
        nullValue.put("r", null);
        Map<String, Set<String>> wide = new HashMap<>();
        for (int i = 0; i < 5; i++) wide.put("r" + i, names(1000));
        List<Runnable> invalid = List.of(
                () -> new Authority(null, Set.of(), Map.of(), Map.of()),
                () -> new Authority(names(1025), Set.of(), Map.of(), Map.of()),
                () -> new Authority(Set.of(), Set.of(), null, Map.of()),
                () -> new Authority(Set.of(), Set.of(), Map.of(), names(257).stream().collect(Collectors.toMap(n -> n, n -> Set.of("s")))),
                () -> new Authority(Set.of(), Set.of(), nullValue, Map.of()),
                () -> new Authority(Set.of(), Set.of(), wide, Map.of()),
                () -> new Authority(Set.of(" "), Set.of(), Map.of(), Map.of()),
                () -> new Authority(Set.of("x".repeat(513)), Set.of(), Map.of(), Map.of()),
                () -> new Authority(Set.of("a\tb"), Set.of(), Map.of(), Map.of()));
        invalid.forEach(action -> assertThrows(IllegalArgumentException.class, action::run));
        assertEquals(NONE, new Authority(Set.of(), Set.of(), Map.of("api", Set.of()), Map.of()));
    }

    @Test void kernelRefusesIncompleteInputs() {
        var input = new Bounds.Input(NONE, 100, 0);
        var grant = new Bounds.Grant(NONE, 1, 10);
        var current = new Bounds.Current(NONE, NONE);
        List<Runnable> invalid = List.of(
                () -> new Bounds.Input(null, 100, 0), () -> new Bounds.Input(NONE, 0, 0),
                () -> new Bounds.Input(NONE, 100, -1), () -> new Bounds.Input(NONE, 100, Bounds.MAX_CHAIN_LENGTH + 1),
                () -> new Bounds.Grant(null, 1, 10), () -> new Bounds.Grant(NONE, 0, 10),
                () -> new Bounds.Grant(NONE, Bounds.MAX_CHAIN_LENGTH + 1, 10), () -> new Bounds.Grant(NONE, 1, 0),
                () -> Bounds.evaluate(input, input, grant, NONE, current, 0, 100),
                () -> Bounds.evaluate(null, input, grant, NONE, current, 1, 100),
                () -> Bounds.evaluate(input, null, grant, NONE, current, 1, 100),
                () -> Bounds.evaluate(input, input, null, NONE, current, 1, 100),
                () -> Bounds.evaluate(input, input, grant, null, current, 1, 100),
                () -> Bounds.evaluate(input, input, grant, NONE, null, 1, 100),
                () -> Bounds.evaluate(input, input, grant, NONE, new Bounds.Current(null, NONE), 1, 100),
                () -> Bounds.evaluate(input, input, grant, NONE, new Bounds.Current(NONE, null), 1, 100));
        invalid.forEach(action -> assertThrows(IllegalArgumentException.class, action::run));
    }
}
