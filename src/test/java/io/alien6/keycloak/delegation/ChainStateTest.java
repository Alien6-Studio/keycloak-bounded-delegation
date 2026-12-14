/* SPDX-License-Identifier: Apache-2.0 */
package io.alien6.keycloak.delegation;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.representations.AccessToken;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ChainStateTest {
    private static final String DOCUMENT = """
            {"version":1,"phase":"Committed","ownerUID":"owner","revision":"revision","realmID":"realm",
             "audience":{"id":"api","attribute":"owner","value":"api-uid"},"grants":[{
             "name":"read","actor":{"id":"actor","attribute":"owner","value":"actor-uid"},
             "subject":{"id":"subject","attribute":"owner","value":"subject-uid"},
             "conditions":[{"kind":"role","id":"shared-role"}],
             "authority":{"scopes":[],"realmRoles":[],"clientRoles":{},"permissions":{"resource":["read"]}},
             "maxDepth":2,"maxTTLSeconds":30}]}
            """;
    private static final String ISSUED = "bounded-delegation/realm/issued/jti";

    private final Map<String, Map<String, String>> records = new HashMap<>();
    private final Map<String, ClientModel> clients = new HashMap<>();
    private boolean storageFails;
    private boolean replaceFails;
    private boolean rolledBack;
    private final RealmModel realm = fake(RealmModel.class, Map.of("getId", a -> "realm"));
    private final KeycloakSession session = fake(KeycloakSession.class, Map.of(
            "singleUseObjects", a -> fake(SingleUseObjectProvider.class, Map.of(
                    "get", b -> records.get((String) b[0]),
                    "putIfAbsent", b -> {
                        if (storageFails) throw new IllegalStateException("offline");
                        return records.putIfAbsent((String) b[0], Map.of()) == null;
                    },
                    "replace", b -> !replaceFails && records.replace((String) b[0], (Map<String, String>) b[1]) != null)),
            "clients", a -> fake(ClientProvider.class, Map.of("getClientById", b -> clients.get((String) b[1]))),
            "getTransactionManager", a -> fake(KeycloakTransactionManager.class, Map.of("setRollbackOnly", b -> rolledBack = true))));

    @SuppressWarnings("unchecked")
    private static <T> T fake(Class<T> type, Map<String, Function<Object[], Object>> methods) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            var handler = methods.get(method.getName());
            if (handler == null) throw new UnsupportedOperationException(method.getName());
            return handler.apply(args);
        });
    }

    private static ClientModel client(String id, String document) {
        return fake(ClientModel.class, Map.of("getId", a -> id, "isEnabled", a -> true,
                "getAttribute", a -> GrantDocument.ATTRIBUTE.equals(a[0]) ? document : null));
    }

    private static AccessToken token(String id, Long exp, Object act) {
        AccessToken token = new AccessToken();
        token.id(id);
        token.exp(exp);
        if (act != null) token.setOtherClaims("act", act);
        return token;
    }

    private static Map<String, String> evidence(String depth, Map<String, String> policies) {
        Map<String, String> values = new HashMap<>(policies);
        values.put("depth", depth);
        values.put("maxDepth", "3");
        values.put("maxTTLSeconds", "60");
        return values;
    }

    private String code(Runnable action) {
        return assertThrows(Bounds.Rejected.class, action::run).code();
    }

    @Test void rejectsStatesOutsideTheSoftwareProfile() {
        assertEquals("chain_invalid", code(() -> new ChainState(-1, 1, 1, Map.of())));
        assertEquals("chain_invalid", code(() -> new ChainState(0, SoftwareProfile.MAX_DEPTH + 1, 1, Map.of())));
        assertEquals("chain_invalid", code(() -> new ChainState(0, 1, SoftwareProfile.MAX_TTL_SECONDS + 1, Map.of())));
        assertEquals("chain_invalid", code(() -> new ChainState(SoftwareProfile.MAX_DEPTH + 1, 1, 1, Map.of())));
        assertEquals("chain_invalid", code(() -> new ChainState(0, 0, 1, Map.of())));
        assertEquals("chain_invalid", code(() -> new ChainState(0, 1, 0, Map.of())));
        assertEquals("chain_invalid", code(() -> new ChainState(0, 1, 1, null)));
        Map<String, String> wide = new HashMap<>();
        for (int i = 0; i < 9; i++) wide.put("policy-" + i, "hash");
        assertEquals("chain_invalid", code(() -> new ChainState(0, 1, 1, wide)));
    }

    @Test void countsOnlyWellFormedActorChains() {
        assertEquals(0, ChainState.actorDepth(null));
        assertEquals(2, ChainState.actorDepth(Map.of("sub", "a", "act", Map.of("sub", "b"))));
        Object deep = Map.of("sub", "e");
        for (String sub : new String[] {"d", "c", "b", "a"}) deep = Map.of("sub", sub, "act", deep);
        Object tooDeep = deep;
        for (Object invalid : new Object[] {"a", Map.of("sub", " "), Map.of("sub", "x".repeat(513)), Map.of("sub", 1), tooDeep}) {
            assertEquals("chain_invalid", code(() -> ChainState.actorDepth(invalid)));
        }
    }

    @Test void directTokensStartAnUnboundedChainWithinTheProfile() {
        var state = ChainState.read(session, realm, token("jti", 100L, null));
        assertEquals(new ChainState(0, SoftwareProfile.MAX_DEPTH, SoftwareProfile.MAX_TTL_SECONDS, Map.of()), state);
    }

    @Test void delegatedTokensRequireMatchingServerEvidence() {
        var act = Map.of("sub", "actor");
        assertEquals("chain_unqualified", code(() -> ChainState.read(session, realm, token("jti", 100L, act))));
        records.put(ISSUED, evidence("x", Map.of()));
        assertEquals("chain_invalid", code(() -> ChainState.read(session, realm, token("jti", 100L, act))));
        records.put(ISSUED, evidence("2", Map.of()));
        assertEquals("chain_invalid", code(() -> ChainState.read(session, realm, token("jti", 100L, act))));
        records.put(ISSUED, evidence("1", Map.of()));
        assertEquals(new ChainState(1, 3, 60, Map.of()), ChainState.read(session, realm, token("jti", 100L, act)));
        assertEquals("token_identifier_invalid", code(() -> ChainState.read(session, realm, token(" ", 100L, act))));
    }

    @Test void changedOrWithdrawnPoliciesRevokeTheChain() {
        var act = Map.of("sub", "actor");
        records.put(ISSUED, evidence("1", Map.of("api", ChainState.hash(DOCUMENT))));
        assertEquals("grant_unavailable", code(() -> ChainState.read(session, realm, token("jti", 100L, act))));
        clients.put("api", client("api", DOCUMENT.replace("\"revision\"", "\"revision\" ")));
        assertEquals("chain_revoked", code(() -> ChainState.read(session, realm, token("jti", 100L, act))));
        String pending = DOCUMENT.replace("Committed", "Prepared");
        records.put(ISSUED, evidence("1", Map.of("api", ChainState.hash(pending))));
        clients.put("api", client("api", pending));
        assertEquals("chain_revoked", code(() -> ChainState.read(session, realm, token("jti", 100L, act))));
    }

    @Test void extensionNarrowsBoundsAndPinsThePolicy() {
        var grant = GrantDocument.parse(DOCUMENT).grants().getFirst();
        var api = client("api", DOCUMENT);
        var root = new ChainState(0, 4, 600, Map.of());
        var extended = root.extend(new ChainState(0, 3, 60, Map.of()), api, DOCUMENT, grant);
        assertEquals(new ChainState(1, 2, 30, Map.of("api", ChainState.hash(DOCUMENT))), extended);
        assertEquals("chain_merge_unsupported", code(() -> extended.extend(extended, api, DOCUMENT, grant)));
        assertEquals("chain_revoked", code(() -> extended.extend(root, api, DOCUMENT.replace("revision", "changed"), grant)));
    }

    @Test void evidenceIsRecordedOnceForTheTokenLifetime() {
        var state = new ChainState(1, 2, 30, Map.of("api", "hash"));
        state.save(session, realm, token("jti", 130L, null), 100);
        assertEquals(Map.of("api", "hash", "depth", "1", "maxDepth", "2", "maxTTLSeconds", "30"), records.get(ISSUED));
        assertEquals("chain_record_unavailable", code(() -> state.save(session, realm, token("jti", 130L, null), 100)));
        assertEquals("chain_record_unavailable", code(() -> state.save(session, realm, token("other", 100L, null), 100)));
        assertEquals("chain_record_unavailable", code(() -> state.save(session, realm, token("other", null, null), 100)));
        replaceFails = true;
        assertEquals("chain_record_unavailable", code(() -> state.save(session, realm, token("other", 130L, null), 100)));
        assertEquals("token_identifier_invalid", code(() -> state.save(session, realm, token(null, 130L, null), 100)));
        assertEquals("token_identifier_invalid", code(() -> state.save(session, realm, token("x".repeat(513), 130L, null), 100)));
    }

    @Test void actorTokensAreSpentOnceAndStorageFailuresRefuse() {
        ChainState.consumeActor(session, realm, token("actor", 130L, null), 100);
        assertEquals("actor_replayed", code(() -> ChainState.consumeActor(session, realm, token("actor", 130L, null), 100)));
        assertEquals("actor_replayed", code(() -> ChainState.consumeActor(session, realm, token("late", 90L, null), 100)));
        assertEquals("actor_replayed", code(() -> ChainState.consumeActor(session, realm, token("open", null, null), 100)));
        storageFails = true;
        assertEquals("native_state_unavailable", code(() -> ChainState.consumeActor(session, realm, token("fresh", 130L, null), 100)));
        assertTrue(rolledBack);
    }
}
