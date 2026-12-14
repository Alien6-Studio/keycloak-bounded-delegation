/* SPDX-License-Identifier: Apache-2.0 */
package io.alien6.keycloak.delegation;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import org.keycloak.authorization.AuthorizationProvider;
import org.keycloak.authorization.model.Resource;
import org.keycloak.authorization.model.ResourceServer;
import org.keycloak.authorization.model.Scope;
import org.keycloak.authorization.store.ResourceServerStore;
import org.keycloak.authorization.store.ResourceStore;
import org.keycloak.component.ComponentModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.ClientProvider;
import org.keycloak.models.GroupModel;
import org.keycloak.models.GroupProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakTransactionManager;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RoleModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.cache.authorization.CachedStoreFactoryProvider;
import org.keycloak.representations.idm.authorization.PolicyEnforcementMode;

import static org.junit.jupiter.api.Assertions.assertThrows;

/** In-memory native Keycloak state behind the SPI interfaces the extension reads. */
final class FakeRealm {
    static final String ID = "realm";

    final Map<String, String> attributes = new HashMap<>();
    final Map<String, Client> clients = new LinkedHashMap<>();
    final Map<String, User> users = new HashMap<>();
    final Map<String, RoleModel> roles = new HashMap<>();
    final Map<String, GroupModel> groups = new HashMap<>();
    final List<ComponentModel> components = new ArrayList<>();
    final Map<String, Server> servers = new HashMap<>();
    final Map<String, Map<String, String>> records = new HashMap<>();
    boolean storageFails;
    boolean replaceFails;
    boolean rolledBack;

    final RealmModel realm = fake(RealmModel.class, Map.of(
            "getId", a -> ID,
            "getName", a -> ID,
            "getAttribute", a -> attributes.get((String) a[0]),
            "setAttribute", a -> attributes.put((String) a[0], String.valueOf(a[1])),
            "removeAttribute", a -> attributes.remove((String) a[0]),
            "getRoleById", a -> roles.values().stream().filter(r -> r.getId().equals(a[0])).findFirst().orElse(null),
            "getRole", a -> roles.get((String) a[0]),
            "getComponentsStream", a -> components.stream().filter(c -> a.length < 2
                    || a[0].equals(c.getParentId()) && a[1].equals(c.getProviderType())),
            "getComponent", a -> components.stream().filter(c -> c.getId().equals(a[0])).findFirst().orElse(null)));

    final KeycloakSession session = fake(KeycloakSession.class, Map.of(
            "clients", a -> fake(ClientProvider.class, Map.of(
                    "getClientById", b -> model(clients.get((String) b[1])),
                    "getClientByClientId", b -> clients.values().stream().filter(c -> c.clientId.equals(b[1])).findFirst().map(FakeRealm::model).orElse(null),
                    "getClientsStream", b -> clients.values().stream().map(FakeRealm::model))),
            "users", a -> fake(UserProvider.class, Map.of(
                    "getServiceAccount", b -> users.values().stream().filter(u -> u.link != null && u.link.equals(((ClientModel) b[0]).getId()))
                            .findFirst().map(u -> u.model).orElse(null))),
            "groups", a -> fake(GroupProvider.class, Map.of("getGroupById", b -> groups.get((String) b[1]))),
            "singleUseObjects", a -> fake(SingleUseObjectProvider.class, Map.of(
                    "get", b -> records.get((String) b[0]),
                    "contains", b -> records.containsKey((String) b[0]),
                    "putIfAbsent", b -> {
                        if (storageFails) throw new IllegalStateException("offline");
                        return records.putIfAbsent((String) b[0], Map.of()) == null;
                    },
                    "replace", b -> !replaceFails && records.replace((String) b[0], (Map<String, String>) b[1]) != null)),
            "getTransactionManager", a -> fake(KeycloakTransactionManager.class, Map.of("setRollbackOnly", b -> rolledBack = true)),
            "getProvider", a -> provider((Class<?>) a[0])));

    private Object provider(Class<?> type) {
        if (type == AuthorizationProvider.class) return new AuthorizationProvider(session, realm, null);
        if (type == CachedStoreFactoryProvider.class) return fake(CachedStoreFactoryProvider.class, Map.of(
                "getResourceServerStore", a -> fake(ResourceServerStore.class, Map.of(
                        "findByClient", b -> servers.containsKey(((ClientModel) b[0]).getId()) ? servers.get(((ClientModel) b[0]).getId()).model : null)),
                "getResourceStore", a -> fake(ResourceStore.class, Map.of(
                        "findById", b -> ((Server) owner(b[0])).byId((String) b[1]),
                        "findByName", b -> ((Server) owner(b[0])).byName((String) b[1]))),
                "setReadOnly", a -> null, "isReadOnly", a -> false));
        throw new UnsupportedOperationException(type.getName());
    }

    private Object owner(Object model) {
        return servers.values().stream().filter(s -> s.model == model).findFirst().orElseThrow();
    }

    /** A confidential OIDC software client with an enabled service account. */
    Client software(String id) {
        Client client = client(id);
        client.serviceAccounts = true;
        users.put(id + "-user", new User(id + "-user", id));
        return client;
    }

    Client client(String id) {
        Client client = new Client(id);
        clients.put(id, client);
        return client;
    }

    RoleModel role(String id, String name) {
        RoleModel role = fake(RoleModel.class, Map.of("getId", a -> id, "getName", a -> name));
        roles.put(name, role);
        return role;
    }

    Server server(String clientId) {
        Server server = new Server();
        servers.put(clientId, server);
        return server;
    }

    static String code(Runnable action) {
        return assertThrows(Bounds.Rejected.class, action::run).code();
    }

    static ClientModel model(Client client) {
        return client == null ? null : client.model;
    }

    @SuppressWarnings("unchecked")
    static <T> T fake(Class<T> type, Map<String, Function<Object[], Object>> methods) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            Object[] values = args == null ? new Object[0] : args;
            return switch (method.getName()) {
                case "equals" -> proxy == values[0];
                case "hashCode" -> System.identityHashCode(proxy);
                case "toString" -> type.getSimpleName();
                default -> {
                    var handler = methods.get(method.getName());
                    if (handler == null) throw new UnsupportedOperationException(method.getName());
                    yield handler.apply(values);
                }
            };
        });
    }

    static final class Client {
        final String id;
        String clientId;
        boolean enabled = true;
        boolean publicClient;
        boolean serviceAccounts;
        String protocol = "openid-connect";
        final Map<String, String> attributes = new HashMap<>();
        final Map<String, RoleModel> roles = new HashMap<>();
        final ClientModel model;

        Client(String id) {
            this.id = id;
            this.clientId = id;
            this.model = fake(ClientModel.class, Map.of(
                    "getId", a -> this.id, "getClientId", a -> clientId, "isEnabled", a -> enabled,
                    "isPublicClient", a -> publicClient, "isServiceAccountsEnabled", a -> serviceAccounts,
                    "getProtocol", a -> protocol, "getAttribute", a -> attributes.get((String) a[0]),
                    "setAttribute", a -> attributes.put((String) a[0], (String) a[1]),
                    "getRole", a -> roles.get((String) a[0])));
        }
    }

    static final class User {
        final String id;
        final String link;
        boolean enabled = true;
        final Set<RoleModel> roles = new HashSet<>();
        final List<GroupModel> groups = new ArrayList<>();
        final UserModel model;

        User(String id, String link) {
            this.id = id;
            this.link = link;
            this.model = fake(UserModel.class, Map.of(
                    "getId", a -> this.id, "isEnabled", a -> enabled, "getServiceAccountClientLink", a -> this.link,
                    "hasRole", a -> roles.contains(a[0]), "getGroupsStream", a -> groups.stream(),
                    "getUsername", a -> this.id));
        }
    }

    static final class Server {
        PolicyEnforcementMode mode = PolicyEnforcementMode.ENFORCING;
        final Map<String, Map<String, Object>> resources = new HashMap<>();
        final ResourceServer model = fake(ResourceServer.class, Map.of(
                "getId", a -> "server", "getClientId", a -> "server", "getPolicyEnforcementMode", a -> mode));

        /** Declares an administrator-managed resource; {@code owner} makes it user-managed. */
        void resource(String id, String name, boolean owner, Set<String> uris, String... scopes) {
            resources.put(id, Map.of("name", name, "owner", owner, "uris", uris, "scopes", List.of(scopes)));
        }

        private Resource byId(String id) {
            return resources.containsKey(id) ? resource(id, resources.get(id)) : null;
        }

        private Resource byName(String name) {
            return resources.entrySet().stream().filter(e -> name.equals(e.getValue().get("name")))
                    .findFirst().map(e -> resource(e.getKey(), e.getValue())).orElse(null);
        }

        @SuppressWarnings("unchecked")
        private Resource resource(String id, Map<String, Object> values) {
            List<Scope> scopes = ((List<String>) values.get("scopes")).stream()
                    .map(name -> fake(Scope.class, Map.of("getName", a -> name, "getId", a -> name))).toList();
            return fake(Resource.class, Map.of("getId", a -> id, "getName", a -> values.get("name"),
                    "isOwnerManagedAccess", a -> values.get("owner"), "getUris", a -> List.copyOf((Set<String>) values.get("uris")),
                    "getScopes", a -> scopes, "getResourceServer", a -> model));
        }
    }
}
