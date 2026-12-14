/* SPDX-License-Identifier: Apache-2.0 */
package io.alien6.keycloak.delegation;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.keycloak.common.Profile;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.resources.admin.fgap.AdminPermissionEvaluator;
import org.keycloak.services.resources.admin.fgap.RealmPermissionEvaluator;
import org.keycloak.services.ui.extend.UiTabProvider;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static io.alien6.keycloak.delegation.FakeRealm.fake;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdministrationTest {
    private final FakeRealm world = new FakeRealm();
    private final DelegationSettings settings = new DelegationSettings();

    @AfterEach void resetProfile() {
        Profile.reset();
    }

    private static void standardExchange(boolean enabled) {
        Profile.reset();
        Profile.init(Profile.ProfileName.DEFAULT, Map.of(Profile.Feature.TOKEN_EXCHANGE_STANDARD_V2, enabled));
    }

    private static ComponentModel settings(String id, String enabled, String confirmExpiry) {
        ComponentModel model = new ComponentModel();
        model.setId(id);
        model.setParentId(FakeRealm.ID);
        model.setProviderId("Bounded delegation");
        model.setProviderType(UiTabProvider.class.getName());
        model.put("enabled", enabled);
        if (confirmExpiry != null) model.put("confirmExpiry", confirmExpiry);
        return model;
    }

    private void refused(ComponentModel model) {
        assertThrows(ComponentValidationException.class, () -> settings.validateConfiguration(world.session, world.realm, model));
    }

    @Test void settingsActivateOnlyWithStandardExchangeAndASingleEntry() {
        standardExchange(false);
        refused(settings("s1", "true", null));
        standardExchange(true);
        ComponentModel enable = settings("s1", "true", null);
        settings.validateConfiguration(world.session, world.realm, enable);
        settings.onCreate(world.session, world.realm, enable);
        assertEquals(SoftwareProfile.ID, world.attributes.get(GrantDocument.REALM_ATTRIBUTE));

        refused(settings("s1", "maybe", null));
        ComponentModel foreign = settings("s1", "true", null);
        foreign.setParentId("other");
        refused(foreign);
        world.components.add(enable);
        settings.validateConfiguration(world.session, world.realm, enable);
        refused(settings("s2", "true", null));
        world.attributes.put(GrantDocument.REALM_ATTRIBUTE, "another-profile");
        refused(settings("s1", "true", null));
    }

    @Test void disablingRequiresWithdrawnGrantsAndConfirmedExpiry() {
        standardExchange(true);
        world.attributes.put(GrantDocument.REALM_ATTRIBUTE, SoftwareProfile.ID);
        refused(settings("s1", "false", null));
        world.client("api").attributes.put(GrantDocument.ATTRIBUTE, "{}");
        refused(settings("s1", "false", "true"));
        world.clients.clear();
        ComponentModel disable = settings("s1", "false", "true");
        settings.validateConfiguration(world.session, world.realm, disable);
        settings.onUpdate(world.session, world.realm, settings("s1", "true", null), disable);
        assertNull(world.attributes.get(GrantDocument.REALM_ATTRIBUTE));

        world.attributes.put(GrantDocument.REALM_ATTRIBUTE, "unmanaged");
        settings.onUpdate(world.session, world.realm, disable, disable);
        assertEquals("unmanaged", world.attributes.get(GrantDocument.REALM_ATTRIBUTE));
        world.attributes.remove(GrantDocument.REALM_ATTRIBUTE);
        assertDoesNotThrow(() -> settings.validateConfiguration(world.session, world.realm, settings("s1", "false", null)));
    }

    @Test void settingsDescribeTheirConsoleTab() {
        assertEquals(Map.of("tab", "bounded-delegation"), settings.getParams());
        assertEquals(List.of("enabled", "confirmExpiry"), settings.getConfigProperties().stream().map(p -> p.getName()).toList());
        assertEquals("/:realm/realm-settings/:tab", settings.getPath());
        assertEquals("Bounded delegation", settings.getId());
        assertTrue(settings.getHelpText().contains("Withdraw all grants"));
        settings.init(null);
        settings.postInit(null);
        settings.close();
    }

    @Test void statusReportsEachConsoleGrantWithoutMutatingIt() {
        standardExchange(true);
        world.attributes.put(GrantDocument.REALM_ATTRIBUTE, SoftwareProfile.ID);
        boolean[] viewed = {false};
        var auth = fake(AdminPermissionEvaluator.class, Map.of("realm", a -> fake(RealmPermissionEvaluator.class,
                Map.of("requireViewRealm", b -> viewed[0] = true))));
        var actor = world.software("actor");
        actor.attributes.put("standard.token.exchange.enabled", "true");
        world.software("subject");
        var api = world.client("api");
        world.server("api").resource("resource-id", "invoice", false, Set.of(), "read");
        world.client("other");

        ComponentModel configured = component("c1", "api", "true");
        AdministrativeGrants.prepare(world.session, world.realm, configured);
        world.components.add(configured);
        world.components.add(component("c2", "api", "false"));
        world.components.add(component("c3", "missing", "true"));
        ComponentModel unresolved = component("c4", "other", "true");
        unresolved.put("audience", "other");
        world.components.add(unresolved);

        var resource = new AdministrationResource();
        var state = (AdministrationResource.State) resource.getResource(world.session, world.realm, auth, null);
        @SuppressWarnings("unchecked")
        Map<String, Object> body = (Map<String, Object>) state.status().getEntity();
        assertEquals(true, viewed[0]);
        assertEquals(true, body.get("enabled"));
        @SuppressWarnings("unchecked")
        var states = ((List<Map<String, Object>>) body.get("grants")).stream().map(g -> g.get("state")).toList();
        assertEquals(List.of("configured", "disabled", "invalid_configuration", "invalid_configuration"), states);

        api.attributes.put(GrantDocument.ATTRIBUTE, AdministrativeGrants.configuration(world.session, world.realm, api.model));
        world.components.removeIf(c -> !"c1".equals(c.getId()));
        @SuppressWarnings("unchecked")
        var conflict = ((List<Map<String, Object>>) ((Map<String, Object>) state.status().getEntity()).get("grants")).getFirst();
        assertEquals("external_writer_conflict", conflict.get("state"));
        assertEquals("bounded-delegation", resource.getId());
        assertEquals(resource, resource.create(world.session));
        resource.init(null);
        resource.postInit(null);
        resource.close();
    }

    @Test void discoveryReportsActivationWithoutExposingConfiguration() {
        standardExchange(true);
        assertEquals(false, new CapabilityResource().capabilities().get("enabled"));
        var session = fake(KeycloakSession.class, Map.of("getContext", a -> fake(KeycloakContext.class, Map.of("getRealm", b -> world.realm))));
        var discovery = (CapabilityResource) new CapabilityResource().create(session);
        assertEquals(false, discovery.capabilities().get("enabled"));
        world.attributes.put(GrantDocument.REALM_ATTRIBUTE, SoftwareProfile.ID);
        assertEquals(true, discovery.capabilities().get("enabled"));
        standardExchange(false);
        assertEquals(false, discovery.capabilities().get("enabled"));
        assertEquals(discovery, discovery.getResource());
        assertEquals("bounded-delegation", discovery.getId());
        discovery.init(null);
        discovery.postInit(null);
        discovery.close();
    }

    private static ComponentModel component(String id, String audienceId, String enabled) {
        ComponentModel model = new ComponentModel();
        model.setId(id);
        model.setParentId(FakeRealm.ID);
        model.setProviderId(AdministrativeGrants.PROVIDER);
        model.setProviderType(AdministrativeGrants.TYPE);
        model.put("name", "read invoices");
        model.put("actor", "actor");
        model.put("subject", "subject");
        model.put("audience", "api");
        model.put("resource", "invoice");
        model.getConfig().put("scopes", new ArrayList<>(List.of("read")));
        model.put("enabled", enabled);
        model.put("maxDepth", "1");
        model.put("maxTTLSeconds", "30");
        if (!"api".equals(audienceId)) model.put("audienceId", audienceId);
        return model;
    }
}
