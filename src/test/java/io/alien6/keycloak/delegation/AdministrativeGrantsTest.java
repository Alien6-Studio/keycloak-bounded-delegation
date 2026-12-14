/* SPDX-License-Identifier: Apache-2.0 */
package io.alien6.keycloak.delegation;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;

import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.representations.idm.authorization.PolicyEnforcementMode;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static io.alien6.keycloak.delegation.FakeRealm.code;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AdministrativeGrantsTest {
    private final FakeRealm world = new FakeRealm();
    private FakeRealm.Client actor;
    private FakeRealm.Client subject;
    private FakeRealm.Client api;
    private FakeRealm.Server server;

    @BeforeEach void nativeClients() {
        actor = world.software("actor");
        actor.attributes.put("standard.token.exchange.enabled", "true");
        subject = world.software("subject");
        api = world.client("api");
        server = world.server("api");
        server.resource("resource-id", "invoice", false, Set.of(), "read", "write");
        server.resource("owned-id", "owned", true, Set.of(), "read");
    }

    private static ComponentModel delegation(String id) {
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
        model.put("enabled", "true");
        model.put("maxDepth", "2");
        model.put("maxTTLSeconds", "60");
        return model;
    }

    private ComponentModel stored(String id) {
        ComponentModel model = delegation(null);
        AdministrativeGrants.prepare(world.session, world.realm, model);
        model.setId(id);
        world.components.add(model);
        return model;
    }

    private void refused(Consumer<ComponentModel> change) {
        ComponentModel model = delegation(null);
        change.accept(model);
        assertThrows(ComponentValidationException.class, () -> AdministrativeGrants.prepare(world.session, world.realm, model));
    }

    private void refusedBy(Runnable nativeChange) {
        nativeChange.run();
        refused(model -> { });
    }

    @Test void prepareBindsTheNativeIdentitiesOfAValidDelegation() {
        ComponentModel model = delegation(null);
        AdministrativeGrants.prepare(world.session, world.realm, model);
        assertEquals("read invoices", model.getName());
        assertEquals("actor", model.get("actorId"));
        assertEquals("subject", model.get("subjectId"));
        assertEquals("api", model.get("audienceId"));
        assertEquals("resource-id", model.get("resourceId"));
    }

    @Test void prepareRefusesMalformedFields() {
        refused(m -> m.setParentId("other"));
        refused(m -> m.put("unknown", "x"));
        refused(m -> m.getConfig().put("name", List.of("a", "b")));
        refused(m -> m.getConfig().put("scopes", Collections.nCopies(129, "read")));
        refused(m -> m.getConfig().put("actor", null));
        refused(m -> m.put("name", " "));
        refused(m -> m.put("name", "x".repeat(513)));
        refused(m -> m.put("name", "a\u0000b"));
        refused(m -> m.getConfig().remove("name"));
        refused(m -> m.put("enabled", "yes"));
        refused(m -> m.getConfig().remove("maxDepth"));
        refused(m -> m.put("maxDepth", "0"));
        refused(m -> m.put("maxDepth", String.valueOf(SoftwareProfile.MAX_DEPTH + 1)));
        refused(m -> m.put("maxTTLSeconds", String.valueOf(SoftwareProfile.MAX_TTL_SECONDS + 1)));
        refused(m -> m.getConfig().put("scopes", new ArrayList<>()));
        refused(m -> m.getConfig().put("scopes", List.of("read", "read")));
        refused(m -> m.getConfig().put("scopes", List.of("delete")));
        refused(m -> m.put("resource", "owned"));
        refused(m -> m.put("resource", "absent"));
        refused(m -> m.put("subject", "actor"));
        refused(m -> m.put("actorId", "forged"));
    }

    @Test void prepareRefusesClientsOutsideTheSoftwareProfile() {
        refused(m -> m.put("audience", "missing"));
        refusedBy(() -> api.enabled = false);
        api.enabled = true;
        refusedBy(() -> api.publicClient = true);
        api.publicClient = false;
        refusedBy(() -> api.protocol = "saml");
        api.protocol = "openid-connect";
        refusedBy(() -> subject.serviceAccounts = false);
        subject.serviceAccounts = true;
        refusedBy(() -> actor.serviceAccounts = false);
        actor.serviceAccounts = true;
        refusedBy(() -> actor.attributes.remove("standard.token.exchange.enabled"));
        actor.attributes.put("standard.token.exchange.enabled", "true");
        refusedBy(() -> api.attributes.put(GrantDocument.ATTRIBUTE, "{}"));
        api.attributes.remove(GrantDocument.ATTRIBUTE);
        refusedBy(() -> server.mode = PolicyEnforcementMode.PERMISSIVE);
        refusedBy(world.servers::clear);
    }

    @Test void updatesKeepIdentitiesAndDuplicatesAreRefused() {
        ComponentModel existing = stored("c1");
        ComponentModel update = new ComponentModel(existing);
        update.put("maxDepth", "3");
        AdministrativeGrants.prepare(world.session, world.realm, update);
        ComponentModel replaced = new ComponentModel(existing);
        replaced.put("subject", "other");
        world.software("other");
        assertThrows(ComponentValidationException.class, () -> AdministrativeGrants.prepare(world.session, world.realm, replaced));
        refused(m -> { });
        world.components.clear();
        for (String[] binding : List.of(new String[] {"other", "api"}, new String[] {"subject", "other"})) {
            ComponentModel neighbour = delegation("n-" + binding[0] + "-" + binding[1]);
            neighbour.put("actorId", "actor");
            neighbour.put("subjectId", binding[0]);
            neighbour.put("audienceId", binding[1]);
            world.components.add(neighbour);
        }
        assertDoesNotThrow(() -> AdministrativeGrants.prepare(world.session, world.realm, delegation(null)));
    }

    @Test void componentInventoriesAreBounded() {
        for (int i = 0; i < 128; i++) {
            ComponentModel model = delegation(String.format("c%04d", i));
            model.put("audienceId", "api");
            model.put("actorId", "a" + i);
            world.components.add(model);
        }
        refused(m -> { });
        for (int i = 128; i < 1025; i++) {
            ComponentModel model = delegation(String.format("c%04d", i));
            model.put("audienceId", "other");
            world.components.add(model);
        }
        assertThrows(ComponentValidationException.class, () -> AdministrativeGrants.components(world.realm));
        world.components.removeLast();
        world.components.removeIf(c -> "api".equals(c.get("audienceId")) && !"c0000".equals(c.getId()));
        while (world.components.size() < 1024) {
            ComponentModel model = delegation(String.format("d%04d", world.components.size()));
            model.put("audienceId", "other");
            world.components.add(model);
        }
        refused(m -> { });
    }

    @Test void configurationRendersEnabledDelegationsAsAGrantDocument() {
        assertEquals("grant_unavailable", code(() -> AdministrativeGrants.configuration(world.session, world.realm, null)));
        assertEquals("grant_unavailable", code(() -> AdministrativeGrants.configuration(world.session, world.realm, api.model)));
        ComponentModel disabled = new ComponentModel(stored("c1"));
        disabled.setId("c2");
        disabled.put("enabled", "false");
        world.components.add(disabled);
        ComponentModel elsewhere = delegation("c3");
        elsewhere.put("audienceId", "other");
        world.components.add(elsewhere);
        var document = GrantDocument.parse(AdministrativeGrants.configuration(world.session, world.realm, api.model));
        assertEquals(1, document.grants().size());
        assertEquals("c1", document.grants().getFirst().name());
        assertEquals(document.audience().resolve(world.session, world.realm), api.model);
        api.enabled = false;
        assertEquals("grant_unavailable", code(() -> AdministrativeGrants.configuration(world.session, world.realm, api.model)));
        api.enabled = true;
        api.attributes.put(GrantDocument.ATTRIBUTE, "external");
        assertEquals("external", AdministrativeGrants.configuration(world.session, world.realm, api.model));
    }

    @Test void configurationRefusesStaleOrCorruptedComponents() {
        ComponentModel model = stored("c1");
        model.put("maxDepth", "x");
        assertEquals("grant_invalid", code(() -> AdministrativeGrants.configuration(world.session, world.realm, api.model)));
        model.put("maxDepth", "2");
        for (Runnable stale : List.<Runnable>of(() -> actor.enabled = false, () -> actor.publicClient = true,
                () -> actor.protocol = "saml", () -> world.clients.remove("actor"), () -> model.getConfig().remove("subjectId"))) {
            stale.run();
            assertEquals("stale_identity", code(() -> AdministrativeGrants.configuration(world.session, world.realm, api.model)));
            actor.enabled = true;
            actor.publicClient = false;
            actor.protocol = "openid-connect";
            world.clients.put("actor", actor);
        }
    }

    @Test void configurationLimitsGrantsPerAudience() {
        for (int i = 0; i < 129; i++) {
            ComponentModel model = delegation(String.format("c%04d", i));
            model.put("actorId", "actor");
            model.put("subjectId", "subject");
            model.put("audienceId", "api");
            model.put("resourceId", "resource-id");
            world.components.add(model);
        }
        assertEquals("grant_invalid", code(() -> AdministrativeGrants.configuration(world.session, world.realm, api.model)));
    }

    @Test void actorsArePermanentlyGuardedAndGrantsDetected() {
        assertFalse(AdministrativeGrants.hasGrants(world.session, world.realm));
        api.attributes.put(GrantDocument.ATTRIBUTE, "external");
        assertTrue(AdministrativeGrants.hasGrants(world.session, world.realm));
        api.attributes.remove(GrantDocument.ATTRIBUTE);
        ComponentModel model = stored("c1");
        assertTrue(AdministrativeGrants.hasGrants(world.session, world.realm));

        AdministrativeGrants.protectActor(world.session, world.realm, model);
        assertEquals("keycloak-admin-console", actor.attributes.get(GrantDocument.ACTOR_ATTRIBUTE));
        actor.attributes.put(GrantDocument.ACTOR_ATTRIBUTE, "operator");
        AdministrativeGrants.protectActor(world.session, world.realm, model);
        assertEquals("operator", actor.attributes.get(GrantDocument.ACTOR_ATTRIBUTE));
        world.clients.remove("actor");
        assertDoesNotThrow(() -> AdministrativeGrants.protectActor(world.session, world.realm, model));
        assertNull(subject.attributes.get(GrantDocument.ACTOR_ATTRIBUTE));
    }
}
