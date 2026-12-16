/**
 * JBoss, Home of Professional Open Source.
 * Copyright 2021 Red Hat, Inc., and individual contributors
 * as indicated by the @author tags.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jboss.pnc.environmentdriver.tools;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import java.util.Map;

import jakarta.inject.Inject;

import org.jboss.pnc.api.environmentdriver.dto.BuilderTool;
import org.jboss.pnc.environmentdriver.Configuration;
import org.jboss.pnc.environmentdriver.exceptions.DriverException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import io.fabric8.kubernetes.api.model.ConfigMapBuilder;
import io.fabric8.openshift.client.OpenShiftClient;
import io.quarkus.test.junit.QuarkusTest;

@QuarkusTest
class StoreToolsManifestTest {

    @Inject
    StoreToolsManifest storeToolsManifest;

    @Inject
    OpenShiftClient openShiftClient;

    @Inject
    Configuration configuration;

    private String name;

    @BeforeEach
    void setUp() {
        name = configuration.getStoreToolsManifest();
        // the mock server is shared with the other Quarkus tests
        openShiftClient.configMaps().withName(name).delete();
    }

    @Test
    void readsTheTools() throws DriverException {
        createManifest(Map.of(StoreToolsManifest.KEY, """
                - name: java
                  version: 21.0.5
                  url: https://example.com/jdk-21.0.5.tar.gz
                  sha256: sha-java-21.0.5
                - name: maven
                  version: 3.9.9
                """));

        assertThat(storeToolsManifest.read())
                .extracting(BuilderTool::getName, BuilderTool::getVersion, BuilderTool::getUrl, BuilderTool::getSha256)
                .containsExactly(
                        tuple("java", "21.0.5", "https://example.com/jdk-21.0.5.tar.gz", "sha-java-21.0.5"),
                        tuple("maven", "3.9.9", null, null));
    }

    @Test
    void emptyManifestHasNoTools() throws DriverException {
        createManifest(Map.of(StoreToolsManifest.KEY, "[]"));

        assertThat(storeToolsManifest.read()).isEmpty();
    }

    @Test
    void missingConfigMapFails() {
        assertThatThrownBy(storeToolsManifest::read).isInstanceOf(DriverException.class)
                .hasMessage("ConfigMap " + name + " with " + StoreToolsManifest.KEY + " not found.");
    }

    @Test
    void missingManifestKeyFails() {
        createManifest(Map.of("other.yaml", "[]"));

        assertThatThrownBy(storeToolsManifest::read).isInstanceOf(DriverException.class)
                .hasMessage("ConfigMap " + name + " with " + StoreToolsManifest.KEY + " not found.");
    }

    @Test
    void malformedYamlFails() {
        createManifest(Map.of(StoreToolsManifest.KEY, "[unclosed"));

        assertThatThrownBy(storeToolsManifest::read).isInstanceOf(DriverException.class)
                .hasMessage("Cannot parse " + StoreToolsManifest.KEY + " of ConfigMap " + name + ".");
    }

    @Test
    void toolWithoutVersionFails() {
        createManifest(Map.of(StoreToolsManifest.KEY, "- name: java\n"));

        assertThatThrownBy(storeToolsManifest::read).isInstanceOf(DriverException.class)
                .hasMessageStartingWith(
                        StoreToolsManifest.KEY + " of ConfigMap " + name + " has a tool without name or version: ");
    }

    @Test
    void nullToolFails() {
        createManifest(Map.of(StoreToolsManifest.KEY, "- name: java\n  version: 21.0.5\n-\n"));

        assertThatThrownBy(storeToolsManifest::read).isInstanceOf(DriverException.class)
                .hasMessage(
                        StoreToolsManifest.KEY + " of ConfigMap " + name
                                + " has a tool without name or version: null.");
    }

    private void createManifest(Map<String, String> data) {
        openShiftClient.configMaps()
                .resource(new ConfigMapBuilder().withNewMetadata().withName(name).endMetadata().withData(data).build())
                .create();
    }
}
