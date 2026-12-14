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

import java.util.List;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.jboss.pnc.api.environmentdriver.dto.BuilderTool;
import org.jboss.pnc.environmentdriver.Configuration;
import org.jboss.pnc.environmentdriver.exceptions.DriverException;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import io.fabric8.kubernetes.api.model.ConfigMap;
import io.fabric8.kubernetes.client.KubernetesClientException;
import io.fabric8.openshift.client.OpenShiftClient;

/**
 * The tool versions in the store, listed by ConfigMap manifest.
 */
@ApplicationScoped
public class StoreToolsManifest {

    /** Key of the manifest in the ConfigMap - a YAML list of tool versions */
    public static final String KEY = "manifest.yaml";

    @Inject
    Configuration configuration;

    @Inject
    OpenShiftClient openShiftClient;

    private final ObjectMapper yamlMapper = new ObjectMapper(new YAMLFactory());

    /**
     * @throws DriverException if the manifest cannot be read, parsed, or has a tool without name or version
     */
    public List<BuilderTool> read() throws DriverException {
        String name = configuration.getStoreToolsManifest();

        ConfigMap configMap;
        try {
            configMap = openShiftClient.configMaps().withName(name).get();
        } catch (KubernetesClientException e) {
            throw new DriverException("Cannot read ConfigMap " + name + ".", e);
        }

        String manifest = Optional.ofNullable(configMap)
                .map(ConfigMap::getData)
                .map(data -> data.get(KEY))
                .orElseThrow(() -> new DriverException("ConfigMap " + name + " with " + KEY + " not found."));

        List<BuilderTool> tools;
        try {
            tools = yamlMapper.readValue(manifest, new TypeReference<List<BuilderTool>>() {
            });
        } catch (JsonProcessingException e) {
            throw new DriverException("Cannot parse " + KEY + " of ConfigMap " + name + ".", e);
        }

        if (tools == null) {
            return List.of();
        }

        for (var tool : tools) {
            if (tool == null || tool.getName() == null || tool.getVersion() == null) {
                throw new DriverException(
                        KEY + " of ConfigMap " + name + " has a tool without name or version: " + tool + ".");
            }
        }

        return tools;
    }
}
