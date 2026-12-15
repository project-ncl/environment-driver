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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.jboss.pnc.api.environmentdriver.dto.BuilderTool;

/**
 * Tools in builder pod of an Environment.
 *
 * @param fromStore whether the Environment takes its tools from the store (TOOLS_SOURCE=STORE)
 * @param storeTools every store tool version to copy into the pod
 * @param storeToolsDefault the default version of each store tool
 * @param imageTools tools baked in the image
 */
public record EnvironmentTools(
        boolean fromStore,
        List<BuilderTool> storeTools,
        List<BuilderTool> storeToolsDefault,
        List<BuilderTool> imageTools) {

    /** TOOLS_SOURCE=IMAGE - only the tools baked in the image */
    public static final EnvironmentTools IMAGE_ONLY = new EnvironmentTools(false, List.of(), List.of(), List.of());

    /**
     * @return for EnvironmentCreateResult and provenance: the store tools, then the image tools; null for
     *         {@link #IMAGE_ONLY} on purpose - the driver does not know the tools baked in the image
     */
    public List<BuilderTool> resultTools() {
        if (!fromStore) {
            return null;
        }

        List<BuilderTool> tools = new ArrayList<>(storeTools);
        tools.addAll(imageTools);
        return tools;
    }

    /**
     * @return the pod template properties, each a space-separated list of tool@version
     */
    public Map<String, String> podTemplateProperties() {
        Map<String, String> properties = new LinkedHashMap<>();
        properties.put("storeTools", join(storeTools));
        properties.put("storeToolsDefault", join(storeToolsDefault));
        properties.put("imageTools", join(imageTools));
        return properties;
    }

    /**
     * @return e.g. Store tools: java@21.0.5 java@17.0.13 (default: java@21.0.5), image tools: gcc@15
     */
    public String summary() {
        String storeText = storeTools.isEmpty() ? "none"
                : join(storeTools) + " (default: " + join(storeToolsDefault) + ")";
        String imageText = imageTools.isEmpty() ? "none" : join(imageTools);
        return "Store tools: " + storeText + ", image tools: " + imageText;
    }

    private static String join(List<BuilderTool> tools) {
        return tools.stream().map(t -> t.getName() + "@" + t.getVersion()).collect(Collectors.joining(" "));
    }
}
