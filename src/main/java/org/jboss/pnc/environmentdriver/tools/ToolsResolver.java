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
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.jboss.pnc.api.constants.Attributes;
import org.jboss.pnc.api.constants.ToolVersions;
import org.jboss.pnc.api.enums.ToolsSource;
import org.jboss.pnc.api.environmentdriver.dto.BuilderTool;
import org.jboss.pnc.common.log.LogSanitizer;
import org.jboss.pnc.environmentdriver.Configuration;
import org.jboss.pnc.environmentdriver.UserLogger;
import org.jboss.pnc.environmentdriver.exceptions.DriverException;
import org.jboss.pnc.environmentdriver.exceptions.InvalidToolsException;
import org.slf4j.Logger;

/**
 * Maps Environment attributes to the tools of the builder pod. With TOOLS_SOURCE=STORE, the store tools (e.g.
 * JDK=21,17) are resolved against the {@link StoreToolsManifest} and the image tools (e.g. GCC=15) are checked.
 * With TOOLS_SOURCE=IMAGE or none, the Environment keeps the tools baked in its image.
 */
@ApplicationScoped
public class ToolsResolver {

    /** prefix of a version that must match exactly, e.g. JDK==21.0.5 does not match 21.0.5+11 */
    private static final String EXACT = "=";

    /** e.g. 21, =21.0.5, 3.9.9, 1.8.0_382, temurin-21.0.5+11.0.LTS */
    private static final Pattern VERSION = Pattern.compile("=?[A-Za-z0-9][A-Za-z0-9._+-]*");

    @Inject
    Configuration configuration;

    @Inject
    StoreToolsManifest storeToolsManifest;

    @Inject
    @UserLogger
    Logger userLogger;

    /**
     * @param attributes the Environment attributes
     * @throws InvalidToolsException if the attributes ask for tools that are invalid or not in the store
     * @throws DriverException if the manifest cannot be read
     */
    public EnvironmentTools resolve(Map<String, String> attributes) throws DriverException {
        ToolsSource toolsSource = toolsSource(attributes);
        if (toolsSource == ToolsSource.IMAGE) {
            return EnvironmentTools.IMAGE_ONLY;
        }

        Map<String, String> storeToolNames = configuration.getStoreToolNames();
        Map<String, String> imageToolNames = configuration.getImageToolNames();

        // e.g. a typo such as JKD=21
        Set<String> unknown = unknownKeys(
                attributes,
                storeToolNames,
                imageToolNames,
                configuration.getIgnoredAttributes());
        if (!unknown.isEmpty()) {
            String keys = LogSanitizer.clean(String.join(", ", unknown));
            userLogger.warn("Ignoring attributes that are not tools: {}", keys);
        }

        // every attribute is checked before the manifest is read
        Map<String, List<String>> storeVersions = requestedVersions(attributes, storeToolNames);
        Map<String, List<String>> imageVersions = requestedVersions(attributes, imageToolNames);

        List<BuilderTool> imageTools = imageTools(imageVersions, imageToolNames);
        // manifest defines only store tools
        Map<String, List<BuilderTool>> storeToolsByKey = storeTools(storeVersions, storeToolNames);

        List<BuilderTool> storeTools = storeToolsByKey.values().stream().flatMap(List::stream).toList();
        List<BuilderTool> storeToolsDefault = storeToolsByKey.values().stream().map(tools -> tools.get(0)).toList();
        return new EnvironmentTools(true, storeTools, storeToolsDefault, imageTools);
    }

    /**
     * @return the TOOLS_SOURCE attribute, IMAGE when missing
     * @throws InvalidToolsException if it is not a {@link ToolsSource}
     */
    private static ToolsSource toolsSource(Map<String, String> attributes) {
        String value = attributes.get(Attributes.TOOLS_SOURCE);
        if (value == null) {
            return ToolsSource.IMAGE;
        }

        try {
            return ToolsSource.valueOf(value);
        } catch (IllegalArgumentException e) {
            throw new InvalidToolsException(
                    Attributes.TOOLS_SOURCE + "=" + value + ": must be one of " + Arrays.toString(ToolsSource.values())
                            + ".");
        }
    }

    /**
     * @return the attribute keys that are neither TOOLS_SOURCE, a tool, nor in ignored-attributes
     */
    private static Set<String> unknownKeys(
            Map<String, String> attributes,
            Map<String, String> storeToolNames,
            Map<String, String> imageToolNames,
            Set<String> ignoredAttributes) {
        Set<String> unknown = new TreeSet<>(attributes.keySet());
        unknown.remove(Attributes.TOOLS_SOURCE);
        unknown.removeAll(storeToolNames.keySet());
        unknown.removeAll(imageToolNames.keySet());
        unknown.removeAll(ignoredAttributes);
        return unknown;
    }

    /**
     * @return the versions of the Environment attributes which are listed in the store-tool-names or image-tool-names
     *         config,
     *         sorted by key
     * @throws InvalidToolsException if a version is empty or invalid
     */
    private static Map<String, List<String>> requestedVersions(
            Map<String, String> attributes,
            Map<String, String> toolNames) {
        Map<String, List<String>> requested = new TreeMap<>();

        for (String key : toolNames.keySet()) {
            String value = attributes.get(key);
            if (value != null) {
                requested.put(key, parseVersions(key, value));
            }
        }

        return requested;
    }

    /**
     * @return the comma-separated versions in the value, e.g. "21,17" → [21, 17]
     * @throws InvalidToolsException if a version is empty or invalid
     */
    static List<String> parseVersions(String key, String value) {
        List<String> versions = new ArrayList<>();

        for (String version : value.split(",", -1)) {
            version = version.trim();
            if (!VERSION.matcher(version).matches()) {
                throw new InvalidToolsException(key + "=" + value + ": '" + version + "' is not a valid version.");
            }

            versions.add(version);
        }

        return versions;
    }

    /**
     * @return the image tools, each with its version, e.g. GCC=15
     * @throws InvalidToolsException if an image tool does not have exactly one version, or it is latest
     */
    private static List<BuilderTool> imageTools(
            Map<String, List<String>> imageVersions,
            Map<String, String> imageToolNames) {
        List<BuilderTool> imageTools = new ArrayList<>();

        imageVersions.forEach((key, versions) -> {
            if (versions.size() != 1) {
                throw new InvalidToolsException(attribute(key, versions) + ": must be exactly one version.");
            }

            String version = versions.get(0);
            if (version.equals(ToolVersions.LATEST)) {
                throw new InvalidToolsException(
                        attribute(key, versions) + ": " + ToolVersions.LATEST + " is only for store tools.");
            }

            // image tools are not matched, so =15 is just 15
            if (version.startsWith(EXACT)) {
                version = version.substring(EXACT.length());
            }

            imageTools.add(BuilderTool.builder().name(imageToolNames.get(key)).version(version).build());
        });

        return imageTools;
    }

    /**
     * @return for each tool attribute, its versions resolved against the store, the default first; the manifest is
     *         read only if a store tool is requested
     * @throws InvalidToolsException if a version is not in the store
     * @throws DriverException if the manifest cannot be read
     */
    private Map<String, List<BuilderTool>> storeTools(
            Map<String, List<String>> storeVersions,
            Map<String, String> storeToolNames) throws DriverException {
        if (storeVersions.isEmpty()) {
            return Map.of();
        }

        Map<String, List<BuilderTool>> manifestTools = storeToolsManifest.read()
                .stream()
                .collect(Collectors.groupingBy(BuilderTool::getName));

        Map<String, List<BuilderTool>> storeTools = new TreeMap<>();

        storeVersions.forEach((key, versions) -> {
            String toolName = storeToolNames.get(key);
            List<BuilderTool> available = manifestTools.getOrDefault(toolName, List.of());

            // a set - 21 and 21.0.5 can resolve to the same version, order of addition has to be respected
            Set<BuilderTool> resolved = new LinkedHashSet<>();
            for (String version : versions) {
                Optional<BuilderTool> tool = resolveVersion(version, available);
                if (tool.isEmpty()) {
                    String latest = resolveVersion(ToolVersions.LATEST, available)
                            .map(t -> " (latest: " + t.getVersion() + ")")
                            .orElse("");
                    throw new InvalidToolsException(
                            attribute(key, versions) + ": the store has no " + toolName + " " + version + latest
                                    + ".");
                }

                resolved.add(tool.get());
            }

            storeTools.put(key, List.copyOf(resolved));
        });

        return storeTools;
    }

    /**
     * @return the highest of the available versions that {@link #matches matches} the version
     */
    private static Optional<BuilderTool> resolveVersion(String version, List<BuilderTool> available) {
        return available.stream()
                .filter(t -> matches(t.getVersion(), version))
                .max(Comparator.comparing(BuilderTool::getVersion, new VersionComparator()));
    }

    /**
     * @return whether stored is version or its update (21 matches 21.0.5, 21.0.5 matches 21.0.5+11, 21 does
     *         not match 210), latest matches everything, =21.0.5 only 21.0.5
     */
    static boolean matches(String stored, String version) {
        if (version.startsWith(EXACT)) {
            return stored.equals(version.substring(EXACT.length()));
        }
        if (version.equals(ToolVersions.LATEST) || stored.equals(version)) {
            return true;
        }
        if (!stored.startsWith(version)) {
            return false;
        }
        // a partial version must end at a separator: 21.0.5 matches 21.0.5+11, 21 does not match 210
        char next = stored.charAt(version.length());
        return !Character.isLetterOrDigit(next);
    }

    /**
     * @return the attribute as in the Environment, e.g. JDK=21,17
     */
    private static String attribute(String key, List<String> versions) {
        return key + "=" + String.join(",", versions);
    }
}
