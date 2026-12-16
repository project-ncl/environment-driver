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
import static org.assertj.core.api.Assertions.entry;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.jboss.pnc.api.environmentdriver.dto.BuilderTool;
import org.jboss.pnc.environmentdriver.Configuration;
import org.jboss.pnc.environmentdriver.exceptions.DriverException;
import org.jboss.pnc.environmentdriver.exceptions.InvalidToolsException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.Logger;

class ToolsResolverTest {

    private static final Map<String, String> STORE_TOOL_NAMES = Map.of("JDK", "java", "MAVEN", "maven");
    private static final Map<String, String> IMAGE_TOOL_NAMES = Map.of("GCC", "gcc");

    private static final List<BuilderTool> STORED = List.of(
            tool("java", "17.0.13"),
            tool("java", "21.0.2"),
            tool("java", "21.0.5"),
            tool("maven", "3.9.9"),
            tool("maven", "3.8.8"));

    private final StoreToolsManifest storeToolsManifest = mock(StoreToolsManifest.class);
    private final Logger userLogger = mock(Logger.class);
    private final ToolsResolver resolver = new ToolsResolver();

    @BeforeEach
    void setUp() {
        Configuration configuration = mock(Configuration.class);
        when(configuration.getStoreToolNames()).thenReturn(STORE_TOOL_NAMES);
        when(configuration.getImageToolNames()).thenReturn(IMAGE_TOOL_NAMES);
        when(configuration.getIgnoredAttributes()).thenReturn(Set.of("OS"));

        resolver.configuration = configuration;
        resolver.storeToolsManifest = storeToolsManifest;
        resolver.userLogger = userLogger;
    }

    @Test
    void imageOrMissingToolsSourceIgnoresToolAttributes() throws DriverException {
        // Existing Environments describe their baked tools with the same keys
        Map<String, String> missing = Map.of("JDK", "1.8 (baked)", "GCC", "8,11");
        Map<String, String> image = Map.of("TOOLS_SOURCE", "IMAGE", "JDK", "1.8 (baked)", "GCC", "8,11");

        EnvironmentTools environmentTools = resolve(missing);
        assertThat(environmentTools).isEqualTo(EnvironmentTools.IMAGE_ONLY);
        assertThat(environmentTools.resultTools()).isNull();
        assertThat(environmentTools.podTemplateProperties()).containsExactly(
                entry("storeTools", ""),
                entry("storeToolsDefault", ""),
                entry("imageTools", ""));

        assertThat(resolve(image)).isEqualTo(EnvironmentTools.IMAGE_ONLY);
        verifyNoInteractions(userLogger);
    }

    @Test
    void unknownToolsSourceFails() {
        assertThatThrownBy(() -> resolve(Map.of("TOOLS_SOURCE", "STROE", "JDK", "21")))
                .isInstanceOf(InvalidToolsException.class)
                .hasMessageStartingWith("TOOLS_SOURCE=STROE: ");
    }

    @Test
    void resolvesStoreAndImageTools() throws DriverException {
        Map<String, String> attributes = Map.of("TOOLS_SOURCE", "STORE", "JDK", "21, 17", "MAVEN", "3.9", "GCC", "15");

        EnvironmentTools environmentTools = resolve(attributes, STORED);

        assertThat(environmentTools.fromStore()).isTrue();
        assertThat(environmentTools.podTemplateProperties()).containsExactly(
                entry("storeTools", "java@21.0.5 java@17.0.13 maven@3.9.9"),
                entry("storeToolsDefault", "java@21.0.5 maven@3.9.9"),
                entry("imageTools", "gcc@15"));
        assertThat(environmentTools.resultTools()).containsExactly(
                tool("java", "21.0.5"),
                tool("java", "17.0.13"),
                tool("maven", "3.9.9"),
                BuilderTool.builder().name("gcc").version("15").build());
    }

    @Test
    void versionsKeepTheRequestedOrder() throws DriverException {
        EnvironmentTools environmentTools = resolve(Map.of("TOOLS_SOURCE", "STORE", "JDK", "17,21"), STORED);

        assertThat(environmentTools.podTemplateProperties()).containsEntry("storeTools", "java@17.0.13 java@21.0.5")
                .containsEntry("storeToolsDefault", "java@17.0.13");
    }

    @Test
    void versionsResolvingToTheSameToolAreCopiedOnce() throws DriverException {
        EnvironmentTools environmentTools = resolve(Map.of("TOOLS_SOURCE", "STORE", "JDK", "21,17,21.0.5"), STORED);

        assertThat(environmentTools.podTemplateProperties()).containsEntry("storeTools", "java@21.0.5 java@17.0.13")
                .containsEntry("storeToolsDefault", "java@21.0.5");
    }

    @Test
    void onlyImageToolsDoNotReadTheManifest() throws DriverException {
        EnvironmentTools environmentTools = resolve(Map.of("TOOLS_SOURCE", "STORE", "GCC", "15"));

        assertThat(environmentTools.fromStore()).isTrue();
        assertThat(environmentTools.podTemplateProperties()).containsExactly(
                entry("storeTools", ""),
                entry("storeToolsDefault", ""),
                entry("imageTools", "gcc@15"));
    }

    @Test
    void parsesCommaSeparatedVersions() {
        assertThat(ToolsResolver.parseVersions("JDK", "21")).containsExactly("21");
        assertThat(ToolsResolver.parseVersions("JDK", " 21 ,17,1.8.0_382 "))
                .containsExactly("21", "17", "1.8.0_382");
        assertThat(ToolsResolver.parseVersions("JDK", "temurin-21.0.5+11.0.LTS"))
                .containsExactly("temurin-21.0.5+11.0.LTS");
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                    "",
                    " ",
                    "21,",
                    "21,,17",
                    ",21",
                    "21 17",
                    "-21",
                    "21\"",
                    "2\n1",
                    "${x}",
                    "21;rm",
                    "==21",
                    "21=" })
    void invalidVersionFails(String value) {
        assertThatThrownBy(() -> ToolsResolver.parseVersions("JDK", value)).isInstanceOf(InvalidToolsException.class)
                .hasMessageContaining("JDK");
    }

    @Test
    void warnsAboutAttributesThatAreNotTools() throws DriverException {
        resolve(Map.of("TOOLS_SOURCE", "STORE", "JKD", "21", "GCC", "15", "OS", "Linux"));

        verify(userLogger).warn("Ignoring attributes that are not tools: {}", "JKD");
    }

    @Test
    void imageToolNeedsExactlyOneVersion() {
        assertThatThrownBy(() -> resolve(Map.of("TOOLS_SOURCE", "STORE", "GCC", "15,14")))
                .isInstanceOf(InvalidToolsException.class)
                .hasMessageStartingWith("GCC=15,14: ");
    }

    @Test
    void imageToolExactVersionIsTheVersion() throws DriverException {
        EnvironmentTools environmentTools = resolve(Map.of("TOOLS_SOURCE", "STORE", "GCC", "=15"));

        assertThat(environmentTools.imageTools()).extracting(BuilderTool::getVersion).containsExactly("15");
    }

    @Test
    void imageToolCannotBeLatest() {
        assertThatThrownBy(() -> resolve(Map.of("TOOLS_SOURCE", "STORE", "GCC", "latest")))
                .isInstanceOf(InvalidToolsException.class)
                .hasMessageStartingWith("GCC=latest: ");
    }

    @Test
    void versionNotInTheStoreFails() {
        assertThatThrownBy(() -> resolve(Map.of("TOOLS_SOURCE", "STORE", "JDK", "21,25"), STORED))
                .isInstanceOf(InvalidToolsException.class)
                .hasMessage("JDK=21,25: the store has no java 25 (latest: 21.0.5).");
        // no version of the tool in the store
        assertThatThrownBy(() -> resolve(Map.of("TOOLS_SOURCE", "STORE", "MAVEN", "3.9"), tools("java", "21.0.5")))
                .isInstanceOf(InvalidToolsException.class)
                .hasMessage("MAVEN=3.9: the store has no maven 3.9.");
    }

    @Test
    void matchesTheVersionAndItsUpdates() {
        assertThat(ToolsResolver.matches("21", "21")).isTrue();
        assertThat(ToolsResolver.matches("21.0.5", "21")).isTrue();
        assertThat(ToolsResolver.matches("21.0.5", "21.0")).isTrue();
        assertThat(ToolsResolver.matches("210.0.1", "21")).isFalse();
        assertThat(ToolsResolver.matches("3.9.10", "3.9.1")).isFalse();
        assertThat(ToolsResolver.matches("21.0.5+11", "21.0.5")).isTrue();
        assertThat(ToolsResolver.matches("1.8.0_382", "1.8.0")).isTrue();
        assertThat(ToolsResolver.matches("21.0.5+11", "21.0.5+1")).isFalse();
        assertThat(ToolsResolver.matches("21.0.5", "latest")).isTrue();
    }

    @Test
    void exactVersionDoesNotMatchUpdates() {
        assertThat(ToolsResolver.matches("21.0.5", "=21.0.5")).isTrue();
        assertThat(ToolsResolver.matches("21.0.5+11", "=21.0.5")).isFalse();
        assertThat(ToolsResolver.matches("21.0.5", "=21")).isFalse();

        List<BuilderTool> stored = tools("java", "21.0.5", "21.0.5+11");
        assertThat(resolveOne("java", "21.0.5", stored).getVersion()).isEqualTo("21.0.5+11");
        assertThat(resolveOne("java", "=21.0.5", stored).getVersion()).isEqualTo("21.0.5");
    }

    @Test
    void resolvesToTheHighestMatch() {
        List<BuilderTool> stored = tools("java", "21.0.2", "21.0.10", "21.0.9", "17.0.13");

        assertThat(resolveOne("java", "21", stored).getVersion()).isEqualTo("21.0.10");
        assertThat(resolveOne("java", "21.0", stored).getVersion()).isEqualTo("21.0.10");
        assertThat(resolveOne("java", "21.0.9", stored).getVersion()).isEqualTo("21.0.9");
        assertThat(resolveOne("java", "latest", stored).getVersion()).isEqualTo("21.0.10");
    }

    @Test
    void resolvedToolKeepsUrlAndSha256() {
        BuilderTool stored = BuilderTool.builder()
                .name("java")
                .version("21.0.5")
                .url("https://example.com/jdk-21.0.5.tar.gz")
                .sha256("abc")
                .build();

        assertThat(resolveOne("java", "21", List.of(stored))).isEqualTo(stored);
    }

    @Test
    void versionMatchesWholeParts() {
        assertThat(resolveOne("java", "22", tools("java", "221.0.1", "22.0.2")).getVersion()).isEqualTo("22.0.2");
        assertThatThrownBy(() -> resolveOne("java", "22", tools("java", "221.0.1")))
                .isInstanceOf(InvalidToolsException.class);
        assertThat(resolveOne("maven", "3.9.9", tools("maven", "3.9.9", "3.9.10")).getVersion()).isEqualTo("3.9.9");
    }

    @Test
    void versionSuffixesCompareAsNumbers() {
        assertThat(resolveOne("java", "21", tools("java", "21.0.5+9", "21.0.5+11")).getVersion())
                .isEqualTo("21.0.5+11");
        assertThat(resolveOne("java", "21", tools("java", "21.0.10+7", "21.0.9+10")).getVersion())
                .isEqualTo("21.0.10+7");
        assertThat(resolveOne("java", "1.8", tools("java", "1.8.0_382", "1.8.0_41")).getVersion())
                .isEqualTo("1.8.0_382");
        assertThat(resolveOne("java", "21.0.5", tools("java", "21.0.5+9", "21.0.5+11")).getVersion())
                .isEqualTo("21.0.5+11");
        assertThat(resolveOne("java", "1.8.0", tools("java", "1.8.0_382", "1.8.0_41")).getVersion())
                .isEqualTo("1.8.0_382");
        assertThat(resolveOne("java", "temurin-21.0.5", tools("java", "temurin-21.0.5+11.0.LTS")).getVersion())
                .isEqualTo("temurin-21.0.5+11.0.LTS");
    }

    @Test
    void resolvesOnlyVersionsOfTheSameTool() {
        assertThatThrownBy(() -> resolveOne("java", "3", tools("maven", "3.9.9")))
                .isInstanceOf(InvalidToolsException.class)
                .hasMessageContaining("java 3");
    }

    /** manifest listing the stored tools. */
    private EnvironmentTools resolve(Map<String, String> attributes, List<BuilderTool> stored) throws DriverException {
        doReturn(stored).when(storeToolsManifest).read();
        return resolver.resolve(attributes);
    }

    /** when the manifest must not be read. */
    private EnvironmentTools resolve(Map<String, String> attributes) throws DriverException {
        doThrow(new AssertionError("The manifest must not be read.")).when(storeToolsManifest).read();
        return resolver.resolve(attributes);
    }

    private BuilderTool resolveOne(String tool, String version, List<BuilderTool> stored) {
        String key = STORE_TOOL_NAMES.entrySet()
                .stream()
                .filter(e -> e.getValue().equals(tool))
                .findFirst()
                .orElseThrow()
                .getKey();
        try {
            return resolve(Map.of("TOOLS_SOURCE", "STORE", key, version), stored).storeTools().get(0);
        } catch (DriverException e) {
            throw new AssertionError(e);
        }
    }

    private static List<BuilderTool> tools(String name, String... versions) {
        return Arrays.stream(versions).map(v -> tool(name, v)).toList();
    }

    private static BuilderTool tool(String name, String version) {
        return BuilderTool.builder()
                .name(name)
                .version(version)
                .url("https://example.com/" + name + "-" + version + ".tar.gz")
                .sha256("sha256-of-" + name + "-" + version)
                .build();
    }
}
