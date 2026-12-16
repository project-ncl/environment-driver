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
package org.jboss.pnc.environmentdriver;

import static io.restassured.RestAssured.given;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import jakarta.inject.Inject;
import jakarta.ws.rs.core.MediaType;

import org.eclipse.microprofile.rest.client.inject.RestClient;
import org.jboss.pnc.api.constants.HttpHeaders;
import org.jboss.pnc.api.dto.Request;
import org.jboss.pnc.api.enums.ResultStatus;
import org.jboss.pnc.api.environmentdriver.dto.BuilderTool;
import org.jboss.pnc.api.environmentdriver.dto.EnvironmentCreateRequest;
import org.jboss.pnc.api.environmentdriver.dto.EnvironmentCreateResponse;
import org.jboss.pnc.api.environmentdriver.dto.EnvironmentCreateResult;
import org.jboss.pnc.api.indy.dto.IndyTokenRequestDTO;
import org.jboss.pnc.api.indy.dto.IndyTokenResponseDTO;
import org.jboss.pnc.bifrost.upload.BifrostLogUploader;
import org.jboss.pnc.environmentdriver.clients.IndyService;
import org.jboss.pnc.environmentdriver.invokerserver.CallbackHandler;
import org.jboss.pnc.environmentdriver.tools.StoreToolsManifest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import io.fabric8.kubernetes.api.model.ConfigMap;
import io.fabric8.kubernetes.api.model.ConfigMapBuilder;
import io.fabric8.kubernetes.api.model.Container;
import io.fabric8.kubernetes.api.model.EnvVar;
import io.fabric8.kubernetes.api.model.Pod;
import io.fabric8.kubernetes.api.model.Volume;
import io.fabric8.kubernetes.client.dsl.NonDeletingOperation;
import io.fabric8.openshift.client.OpenShiftClient;
import io.quarkus.test.InjectMock;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.response.ValidatableResponse;

@QuarkusTest
@TestSecurity(authorizationEnabled = false)
@Timeout(15)
public class DriverToolsTest extends AbstractDriverTest {

    private static final String MANIFEST = """
            - name: java
              version: 17.0.13
              url: https://example.com/jdk-17.0.13.tar.gz
              sha256: sha-java-17.0.13
            - name: java
              version: 21.0.2
              sha256: sha-java-21.0.2
            - name: java
              version: 21.0.5
              sha256: sha-java-21.0.5
            - name: maven
              version: 3.9.9
              sha256: sha-maven-3.9.9
            """;

    @InjectMock
    @RestClient
    IndyService indyService;

    @InjectMock
    BifrostLogUploader bifrostLogUploader;

    @Inject
    OpenShiftClient openShiftClient;

    @Inject
    Configuration configuration;

    @BeforeEach
    public void setup() {
        when(indyService.getAuthToken(any(IndyTokenRequestDTO.class), any(String.class)))
                .thenReturn(new IndyTokenResponseDTO("token-for-builder-pod"));

        ConfigMap manifest = new ConfigMapBuilder().withNewMetadata()
                .withName(configuration.getStoreToolsManifest())
                .endMetadata()
                .addToData(StoreToolsManifest.KEY, MANIFEST)
                .build();
        openShiftClient.configMaps().resource(manifest).createOr(NonDeletingOperation::update);

        callbackRequests.clear();
        pingRequests.clear();
    }

    @AfterEach
    public void clearQueues() {
        callbackRequests.clear();
        pingRequests.clear();
    }

    @Test
    public void storeEnvironmentGetsResolvedTools() throws Exception {
        Map<String, String> attributes = Map
                .of("TOOLS_SOURCE", "STORE", "JDK", "21,17", "MAVEN", "3.9", "GCC", "15", "OS", "Linux");

        String environmentId = create("env-store", attributes);
        Pod pod = getPod(environmentId);

        Container setupTools = initContainer(pod, Driver.SETUP_TOOLS_CONTAINER_NAME);
        assertThat(env(setupTools, "STORE_TOOLS")).isEqualTo("java@21.0.5 java@17.0.13 maven@3.9.9");
        assertThat(env(setupTools, "STORE_TOOLS_DEFAULT")).isEqualTo("java@21.0.5 maven@3.9.9");
        assertThat(env(buildContainer(pod), "IMAGE_TOOLS")).isEqualTo("gcc@15");
        assertThat(pod.getSpec().getVolumes()).extracting(Volume::getName).containsExactly("store-tools", "tools");

        EnvironmentCreateResult result = takeResult();
        assertThat(result.getStatus()).isEqualTo(ResultStatus.SUCCESS);
        assertThat(result.getTools()).containsExactly(
                new BuilderTool("java", "21.0.5", null, "sha-java-21.0.5"),
                new BuilderTool("java", "17.0.13", "https://example.com/jdk-17.0.13.tar.gz", "sha-java-17.0.13"),
                new BuilderTool("maven", "3.9.9", null, "sha-maven-3.9.9"),
                new BuilderTool("gcc", "15", null, null));

        cancel(environmentId);
    }

    @Test
    public void imageEnvironmentIgnoresToolAttributes() throws Exception {
        String environmentId = create("env-image", Map.of("JDK", "1.8", "MAVEN", "3.6.3", "GCC", "8,11"));
        Pod pod = getPod(environmentId);

        assertThat(pod.getSpec().getInitContainers()).isEmpty();
        assertThat(pod.getSpec().getVolumes()).isEmpty();
        assertThat(buildContainer(pod).getVolumeMounts()).isEmpty();
        assertThat(env(buildContainer(pod), "IMAGE_TOOLS")).isEmpty();

        EnvironmentCreateResult result = takeResult();
        assertThat(result.getStatus()).isEqualTo(ResultStatus.SUCCESS);
        assertThat(result.getTools()).isNull();

        cancel(environmentId);
    }

    @ParameterizedTest
    @CsvSource({ "JDK, 25", "GCC, '14,15'" })
    public void invalidToolAttributeFailsCreate(String key, String value) throws Exception {
        String label = "env-invalid-" + key.toLowerCase();

        post(label, Map.of("TOOLS_SOURCE", "STORE", key, value)).statusCode(400);

        assertThat(openShiftClient.pods().withLabel("environment", label).list().getItems()).isEmpty();
        assertThat(openShiftClient.services().withLabel("environment", label).list().getItems()).isEmpty();
    }

    // helper methods

    private String create(String label, Map<String, String> attributes) throws Exception {
        return post(label, attributes).statusCode(200)
                .extract()
                .body()
                .as(EnvironmentCreateResponse.class)
                .getEnvironmentId();
    }

    private ValidatableResponse post(String label, Map<String, String> attributes) throws Exception {
        EnvironmentCreateRequest request = EnvironmentCreateRequest.builder()
                .environmentLabel(label)
                .completionCallback(callbackRequest())
                .environmentAttributes(attributes)
                .build();

        return given().contentType(MediaType.APPLICATION_JSON)
                .headers(requestHeaders())
                .body(request)
                .when()
                .post("/create")
                .then();
    }

    private static Request callbackRequest() throws Exception {
        return new Request(
                Request.Method.POST,
                new URI("http://localhost:" + CALLBACK_PORT + "/" + CallbackHandler.class.getSimpleName()),
                List.of(new Request.Header(HttpHeaders.CONTENT_TYPE_STRING, MediaType.APPLICATION_JSON)));
    }

    private Pod getPod(String environmentId) {
        return openShiftClient.pods().withName("pnc-ba-pod-" + environmentId).get();
    }

    private static Container initContainer(Pod pod, String name) {
        return pod.getSpec()
                .getInitContainers()
                .stream()
                .filter(c -> name.equals(c.getName()))
                .findFirst()
                .orElseThrow();
    }

    private static Container buildContainer(Pod pod) {
        return pod.getSpec()
                .getContainers()
                .stream()
                .filter(c -> Driver.BUILD_CONTAINER_NAME.equals(c.getName()))
                .findFirst()
                .orElseThrow();
    }

    private static String env(Container container, String name) {
        return container.getEnv()
                .stream()
                .filter(e -> name.equals(e.getName()))
                .map(EnvVar::getValue)
                .findFirst()
                .orElseThrow(() -> new AssertionError(container.getName() + " has no env " + name));
    }

    private EnvironmentCreateResult takeResult() throws InterruptedException {
        Request callback = callbackRequests.poll(10, TimeUnit.SECONDS);
        assertThat(callback).as("completion callback").isNotNull();
        return mapper.convertValue(callback.getAttachment(), EnvironmentCreateResult.class);
    }

    private void cancel(String environmentId) {
        given().contentType(MediaType.APPLICATION_JSON)
                .headers(requestHeaders())
                .when()
                .put("/cancel/" + environmentId)
                .then()
                .statusCode(200);
    }
}
