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

import static org.jboss.pnc.environmentdriver.Constants.METRICS_POD_STARTED_FAILED_KEY;
import static org.jboss.pnc.environmentdriver.Constants.METRICS_POD_STARTED_FAILED_REASON_KEY;
import static org.jboss.pnc.environmentdriver.Constants.METRICS_POD_STARTED_SUCCESS_KEY;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.ws.rs.core.MediaType;

import org.apache.commons.lang3.RandomStringUtils;
import org.apache.commons.text.StringSubstitutor;
import org.eclipse.microprofile.context.ManagedExecutor;
import org.eclipse.microprofile.rest.client.inject.RestClient;
import org.jboss.pnc.api.constants.HttpHeaders;
import org.jboss.pnc.api.constants.MDCHeaderKeys;
import org.jboss.pnc.api.constants.MDCKeys;
import org.jboss.pnc.api.dto.Request;
import org.jboss.pnc.api.enums.ResultStatus;
import org.jboss.pnc.api.environmentdriver.dto.BuilderTool;
import org.jboss.pnc.api.environmentdriver.dto.EnvironmentCompleteResponse;
import org.jboss.pnc.api.environmentdriver.dto.EnvironmentCreateRequest;
import org.jboss.pnc.api.environmentdriver.dto.EnvironmentCreateResponse;
import org.jboss.pnc.api.environmentdriver.dto.EnvironmentCreateResult;
import org.jboss.pnc.api.indy.dto.IndyTokenRequestDTO;
import org.jboss.pnc.api.indy.dto.IndyTokenResponseDTO;
import org.jboss.pnc.bifrost.upload.BifrostLogUploader;
import org.jboss.pnc.bifrost.upload.LogMetadata;
import org.jboss.pnc.bifrost.upload.TagOption;
import org.jboss.pnc.common.Random;
import org.jboss.pnc.common.Strings;
import org.jboss.pnc.common.log.LogSanitizer;
import org.jboss.pnc.common.log.MDCUtils;
import org.jboss.pnc.common.otel.OtelUtils;
import org.jboss.pnc.environmentdriver.clients.ArtifactoryClient;
import org.jboss.pnc.environmentdriver.clients.IndyService;
import org.jboss.pnc.environmentdriver.enums.PodErrorStatuses;
import org.jboss.pnc.environmentdriver.exceptions.BadResourcesRequestException;
import org.jboss.pnc.environmentdriver.exceptions.DriverException;
import org.jboss.pnc.environmentdriver.exceptions.FailedResponseException;
import org.jboss.pnc.environmentdriver.exceptions.InvalidToolsException;
import org.jboss.pnc.environmentdriver.exceptions.QuotaExceededException;
import org.jboss.pnc.environmentdriver.exceptions.StoppingException;
import org.jboss.pnc.environmentdriver.exceptions.TemporarilyUnableToStartException;
import org.jboss.pnc.environmentdriver.exceptions.UnableToRequestResourcesException;
import org.jboss.pnc.environmentdriver.exceptions.UnableToStartException;
import org.jboss.pnc.environmentdriver.model.RTCreateTokenRequest;
import org.jboss.pnc.environmentdriver.model.RTRevokeTokenRequest;
import org.jboss.pnc.environmentdriver.model.RTToken;
import org.jboss.pnc.environmentdriver.pncclientauth.PNCClientAuth;
import org.jboss.pnc.environmentdriver.runtime.ApplicationLifecycle;
import org.jboss.pnc.environmentdriver.tools.EnvironmentTools;
import org.jboss.pnc.environmentdriver.tools.ToolsResolver;
import org.jboss.pnc.pncmetrics.GaugeMetric;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;

import io.fabric8.kubernetes.api.model.Container;
import io.fabric8.kubernetes.api.model.ContainerStatus;
import io.fabric8.kubernetes.api.model.HasMetadata;
import io.fabric8.kubernetes.api.model.Pod;
import io.fabric8.kubernetes.api.model.PodList;
import io.fabric8.kubernetes.api.model.PodSpec;
import io.fabric8.kubernetes.api.model.Quantity;
import io.fabric8.kubernetes.api.model.Service;
import io.fabric8.kubernetes.api.model.ServiceList;
import io.fabric8.kubernetes.api.model.ServicePort;
import io.fabric8.kubernetes.api.model.VolumeMount;
import io.fabric8.kubernetes.client.KubernetesClientException;
import io.fabric8.openshift.api.model.Route;
import io.fabric8.openshift.client.OpenShiftClient;
import io.opentelemetry.instrumentation.annotations.SpanAttribute;
import io.opentelemetry.instrumentation.annotations.WithSpan;
import net.jodah.failsafe.Failsafe;
import net.jodah.failsafe.RetryPolicy;

/**
 * @author <a href="mailto:matejonnet@gmail.com">Matej Lazar</a>
 */
@RequestScoped
public class Driver {

    private static final Logger logger = LoggerFactory.getLogger(Driver.class);

    public static final String ARCHIVAL_SERVICE_BUILD_CONFIG_ID = "BUILD_CONFIG_ID";

    public static final String ERROR_MESSAGE_INTRO = "\n\nAn error occurred while trying to create a build environment where to run the build. ";
    public static final String ERROR_MESSAGE_REGISTRY = "The builder pod failed to download the builder image "
            + "(this could be due to issues with the builder images registry, or a misconfiguration of the builder image name).";
    public static final String ERROR_MESSAGE_INVALID_IMAGE_NAME = "The builder pod failed to download the builder image "
            + "(the builder image has an invalid name).";
    public static final String ERROR_MESSAGE_INITIALIZATION = "The builder pod failed to start "
            + "(this could be due to misconfigured or bogus init scripts, or other unknown reasons).";
    public static final String ERROR_MESSAGE_TIMEOUT = " The maximum timeout has been reached. This could be due to an exhausted capacity of the underlying infrastructure "
            + "(there is no space available to create the new build environment).";
    public static final String ERROR_MESSAGE_TEMPLATE_PARSE = " The builder pod failed to start because an error occured while parsing either the pod or the service template.";
    public static final String ERROR_MESSAGE_EXCEEDED_QUOTA = " The maximum quota available for the build environments has been exceeded.";
    public static final String BUILD_CONTAINER_NAME = "pnc-build-agent-container";

    /** init container that copies the requested tools from the store into the tools mount */
    public static final String SETUP_TOOLS_CONTAINER_NAME = "setup-tools";
    /** where setup-tools puts the tools for the build container */
    public static final String TOOLS_MOUNT_PATH = "/mnt/tools";

    @Inject
    @UserLogger
    Logger userLogger;

    @Inject
    ManagedExecutor executor;

    @Inject
    ObjectMapper jsonMapper;

    @Inject
    Configuration configuration;

    @Inject
    ActiveMonitors activeMonitors;

    @Inject
    OpenShiftClient openShiftClient;

    @Inject
    java.net.http.HttpClient httpClient;

    @Inject
    ApplicationLifecycle lifecycle;

    @Inject
    PNCClientAuth pncClientAuth;

    @Inject
    BifrostLogUploader bifrostLogUploader;

    @Inject
    ToolsResolver toolsResolver;

    @RestClient
    IndyService indyService;

    @Inject
    @Yaml
    ObjectMapper yamlMapper;

    @RestClient
    ArtifactoryClient artifactoryClient;

    private Optional<GaugeMetric> gaugeMetric = Optional.empty(); // TODO

    /**
     * Calls the Openshift API to create required resources. Method does not wait for the resources to become available,
     * when the resources are available the callback to the invoker is executed. If the resource creation requests fail,
     * the CompletionStage is completed exceptionally. To keep the required state minimal, the retries should be handled
     * externally.
     *
     * @return CompletionStage which is completed when all required requests to the Openshift complete.
     */
    @WithSpan()
    public CompletionStage<EnvironmentCreateResponse> create(
            @SpanAttribute(value = "environmentCreateRequest") EnvironmentCreateRequest environmentCreateRequest) {
        if (lifecycle.isShuttingDown()) {
            throw new StoppingException();
        }

        Map<String, String> environmentAttributes = Objects
                .requireNonNullElse(environmentCreateRequest.getEnvironmentAttributes(), Map.of());
        EnvironmentTools environmentTools;
        try {
            environmentTools = toolsResolver.resolve(environmentAttributes);
        } catch (InvalidToolsException | DriverException e) {
            userLogger.error(ERROR_MESSAGE_INTRO + LogSanitizer.clean(e.getMessage()));
            return CompletableFuture.failedFuture(e);
        }

        Map<String, String> toolsTemplateProperties = environmentTools.podTemplateProperties();
        if (environmentTools.fromStore()) {
            userLogger.info("{}", environmentTools.summary());
        }

        String accessToken = "";
        if (configuration.isArtifactorySupportEnabled()) {
            RTCreateTokenRequest scope;
            try {
                scope = createTokenRequest(
                        environmentCreateRequest.getRepositoryBuildContentId(),
                        configuration.getArtifactoryTokenExpiry(),
                        configuration.getArtifactoryUseReferenceToken(),
                        environmentCreateRequest.getRepositoryDeployUrl());
            } catch (DriverException e) {
                return CompletableFuture.failedFuture(e);
            }

            try {
                RTToken scopedToken = artifactoryClient
                        .createScopedToken(scope, "Bearer " + configuration.getArtifactoryAccessToken());
                accessToken = configuration.getArtifactoryUseReferenceToken() ? scopedToken.referenceToken()
                        : scopedToken.accessToken();
            } catch (Exception e) {
                return CompletableFuture.failedFuture(new DriverException("Cannot get token from Artifactory.", e));
            }

        } else if (configuration.isDisableIndyTokenFetch()) {
            logger.info("Indy token fetch disabled");
        } else {
            IndyTokenResponseDTO tokenResponseDTO = indyService.getAuthToken(
                    new IndyTokenRequestDTO(environmentCreateRequest.getRepositoryBuildContentId()),
                    pncClientAuth.getHttpAuthorizationHeaderValue());
            accessToken = tokenResponseDTO.getToken();
        }

        String environmentId = environmentCreateRequest.getEnvironmentLabel() + "-" + Random.randString(6);

        String podName = getPodName(environmentId);
        String serviceName = getServiceName(environmentId);

        Map<String, String> podTemplateProperties = new HashMap<>();

        boolean proxyActive = configuration.getProxyServer().isPresent() && configuration.getProxyPort().isPresent();

        podTemplateProperties.put("image", environmentCreateRequest.getImageId());
        podTemplateProperties.put("firewallAllowedDestinations", configuration.getFirewallAllowedDestinations());
        podTemplateProperties
                .put("allowedHttpOutgoingDestinations", configuration.getAllowedHttpOutgoingDestinations().orElse(""));
        podTemplateProperties.put("isHttpActive", Boolean.toString(proxyActive).toLowerCase());
        podTemplateProperties.put("proxyServer", configuration.getProxyServer().orElse(""));
        podTemplateProperties.put("proxyPort", configuration.getProxyPort().orElse(""));
        podTemplateProperties.put("nonProxyHosts", configuration.getNonProxyHosts().orElse(""));

        String dependencyUrl = environmentCreateRequest.getRepositoryDependencyUrl();
        String deployUrl = environmentCreateRequest.getRepositoryDeployUrl();
        if (configuration.isArtifactorySupportEnabled()) {
            if (dependencyUrl == null && configuration.getArtifactoryDefaultDependencyRepo().isPresent()) {
                dependencyUrl = configuration.getArtifactoryManagerUrl()
                        .resolve("/artifactory/" + configuration.getArtifactoryDefaultDependencyRepo().get() + "/")
                        .toString();
            }

            if (deployUrl == null && configuration.getArtifactoryDefaultDeployRepo().isPresent()) {
                deployUrl = configuration.getArtifactoryManagerUrl()
                        .resolve("/artifactory/" + configuration.getArtifactoryDefaultDeployRepo().get() + "/")
                        .toString();
            }
        }

        podTemplateProperties.put("AProxDependencyUrl", dependencyUrl);
        podTemplateProperties.put("AProxDeployUrl", deployUrl);

        podTemplateProperties.put("artifactoryDependencyUrl", dependencyUrl);
        podTemplateProperties.put("artifactoryDeployUrl", deployUrl);

        podTemplateProperties.put("containerPort", configuration.getBuildAgentContainerPort());
        podTemplateProperties.put("buildContentId", environmentCreateRequest.getRepositoryBuildContentId());
        // TODO: use another style of token for the accessToken with Indy
        podTemplateProperties.put("accessToken", accessToken);

        podTemplateProperties.put("workingDirectory", configuration.getWorkingDirectory());
        if (environmentCreateRequest.isSidecarArchiveEnabled()) {
            podTemplateProperties.put(ARCHIVAL_SERVICE_BUILD_CONFIG_ID, environmentCreateRequest.getBuildConfigId());
        } else {
            podTemplateProperties.put(ARCHIVAL_SERVICE_BUILD_CONFIG_ID, "");
        }

        podTemplateProperties.putAll(toolsTemplateProperties);

        try {
            podTemplateProperties.putAll(mdcToMap());
        } catch (DriverException e) {
            return CompletableFuture.failedFuture(e);
        }

        podTemplateProperties.put(
                "resourcesMemory",
                builderPodMemory(configuration.getBuilderPodMemory(), environmentCreateRequest.getPodMemoryOverride()));

        String buildAgentContextPath = getBuildAgentContextPath(environmentId);
        podTemplateProperties.put("environment-label", environmentCreateRequest.getEnvironmentLabel());
        podTemplateProperties.put("pod-name", podName);
        podTemplateProperties.put("service-name", serviceName);
        podTemplateProperties.put("buildAgentContextPath", buildAgentContextPath);

        String sshPassword;
        if (environmentCreateRequest.isAllowSshDebug()) {
            sshPassword = RandomStringUtils.randomAlphanumeric(10);
            podTemplateProperties.put("workerUserPassword", sshPassword);
        } else {
            sshPassword = "";
        }

        String podDefinition = configuration.getPodDefinition();

        CompletableFuture<Pod> podRequested = CompletableFuture.supplyAsync(() -> {
            Pod podCreationModel = createModelNode(podDefinition, podTemplateProperties, Pod.class);
            processPod(
                    podCreationModel,
                    environmentCreateRequest.isSidecarEnabled(),
                    environmentCreateRequest.isSidecarArchiveEnabled(),
                    environmentTools.fromStore());
            return openShiftClient.pods().create(podCreationModel);
        }, executor);

        CompletableFuture<Service> serviceRequested = CompletableFuture.supplyAsync(() -> {
            Service serviceCreationModel = createModelNode(
                    configuration.getServiceDefinition(),
                    podTemplateProperties,
                    Service.class);
            return openShiftClient.services().create(serviceCreationModel);
        }, executor);

        // Handle the exceptions thrown by requests (e.g. KubernetesClientException for exceeded quota)
        CompletableFuture<Void> requestFailure = new CompletableFuture<>();
        podRequested.exceptionally(ex -> {
            requestFailure.completeExceptionally(ex);
            return null;
        });
        serviceRequested.exceptionally(ex -> {
            requestFailure.completeExceptionally(ex);
            return null;
        });

        // Do not wait for both podRequested and serviceRequested completion, one exception
        // of them is enough to stop waiting for the other
        CompletableFuture<Void> podAndServiceRequested = CompletableFuture.allOf(podRequested, serviceRequested);
        Map<String, String> mdc = MDCUtils.getHeadersFromMDC();
        return CompletableFuture.anyOf(requestFailure, podAndServiceRequested).thenApplyAsync((nul) -> {
            startMonitor(
                    serviceName,
                    buildAgentContextPath,
                    podName,
                    environmentCreateRequest.getCompletionCallback(),
                    sshPassword,
                    environmentTools.resultTools(),
                    mdc);
            return new EnvironmentCreateResponse(environmentId, getCancelRequest(environmentId));
        }, executor).exceptionally(throwable -> {

            // Best-effort clean up of any resource that was successfully created before the
            // other request failed. Without this, a pod (or service) created while its
            // counterpart failed would be orphaned: create() completes exceptionally, so the
            // caller never receives the environmentId and cannot target it with destroy().
            cleanupPartialResources(podName, serviceName, podRequested, serviceRequested);

            Throwable rootCause = getRootCause(throwable);
            logger.error("Exception thrown with message: {}", throwable, rootCause);

            gaugeMetric.ifPresent(g -> g.incrementMetric(METRICS_POD_STARTED_FAILED_KEY));

            if (rootCause instanceof MismatchedInputException) {
                userLogger.error(ERROR_MESSAGE_INTRO + ERROR_MESSAGE_TEMPLATE_PARSE);
                throw new BadResourcesRequestException(ERROR_MESSAGE_INTRO + ERROR_MESSAGE_TEMPLATE_PARSE, rootCause);

            } else if (rootCause instanceof KubernetesClientException
                    && rootCause.getMessage().contains("exceeded quota")) {

                userLogger.error(ERROR_MESSAGE_INTRO + ERROR_MESSAGE_EXCEEDED_QUOTA);
                throw new QuotaExceededException(ERROR_MESSAGE_INTRO + ERROR_MESSAGE_EXCEEDED_QUOTA, rootCause);

            }
            userLogger.error(rootCause != null ? rootCause.getMessage() : throwable.getMessage());
            throw new UnableToRequestResourcesException(
                    rootCause != null ? rootCause.getMessage() : throwable.getMessage());
        });
    }

    /**
     * Best-effort deletion of resources that were created while the sibling creation request failed.
     *
     * The delete is chained onto each creation future via {@code thenAcceptAsync}, so it only runs once
     * the resource has actually been created (the action is skipped when the future completed
     * exceptionally). Chaining also closes the race where a slow-completing request would create its
     * resource after the failure path had already run: the delete waits for that future to settle first.
     */
    private void cleanupPartialResources(
            String podName,
            String serviceName,
            CompletableFuture<Pod> podRequested,
            CompletableFuture<Service> serviceRequested) {
        podRequested.thenAcceptAsync(pod -> {
            if (pod != null) {
                try {
                    openShiftClient.pods().delete(pod);
                    logger.info("Cleaned up orphaned pod {} after failed environment creation.", podName);
                } catch (Exception e) {
                    logger.warn("Failed to clean up orphaned pod {} after failed environment creation.", podName, e);
                }
            }
        }, executor);
        serviceRequested.thenAcceptAsync(service -> {
            if (service != null) {
                try {
                    openShiftClient.services().delete(service);
                    logger.info("Cleaned up orphaned service {} after failed environment creation.", serviceName);
                } catch (Exception e) {
                    logger.warn(
                            "Failed to clean up orphaned service {} after failed environment creation.",
                            serviceName,
                            e);
                }
            }
        }, executor);
    }

    private RTCreateTokenRequest createTokenRequest(
            String buildId,
            Duration artifactoryTokenExpiry,
            boolean useReferenceToken,
            String repositoryDeployUrl) throws DriverException {
        List<String> scopes = new ArrayList<>();
        if (configuration.getArtifactoryFixedScopeEnabled()) {
            scopes.addAll(configuration.getArtifactoryFixedTokenScopes());
        }
        if (configuration.getArtifactoryUseDynamicDeployScope()) {

            boolean isTemp = repositoryDeployUrl.contains("temp-" + buildId);
            // Adds a artifact:<<project>>-???-<<buildContentId>>:r,w,d write scope.
            scopes.add(createBuildDeployScope(buildId, configuration.getArtifactoryProject(), isTemp));
        }
        if (scopes.isEmpty()) {
            throw new DriverException("Environment driver misconfigured. RT Token scope is empty.");
        }
        String scope = String.join(" ", scopes);

        return RTCreateTokenRequest.builder()
                .expiresIn((int) artifactoryTokenExpiry.toSeconds())
                .username(buildId)
                .forceRevocable(true) //has to be revocable
                .useReferenceToken(useReferenceToken)
                .scope(scope)
                .build();
    }

    /**
     * Adds a artifact:<<project>>-???-<<buildContentId>>:r,w,d write scope.
     * The ??? allows npm,mvn,gen,rpm... package names. Additionally, this method handles temporary build repos.
     *
     * @param buildId buildContentId
     * @param project Artifactory project
     * @param isTemp whether the build repo is a temporary build
     * @see <a href=
     *      "https://docs.jfrog.com/administration/reference/create-scoped-token#resource-permission-scopes">Scoped
     *      Tokens</a>
     * @return build repo write permission in scoped token format
     */
    private String createBuildDeployScope(String buildId, String project, boolean isTemp) {
        StringBuilder builder = new StringBuilder("artifact:");
        // Project
        builder.append(project);
        // package names
        builder.append("-*-");
        // temp builds have prefix
        if (isTemp) {
            builder.append("temp-");
        }
        // Build content id
        builder.append(buildId);
        // permissions
        builder.append(":r,w,d");

        return builder.toString();
    }

    static void processPod(Pod pod, boolean sidecarEnabled, boolean sidecarArchiveEnabled, boolean toolsFromStore) {
        if (!sidecarEnabled) {
            List<Container> containers = pod.getSpec().getContainers();
            Optional<Container> sidecarContainer = containers.stream()
                    .filter(c -> "sidecar".equals(c.getName()))
                    .findFirst();
            if (!sidecarContainer.isEmpty()) {
                containers.remove(sidecarContainer.get());
            }
        }
        if (!sidecarArchiveEnabled) {
            List<Container> initContainers = pod.getSpec().getInitContainers();
            Optional<Container> sidecarInitContainer = initContainers.stream()
                    .filter(c -> "sidecar-init".equals(c.getName()))
                    .findFirst();
            sidecarInitContainer.ifPresent(initContainers::remove);
        }

        Optional<Container> setupTools = findSetupTools(pod.getSpec());
        if (toolsFromStore && setupTools.isEmpty()) {
            throw new IllegalStateException(
                    "The pod template has no " + SETUP_TOOLS_CONTAINER_NAME + " init container for the store tools.");
        }
        if (!toolsFromStore) {
            setupTools.ifPresent(c -> removeSetupTools(pod.getSpec(), c));
        }
    }

    /** Removes setup-tools, the tools mounts and the volumes no other container mounts. */
    private static void removeSetupTools(PodSpec spec, Container setupTools) {
        spec.getInitContainers().remove(setupTools);

        List<Container> containers = new ArrayList<>(spec.getInitContainers());
        containers.addAll(spec.getContainers());
        containers.forEach(c -> c.getVolumeMounts().removeIf(m -> TOOLS_MOUNT_PATH.equals(m.getMountPath())));

        Set<String> setupToolsVolumes = setupTools.getVolumeMounts()
                .stream()
                .map(VolumeMount::getName)
                .collect(Collectors.toSet());
        Set<String> stillMounted = containers.stream()
                .flatMap(c -> c.getVolumeMounts().stream())
                .map(VolumeMount::getName)
                .collect(Collectors.toSet());
        spec.getVolumes().removeIf(v -> setupToolsVolumes.contains(v.getName()) && !stillMounted.contains(v.getName()));
    }

    private static Optional<Container> findSetupTools(PodSpec spec) {
        return spec.getInitContainers()
                .stream()
                .filter(c -> SETUP_TOOLS_CONTAINER_NAME.equals(c.getName()))
                .findFirst();
    }

    private Request getCancelRequest(String environmentId) {
        return Request.builder()
                .method(Request.Method.PUT)
                .uri(
                        URI.create(
                                Strings.stripEndingSlash(configuration.getThisServiceBaseUrl()) + "/cancel/"
                                        + environmentId))
                .headers(getHeaders())
                .build();
    }

    @WithSpan()
    public CompletionStage<EnvironmentCompleteResponse> enableDebug(
            @SpanAttribute(value = "environmentId") String environmentId) {
        Map<String, String> serviceTemplateProperties = new HashMap<>();
        serviceTemplateProperties.put("pod-name", getPodName(environmentId));
        serviceTemplateProperties.put("ssh-service-name", getSshServiceName(environmentId));

        Map<String, String> routeTemplateProperties = new HashMap<>();
        routeTemplateProperties.put("route-name", getRouteName(environmentId));
        routeTemplateProperties.put("route-path", getBuildAgentContextPath(environmentId));
        routeTemplateProperties.put("service-name", getServiceName(environmentId));
        routeTemplateProperties.put("build-agent-host", configuration.getBuildAgentHost());

        // Enable ssh forwarding and complete with the port to which ssh is forwarded
        return CompletableFuture.supplyAsync(() -> {
            Service serviceCreationModel = createModelNode(
                    configuration.getSshServiceDefinition(),
                    serviceTemplateProperties,
                    Service.class);
            Service sshService = openShiftClient.services().create(serviceCreationModel);
            return sshService.getSpec()
                    .getPorts()
                    .stream()
                    .filter(m -> m.getName().equals(configuration.getSshServicePortName()))
                    .findAny()
                    .orElseThrow(() -> new RuntimeException("No ssh service in response! Service data: " + sshService))
                    .getNodePort();
        }, executor).thenApplyAsync(sshPort -> {
            Route routeCreationModel = createModelNode(
                    configuration.getRouteDefinition(),
                    routeTemplateProperties,
                    Route.class);
            Route route = openShiftClient.routes().create(routeCreationModel);
            String sshHost = route.getSpec().getHost();
            return new InetSocketAddress(sshHost, sshPort);
        }, executor)
                .thenComposeAsync(this::pingSsh)
                .thenApplyAsync(

                        socketAddr -> new EnvironmentCompleteResponse(socketAddr.getHostName(), socketAddr.getPort()));
    }

    private CompletableFuture<InetSocketAddress> pingSsh(InetSocketAddress inetSocketAddress) {
        RetryPolicy<InetSocketAddress> retryPolicy = new RetryPolicy<InetSocketAddress>()
                .withMaxDuration(Duration.ofSeconds(configuration.getSshPingRetryDuration()))
                .withMaxRetries(Integer.MAX_VALUE) // retry until maxDuration is reached
                .withBackoff(
                        configuration.getSshPingRetryDelayMsec(),
                        configuration.getSshPingRetryMaxDelayMsec(),
                        ChronoUnit.MILLIS) // don't wait too long, the response is waiting
                .onSuccess(ctx -> logger.info("SSH ping success."))
                .onRetry(
                        ctx -> logger.warn(
                                "Ssh ping retry attempt: #{}, last error: [{}]",
                                ctx.getAttemptCount(),
                                ctx.getLastFailure()))
                .onFailure(ctx -> logger.error("Unable to ping ssh service: {}.", ctx.getFailure().getMessage()))
                .onAbort(e -> logger.warn("SSH ping ping aborted: {}.", e.getFailure().getMessage()));
        return Failsafe.with(retryPolicy).with(executor).getAsync(() -> {
            try (Socket socket = new Socket()) {
                socket.connect(inetSocketAddress, configuration.getHttpClientConnectTimeout() * 1000);
                logger.info("Ssh-ping success.");
            } catch (IOException e) {
                logger.warn("Failed to clean-up after ssh-ping.");
            }
            return inetSocketAddress;
        });
    }

    /**
     * Method will try its best to destroy the environment. Fire and forget operation.
     */
    @WithSpan()
    public void destroy(@SpanAttribute(value = "environmentId") String environmentId) {
        String podName = getPodName(environmentId);
        String serviceName = getServiceName(environmentId);
        activeMonitors.cancel(podName);

        // delete service
        RetryPolicy<String> serviceRetryPolicy = getDestroyRetryPolicy(serviceName);
        Failsafe.with(serviceRetryPolicy).with(executor).runAsync(() -> {
            Service service = openShiftClient.services().withName(serviceName).get();
            if (service != null) {
                openShiftClient.services().delete(service);
                logger.info("Service {} deleted.", serviceName);
            } else {
                logger.warn("Service {} does not exists.", serviceName);
            }
        });
        // delete pod
        RetryPolicy<String> podRetryPolicy = getDestroyRetryPolicy(podName);
        Failsafe.with(podRetryPolicy).with(executor).runAsync(() -> {
            Pod pod = openShiftClient.pods().withName(podName).get();
            if (pod != null) {
                openShiftClient.pods().delete(pod);
                tryRevokeArtifactoryToken(pod);
                logger.info("Pod {} deleted.", podName);
            } else {
                logger.warn("Pod {} does not exists.", podName);
            }
        });
    }

    private void tryRevokeArtifactoryToken(Pod pod) {
        if (configuration.isArtifactorySupportEnabled()) {
            pod.getSpec()
                    .getContainers()
                    .stream()
                    .filter(container -> container.getName().equals(BUILD_CONTAINER_NAME))
                    .findFirst()
                    .ifPresent(c -> {
                        findAccessTokenAndRevoke(c);
                        logger.info("Pod {} Build Token revoked.", pod);
                    });
        }
    }

    private void findAccessTokenAndRevoke(Container c) {
        c.getEnv()
                .stream()
                .filter(env -> env.getName().equals("accessToken"))
                .findFirst()
                .ifPresent(env -> {
                    try {
                        artifactoryClient.revokeToken(
                                new RTRevokeTokenRequest(env.getValue()),
                                "Bearer " +
                                        configuration.getArtifactoryAccessToken());
                    } catch (Exception e) {
                        logger.warn("Failed to revoke Artifactory Build Token.", e);
                    }
                });
    }

    private RetryPolicy<String> getDestroyRetryPolicy(String resourceName) {
        return new RetryPolicy<String>().withMaxDuration(Duration.ofSeconds(configuration.getDestroyRetryDuration()))
                .withMaxRetries(Integer.MAX_VALUE) // retry until maxDuration is reached
                .withBackoff(
                        configuration.getDestroyRetryDelayMsec(),
                        configuration.getDestroyRetryMaxDelayMsec(),
                        ChronoUnit.MILLIS)
                .onSuccess(ctx -> logger.info("Destroy {} success.", resourceName))
                .onRetry(
                        ctx -> logger.warn(
                                "Destroy {} retry attempt #{}, last error: [{}].",
                                resourceName,
                                ctx.getAttemptCount(),
                                ctx.getLastFailure().getMessage()))
                .onFailure(
                        ctx -> logger.error("Unable to destroy {}: {}.", resourceName, ctx.getFailure().getMessage()))
                .onAbort(e -> logger.warn("Destroy {} aborted: {}.", resourceName, e.getFailure().getMessage()));
    }

    /**
     * Method will try its best to destroy all the environments created from given environmentName. Fire and forget
     * operation.
     */
    @WithSpan()
    public void destroyAll(@SpanAttribute(value = "environmentLabel") String environmentLabel) {
        // delete service
        RetryPolicy<String> servicesRetryPolicy = getDestroyRetryPolicy("services-of-" + environmentLabel);
        Failsafe.with(servicesRetryPolicy).with(executor).runAsync(() -> {
            ServiceList serviceList = openShiftClient.services().withLabel("environment", environmentLabel).list();
            if (serviceList != null) {
                openShiftClient.services().delete(serviceList.getItems());
                logger.info("Services {} deleted.", getItemNames(serviceList.getItems()));
            } else {
                logger.warn("No services found by label {}.", environmentLabel);
            }
        });
        // delete pod
        RetryPolicy<String> podsRetryPolicy = getDestroyRetryPolicy("pods-of-" + environmentLabel);
        Failsafe.with(podsRetryPolicy).with(executor).runAsync(() -> {
            PodList podList = openShiftClient.pods().withLabel("environment", environmentLabel).list();
            if (podList != null) {
                openShiftClient.pods().delete(podList.getItems());
                logger.info("Pods {} deleted.", getItemNames(podList.getItems()));
                podList.getItems().forEach(this::tryRevokeArtifactoryToken);
            } else {
                logger.warn("No pods found by label {}.", environmentLabel);
            }
        });
    }

    private void startMonitor(
            String serviceName,
            String buildAgentContextPath,
            String podName,
            Request completionCallback,
            String sshPassword,
            List<BuilderTool> tools,
            Map<String, String> mdc) {
        lifecycle.addActiveOperation();
        CompletableFuture<URI> serviceRunning = isServiceRunning(serviceName);
        activeMonitors.add(podName, serviceRunning);

        CompletableFuture<Void> podRunning = isPodRunning(podName);
        activeMonitors.add(podName, podRunning);

        // Do not wait for both podRunning and serviceRunning completion, one exception
        // of them is enough to stop
        // waiting for the other
        CompletableFuture<Void> failure = new CompletableFuture<>();
        podRunning.exceptionally(ex -> {
            failure.completeExceptionally(ex);
            return null;
        });
        serviceRunning.exceptionally(ex -> {
            failure.completeExceptionally(ex);
            return null;
        });

        CompletableFuture.anyOf(failure, CompletableFuture.allOf(podRunning, serviceRunning))
                .thenComposeAsync((nul) -> {
                    URI serviceBaseUri = serviceRunning.join(); // future already completed (allOff)
                    String serviceUriWithContext = serviceBaseUri + buildAgentContextPath;
                    CompletableFuture<HttpResponse<String>> pingFuture = pingBuildAgent(serviceUriWithContext);
                    activeMonitors.add(podName, pingFuture);
                    return pingFuture.thenApply((ignoreResponse) -> URI.create(serviceUriWithContext));
                })
                .handleAsync((serviceUriWithContext, throwable) -> {
                    logger.info("Completing monitor for pod: {}", podName);
                    activeMonitors.remove(podName);
                    CompletableFuture<HttpResponse<String>> callback;
                    if (throwable != null) {
                        logger.info("Received throwable: {}", throwable);
                        if (throwable instanceof CancellationException
                                || throwable.getCause() instanceof CancellationException) {

                            callback = callback(completionCallback, EnvironmentCreateResult.cancelled(), mdc);

                        } else if (throwable instanceof TemporarilyUnableToStartException
                                || throwable.getCause() instanceof TemporarilyUnableToStartException) {

                            callback = callback(
                                    completionCallback,
                                    EnvironmentCreateResult.systemError(throwable),
                                    mdc);
                            gaugeMetric.ifPresent(g -> g.incrementMetric(METRICS_POD_STARTED_FAILED_KEY));

                        } else {

                            callback = callback(completionCallback, EnvironmentCreateResult.failed(throwable), mdc);
                            gaugeMetric.ifPresent(g -> g.incrementMetric(METRICS_POD_STARTED_FAILED_KEY));
                        }
                    } else {
                        EnvironmentCreateResult environmentCreateResult = EnvironmentCreateResult.builder()
                                .status(ResultStatus.SUCCESS)
                                .environmentBaseUri(serviceUriWithContext)
                                .workingDirectory(configuration.getWorkingDirectory())
                                .sshPassword(sshPassword)
                                .tools(tools)
                                .build();
                        callback = callback(completionCallback, environmentCreateResult, mdc);
                        gaugeMetric.ifPresent(g -> g.incrementMetric(METRICS_POD_STARTED_SUCCESS_KEY));
                    }
                    callback.handle((r, t) -> {
                        if (t != null) {
                            logger.error("Unable to send completion callback.", t);
                        }
                        lifecycle.removeActiveOperation();
                        return null;
                    });
                    return null;
                });
    }

    /**
     * Tries to convert the Quantity value into the same units
     *
     * If the value unit is blank, return the value itself
     *
     * If the value unit is Gi / Mi, return the value in Gi unit
     *
     * If the value unit is m, return the original value / 1024
     *
     * @param quantity quantity to convert
     * @return converted unit
     * @throws RuntimeException if it does not know how to convert the unit
     */
    private static double convertQuantity(Quantity quantity) {
        String unit = quantity.getFormat();
        double value = Double.parseDouble(quantity.getAmount());

        return switch (unit) {
            case "", "Gi" -> value;
            case "Mi", "m" -> value / 1024;
            default -> throw new RuntimeException("Don't know how to convert the unit " + quantity);
        };
    }

    private String getPodRequestedVsAvailableResourcesInfo(String podName) {

        String msg = "\n";
        try {
            double memoryUsedByPod = calculateResourceUsedByPod(podName, "memory");
            double cpuUsedByPod = calculateResourceUsedByPod(podName, "cpu");

            msg += String
                    .format("Pod %s requested resources: %.2fGB %.1fcpu; ", podName, memoryUsedByPod, cpuUsedByPod);
        } catch (KubernetesClientException kEx) {
            logger.warn("Cannot calculate Pod {} requested resources", podName, kEx);
        } catch (RuntimeException rEx) {
            logger.warn("Cannot convert Pod {} requested resources", podName, rEx);
        }

        try {
            double availableMemory = calculateAvailableResource("memory");
            double availableCpu = calculateAvailableResource("cpu");

            msg += String.format("Available resources: %.2fGB %.1fcpu", availableMemory, availableCpu);
        } catch (KubernetesClientException kEx) {
            logger.warn("Cannot calculate available resources in the namespace of Pod {}", podName, kEx);
        } catch (RuntimeException rEx) {
            logger.warn("Cannot convert available resources in the namespace of Pod {}", podName, rEx);
        } catch (Exception ex) {
            logger.warn("Error while getting available resources in the namespace of Pod {}", podName, ex);
        }

        return msg;
    }

    private double calculateResourceUsedByPod(String podName, String resourceType) {
        return openShiftClient.top()
                .pods()
                .metrics(openShiftClient.pods().withName(podName).get().getMetadata().getNamespace(), podName)
                .getContainers()
                .stream()
                .mapToDouble(containerMetrics -> convertQuantity(containerMetrics.getUsage().get(resourceType)))
                .sum();
    }

    private double calculateAvailableResource(String resourceType) {
        String identifier = "limits." + resourceType;
        return openShiftClient.resourceQuotas()
                .list()
                .getItems()
                .stream()
                .findFirst() // Only consider the first quota, we generally only use one!
                .map(
                        resourceQuota -> convertQuantity(resourceQuota.getStatus().getHard().get(identifier))
                                - convertQuantity(resourceQuota.getStatus().getUsed().get(identifier)))
                .orElse(0.0);
    }

    /**
     * Check if pod is in running state. If pod is in one of the failure statuses (as specified in POD_FAILED_STATUSES,
     * {@link CompletableFuture} is completed with {@link UnableToStartException}
     *
     * @return boolean: is pod running?
     */
    private CompletableFuture<Void> isPodRunning(String podName) {
        RetryPolicy<String> retryPolicy = new RetryPolicy<String>()
                .withMaxDuration(Duration.ofSeconds(configuration.getPodRunningWaitFor()))
                .withMaxRetries(Integer.MAX_VALUE) // retry until maxDuration is reached
                .withBackoff(
                        configuration.getPodRunningRetryDelayMsec(),
                        configuration.getPodRunningRetryMaxDelayMsec(),
                        ChronoUnit.MILLIS)
                .abortOn(UnableToStartException.class, TemporarilyUnableToStartException.class)
                .onSuccess(ctx -> userLogger.info("Pod {} is running.", podName))
                .onRetry(
                        // Received the DriverException
                        ctx -> userLogger.warn(
                                "Running pod {} check #{}; last checked status: [{}].",
                                podName,
                                ctx.getAttemptCount(),
                                ctx.getLastFailure() != null ? ctx.getLastFailure().getMessage() : ""))
                .onRetriesExceeded(ctx -> {
                    String errMsg = String.format(
                            "Unable to start pod %s. %s",
                            podName,
                            (ctx.getFailure() != null ? ctx.getFailure().getMessage() : ""));
                    errMsg += ERROR_MESSAGE_INTRO + ERROR_MESSAGE_TIMEOUT
                            + getPodRequestedVsAvailableResourcesInfo(podName);

                    userLogger.warn(errMsg);
                    throw new UnableToStartException(errMsg);
                })
                .onFailure(
                        ctx -> userLogger.error(
                                "Unable to start pod {}. {}",
                                podName,
                                (ctx.getFailure() != null ? ctx.getFailure().getMessage() : "")))
                .onAbort(
                        // Received the UnableToStartException
                        e -> logger.info(
                                "IsPodRunning for pod {} was aborted. {}",
                                podName,
                                (e.getFailure() != null ? e.getFailure().getMessage() : "")));

        return Failsafe.with(retryPolicy).with(executor).runAsync(() -> {
            Pod pod = openShiftClient.pods().withName(podName).get();
            String podStatus = pod.getStatus().getPhase();
            // Get all the termination or waiting reasons for the containers inside the Pod
            Set<String> containerStatuses = new HashSet<>();
            if (pod.getStatus().getInitContainerStatuses() != null) {
                for (ContainerStatus containerStatus : pod.getStatus().getInitContainerStatuses()) {
                    if (containerStatus.getState() != null) {
                        if (containerStatus.getState().getTerminated() != null) {
                            containerStatuses.add(containerStatus.getState().getTerminated().getReason());
                        }
                        if (containerStatus.getState().getWaiting() != null) {
                            containerStatuses.add(containerStatus.getState().getWaiting().getReason());
                        }
                    }
                }
            }
            if (pod.getStatus().getContainerStatuses() != null) {
                for (ContainerStatus containerStatus : pod.getStatus().getContainerStatuses()) {
                    if (containerStatus.getState() != null) {
                        if (containerStatus.getState().getTerminated() != null) {
                            containerStatuses.add(containerStatus.getState().getTerminated().getReason());
                        }
                        if (containerStatus.getState().getWaiting() != null) {
                            containerStatuses.add(containerStatus.getState().getWaiting().getReason());
                        }
                    }
                }
            }
            logger.info("Pod {} status: {} containersStatusesReasons: {}", podName, podStatus, containerStatuses);

            // If the pod final status OR any status of all the containers in the pod are among the failed statuses,
            // abort isPodRunning
            Optional<PodErrorStatuses> failedPodStatus = PodErrorStatuses.getIfPresent(podStatus);
            Optional<PodErrorStatuses> failedContainerStatus = PodErrorStatuses.getIfPresent(containerStatuses);

            if (failedPodStatus.isPresent() || failedContainerStatus.isPresent()) {
                // The status was among the failed statuses
                PodErrorStatuses detectedPodErrorStatus = failedPodStatus.orElseGet(failedContainerStatus::get);

                gaugeMetric.ifPresent(
                        g -> g.incrementMetric(
                                METRICS_POD_STARTED_FAILED_REASON_KEY + "." + detectedPodErrorStatus.getStatus()));

                if (!detectedPodErrorStatus.isRetryable()) {
                    throw new UnableToStartException(
                            "Pod failed with status: " + detectedPodErrorStatus.getStatus()
                                    + detectedPodErrorStatus.getCustomErrMsg());
                } else {
                    throw new TemporarilyUnableToStartException(
                            "Pod failed with status: " + detectedPodErrorStatus.getStatus()
                                    + detectedPodErrorStatus.getCustomErrMsg());
                }
            }

            boolean isRunning = "Running".equals(podStatus);
            if (!isRunning) {
                throw new DriverException("Pod " + podName + " is not running.");
            }
        });
    }

    private CompletableFuture<URI> isServiceRunning(String serviceName) {
        RetryPolicy<Object> retryPolicy = new RetryPolicy<>()
                .withMaxDuration(Duration.ofSeconds(configuration.getServiceRunningWaitFor()))
                .withMaxRetries(Integer.MAX_VALUE) // retry until maxDuration is reached
                .withBackoff(
                        configuration.getServiceRunningRetryDelayMsec(),
                        configuration.getServiceRunningRetryMaxDelayMsec(),
                        ChronoUnit.MILLIS)
                .onRetry(
                        ctx -> userLogger.warn(
                                "Is service running retry attempt: {}, last error: {}",
                                ctx.getAttemptCount(),
                                ctx.getLastFailure()));
        return Failsafe.with(retryPolicy).with(executor).getAsync(() -> {
            Service service = openShiftClient.services().withName(serviceName).get();
            String clusterIP = service.getSpec().getClusterIP();
            List<ServicePort> ports = service.getSpec().getPorts();
            if (ports == null || ports.isEmpty()) {
                throw new DriverException("Service " + serviceName + " has no mapped ports.");
            }
            Integer clusterPort = ports.get(0).getPort(); // get the first port, there should be one only
            if (clusterIP == null) {
                throw new DriverException("Service " + serviceName + " is not running.");
            } else {
                userLogger.info("Service {} is up with ip {}.", serviceName, clusterIP);
                return URI.create(configuration.getBuildAgentServiceScheme() + "://" + clusterIP + ":" + clusterPort);
            }
        });
    }

    private CompletableFuture<HttpResponse<String>> pingBuildAgent(String serviceUriWithContext) {
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(serviceUriWithContext + configuration.getBuildAgentPingPath()))
                .method(Request.Method.HEAD.name(), HttpRequest.BodyPublishers.noBody())
                .timeout(Duration.ofSeconds(configuration.getHttpClientRequestTimeout()));
        HttpRequest request = builder.build();
        RetryPolicy<HttpResponse<String>> retryPolicy = new RetryPolicy<HttpResponse<String>>()
                .withMaxDuration(Duration.ofSeconds(configuration.getBuildAgentRunningWaitFor()))
                .withMaxRetries(Integer.MAX_VALUE) // retry until maxDuration is reached
                .withBackoff(
                        configuration.getBuildAgentRunningRetryDelayMsec(),
                        configuration.getBuildAgentRunningRetryMaxDelayMsec(),
                        ChronoUnit.MILLIS)
                .onSuccess(
                        ctx -> logger.info("BuildAgent responded, response status: {}.", ctx.getResult().statusCode()))
                .onRetry(ctx -> {
                    String lastError;
                    if (ctx.getLastFailure() != null) {
                        lastError = ctx.getLastFailure().getMessage();
                    } else {
                        lastError = "";
                    }
                    Integer lastStatus;
                    if (ctx.getLastResult() != null) {
                        lastStatus = ctx.getLastResult().statusCode();
                    } else {
                        lastStatus = null;
                    }
                    logger.warn(
                            "BuildAgent ping retry attempt #{}, last error: [{}], last status: [{}].",
                            ctx.getAttemptCount(),
                            lastError,
                            lastStatus);
                })
                .onFailure(ctx -> logger.error("Unable to ping BuildAgent: {}.", ctx.getFailure().getMessage()))
                .onAbort(e -> logger.warn("BuildAgent ping aborted: {}.", e.getFailure().getMessage()));

        logger.info("About to ping BuildAgent {}.", request.uri());
        return Failsafe.with(retryPolicy)
                .with(executor)
                .getStageAsync(
                        () -> httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                                .thenApply(validateResponse()));
    }

    private CompletableFuture<HttpResponse<String>> callback(
            Request callback,
            EnvironmentCreateResult environmentCreateResult,
            Map<String, String> mdc) {

        String body;
        try {
            body = jsonMapper.writeValueAsString(environmentCreateResult);
        } catch (JsonProcessingException e) {
            logger.error("Cannot serialize callback object.", e);
            body = "";
        }

        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(callback.getUri())
                .method(callback.getMethod().name(), HttpRequest.BodyPublishers.ofString(body))
                .timeout(Duration.ofSeconds(configuration.getHttpClientRequestTimeout()));
        callback.getHeaders().forEach(h -> builder.header(h.getName(), h.getValue()));

        // Add the service account's access token.
        builder.header(jakarta.ws.rs.core.HttpHeaders.AUTHORIZATION, pncClientAuth.getHttpAuthorizationHeaderValue());
        HttpRequest request = builder.build();

        RetryPolicy<HttpResponse<String>> retryPolicy = new RetryPolicy<HttpResponse<String>>()
                .withMaxDuration(Duration.ofSeconds(configuration.getCallbackRetryDuration()))
                .withMaxRetries(Integer.MAX_VALUE) // retry until maxDuration is reached
                .withBackoff(
                        configuration.getCallbackRetryDelayMsec(),
                        configuration.getCallbackRetryMaxDelayMsec(),
                        ChronoUnit.MILLIS)
                .onSuccess(
                        ctx -> logger.info(
                                "Callback sent to: {}, response status: {}.",
                                callback.getUri(),
                                ctx.getResult().statusCode()))
                .onRetry(ctx -> {
                    String lastError;
                    if (ctx.getLastFailure() != null) {
                        lastError = ctx.getLastFailure().getMessage();
                    } else {
                        lastError = "";
                    }
                    Integer lastStatus;
                    if (ctx.getLastResult() != null) {
                        lastStatus = ctx.getLastResult().statusCode();
                    } else {
                        lastStatus = null;
                    }
                    logger.warn(
                            "Callback retry attempt #{}, last error: [{}], last status: [{}].",
                            ctx.getAttemptCount(),
                            lastError,
                            lastStatus);
                })
                .onFailure(ctx -> logger.error("Unable to send callback to: {}", callback.getUri()))
                .onAbort(e -> logger.warn("Callback aborted: {}.", e.getFailure().getMessage()));
        logger.info(
                "About to callback: {} {}. With headers: {}.",
                callback.getMethod(),
                callback.getUri(),
                callback.getHeaders());

        try {
            uploadResultToBifrost(environmentCreateResult, mdc);
        } catch (Exception e) {
            // I guess we're ok if we don't have those logs?
            logger.warn("Could not send log to Bifrost", e);
        }

        return Failsafe.with(retryPolicy)
                .with(executor)
                .getStageAsync(
                        () -> httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                                .thenApply(validateResponse()));
    }

    private String getPodName(String environmentId) {
        return "pnc-ba-pod-" + environmentId;
    }

    private String getRouteName(String environmentId) {
        return "pnc-ba-route-" + environmentId;
    }

    private String getBuildAgentContextPath(String environmentId) {
        return "/pnc-ba-" + environmentId;
    }

    private String getServiceName(String environmentId) {
        return "pnc-ba-service-" + environmentId;
    }

    private String getSshServiceName(String environmentId) {
        return "pnc-ba-ssh-" + environmentId;
    }

    private void putMdcToResultMap(Map<String, String> result, Map<String, String> mdcMap, MDCHeaderKeys mdcHeaderKeys)
            throws DriverException {
        if (mdcMap == null) {
            throw new DriverException("Missing MDC map.");
        }
        if (mdcMap.get(mdcHeaderKeys.getMdcKey()) != null) {
            result.put(mdcHeaderKeys.getMdcKey(), mdcMap.get(mdcHeaderKeys.getMdcKey()));
        } else {
            throw new DriverException("Missing MDC value " + mdcHeaderKeys.getMdcKey());
        }
    }

    private void putOtelMdcToResultMap(Map<String, String> result, Map<String, String> mdcMap) throws DriverException {
        if (mdcMap == null) {
            throw new DriverException("Missing MDC map.");
        }

        String trace = mdcMap.get(MDCKeys.TRACE_ID_KEY);
        String span = mdcMap.get(MDCKeys.SPAN_ID_KEY);
        String traceFlags = mdcMap.get(MDCKeys.TRACE_FLAGS_KEY);

        if (!Strings.isEmpty(trace)) {
            result.put(MDCKeys.TRACE_ID_KEY, trace);
        }
        if (!Strings.isEmpty(span)) {
            result.put(MDCKeys.SPAN_ID_KEY, span);
        }

        Map<String, String> traceparentHeader = OtelUtils.createTraceParentHeader(trace, span, traceFlags);
        String traceparent = traceparentHeader.get(MDCHeaderKeys.TRACEPARENT.getHeaderName());
        if (!Strings.isEmpty(traceparent)) {
            result.put(MDCHeaderKeys.TRACEPARENT.getMdcKey(), traceparent);
        }
    }

    private List<Request.Header> getHeaders() {
        List<Request.Header> headers = new ArrayList<>();
        headers.add(new Request.Header(HttpHeaders.CONTENT_TYPE_STRING, MediaType.APPLICATION_JSON));

        MDCUtils.getHeadersFromMDC()
                .forEach((headerName, headerValue) -> headers.add(new Request.Header(headerName, headerValue)));
        return headers;
    }

    private String builderPodMemory(int defaultBuilderPodMemory, String builderPodMemoryOverride) {
        double builderPodMemory = defaultBuilderPodMemory;
        if (!Strings.isEmpty(builderPodMemoryOverride)) {
            try {
                double parsedPodMemory = Double.parseDouble(builderPodMemoryOverride);
                if (parsedPodMemory > 0) {
                    builderPodMemory = parsedPodMemory;
                    logger.info("Using override for builder pod memory size: {}", builderPodMemoryOverride);
                }
            } catch (NumberFormatException ex) {
                throw new IllegalArgumentException("Failed to parse memory size '" + builderPodMemoryOverride, ex);
            }
        }
        return ((int) Math.ceil(builderPodMemory * 1024)) + "Mi";
    }

    private <T> T createModelNode(String resourceDefinition, Map<String, String> properties, Class<T> clazz) {
        String definition = StringSubstitutor.replace(resourceDefinition, properties, "%{", "}");

        if (logger.isTraceEnabled()) {
            logger.trace("Node definition: {}", secureLog(definition));
        }

        try {
            return yamlMapper.readValue(definition, clazz);
        } catch (JsonProcessingException e) {
            throw new RuntimeException(e);
        }
    }

    private static final Pattern SECURE_LOG_PATTERN = Pattern
            .compile("\"name\":\\s*\"accessToken\",\\s*\"value\":\\s*\"\\p{Print}+\"");

    static String secureLog(String message) {
        return SECURE_LOG_PATTERN.matcher(message)
                .replaceAll("\"name\": \"accessToken\",\n" + "            \"value\": \"***\"");
    }

    private Map<String, String> mdcToMap() throws DriverException {
        Map<String, String> result = new HashMap<>();
        Map<String, String> mdcMap = MDC.getCopyOfContextMap();
        putMdcToResultMap(result, mdcMap, MDCHeaderKeys.PROCESS_CONTEXT);
        putMdcToResultMap(result, mdcMap, MDCHeaderKeys.TMP);
        putMdcToResultMap(result, mdcMap, MDCHeaderKeys.EXP);
        putMdcToResultMap(result, mdcMap, MDCHeaderKeys.USER_ID);

        putOtelMdcToResultMap(result, mdcMap);
        return result;
    }

    private boolean isHttpSuccess(int responseCode) {
        return responseCode >= 200 && responseCode < 300;
    }

    private Function<HttpResponse<String>, HttpResponse<String>> validateResponse() {
        return response -> {
            if (isHttpSuccess(response.statusCode())) {
                return response;
            } else {
                throw new FailedResponseException("Response status code: " + response.statusCode());
            }
        };
    }

    private List<String> getItemNames(List<? extends HasMetadata> items) {
        return items.stream().map(s -> s.getMetadata().getName()).collect(Collectors.toList());
    }

    private static Throwable getRootCause(Throwable throwable) {
        final List<Throwable> list = new ArrayList<>();
        while (throwable != null && !list.contains(throwable)) {
            list.add(throwable);
            throwable = throwable.getCause();
        }
        return list.isEmpty() ? null : list.get(list.size() - 1);
    }

    /**
     * Upload the final log to bifrost
     *
     * We need to capture the mdc values here since this method is called from a completablefuture where the MDC values
     * are lost from the original caller. So we need to capture MDC values from the original caller and pass it around
     *
     * @param environmentCreateResult
     * @param mdc
     */
    private void uploadResultToBifrost(EnvironmentCreateResult environmentCreateResult, Map<String, String> mdc) {
        LogMetadata logMetadata = LogMetadata.builder()
                .tag(TagOption.BUILD_LOG)
                .loggerName(userLogger.getName())
                .endTime(OffsetDateTime.now())
                .headers(mdc)
                .build();

        logger.info("Uploading result to Bifrost");
        if (environmentCreateResult.getStatus().isSuccess()) {
            bifrostLogUploader.uploadString("", logMetadata);
        } else {
            String message = environmentCreateResult.getStatus().toString();
            bifrostLogUploader.uploadString(message, logMetadata);
        }
    }
}
