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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import io.fabric8.kubernetes.api.model.Pod;

class DriverPodTest {

    private static final ObjectMapper yamlMapper = new ObjectMapper(new YAMLFactory());

    private static final String POD_WITHOUT_SETUP_TOOLS = """
            kind: Pod
            apiVersion: v1
            metadata:
              name: pnc-ba-pod-env1
            spec:
              initContainers:
                - name: sidecar-init
                  image: sidecar
                  volumeMounts:
                    - name: ca-trust
                      mountPath: /etc/pki/ca-trust
              containers:
                - name: pnc-build-agent-container
                  image: builder
                  env:
                    - name: buildContentId
                      value: build-1
                  volumeMounts:
                    - name: build-agent
                      mountPath: /mnt/build-agent
              volumes:
                - name: build-agent
                  persistentVolumeClaim:
                    claimName: build-agent
                - name: ca-trust
                  configMap:
                    name: ca-trust
            """;

    private static final String POD_WITH_SETUP_TOOLS = """
            kind: Pod
            apiVersion: v1
            metadata:
              name: pnc-ba-pod-env1
            spec:
              initContainers:
                - name: sidecar-init
                  image: sidecar
                  volumeMounts:
                    - name: ca-trust
                      mountPath: /etc/pki/ca-trust
                - name: setup-tools
                  image: builder
                  env:
                    - name: STORE_TOOLS
                      value: java@21.0.5
                  volumeMounts:
                    - name: store-tools
                      mountPath: /mnt/store-tools
                      readOnly: true
                    - name: tools
                      mountPath: /mnt/tools
                    # shared with the build container and sidecar-init, so they stay
                    - name: build-agent
                      mountPath: /mnt/build-agent
                    - name: ca-trust
                      mountPath: /etc/pki/ca-trust
              containers:
                - name: pnc-build-agent-container
                  image: builder
                  env:
                    - name: buildContentId
                      value: build-1
                  volumeMounts:
                    - name: build-agent
                      mountPath: /mnt/build-agent
                    - name: tools
                      mountPath: /mnt/tools
              volumes:
                - name: build-agent
                  persistentVolumeClaim:
                    claimName: build-agent
                - name: ca-trust
                  configMap:
                    name: ca-trust
                - name: store-tools
                  persistentVolumeClaim:
                    claimName: store-tools
                    readOnly: true
                - name: tools
                  emptyDir: {}
            """;

    @Test
    void imageRemovesSetupTools() throws Exception {
        Pod pod = parse(POD_WITH_SETUP_TOOLS);

        Driver.processPod(pod, true, true, false);

        assertThat(pod).isEqualTo(parse(POD_WITHOUT_SETUP_TOOLS));
    }

    @Test
    void templateWithoutSetupToolsIsUnchanged() throws Exception {
        Pod pod = parse(POD_WITHOUT_SETUP_TOOLS);

        Driver.processPod(pod, true, true, false);

        assertThat(pod).isEqualTo(parse(POD_WITHOUT_SETUP_TOOLS));
    }

    @Test
    void storeKeepsSetupTools() throws Exception {
        Pod pod = parse(POD_WITH_SETUP_TOOLS);

        Driver.processPod(pod, true, true, true);

        assertThat(pod).isEqualTo(parse(POD_WITH_SETUP_TOOLS));
    }

    @Test
    void storeWithoutSetupToolsFails() throws Exception {
        Pod pod = parse(POD_WITHOUT_SETUP_TOOLS);

        assertThatThrownBy(() -> Driver.processPod(pod, true, true, true)).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("setup-tools");
    }

    private static Pod parse(String yaml) throws Exception {
        return yamlMapper.readValue(yaml, Pod.class);
    }
}
