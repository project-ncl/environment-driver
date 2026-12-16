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

import java.util.List;

import org.junit.jupiter.api.Test;

class VersionComparatorTest {

    @Test
    void ordersByNumbers() {
        List<String> versions = List.of(
                "21.0.10+7",
                "21.0.5",
                "1.8.0_382",
                "21.0.5+11",
                "21.0.9+10",
                "1.8.0_41",
                "21.0.5+9",
                "temurin-17.0.13+11.0.LTS");

        assertThat(versions.stream().sorted(new VersionComparator())).containsExactly(
                "1.8.0_41",
                "1.8.0_382",
                "temurin-17.0.13+11.0.LTS",
                "21.0.5",
                "21.0.5+9",
                "21.0.5+11",
                "21.0.9+10",
                "21.0.10+7");
    }

    @Test
    void preReleasesAreBelowTheRelease() {
        List<String> versions = List.of(
                "4.0.0",
                "3.9.9-redhat-00001",
                "4.0.0-rc-4",
                "21-ea",
                "4.0.0-alpha-13",
                "3.9.9",
                "4.0.0-beta-5",
                "21",
                "2.1.0-Beta1",
                "2.1.0-RC",
                "10.0.0",
                "10.0.0-pre.0");

        assertThat(versions.stream().sorted(new VersionComparator())).containsExactly(
                "2.1.0-Beta1",
                "2.1.0-RC",
                "3.9.9",
                "3.9.9-redhat-00001",
                "4.0.0-alpha-13",
                "4.0.0-beta-5",
                "4.0.0-rc-4",
                "4.0.0",
                "10.0.0-pre.0",
                "10.0.0",
                "21-ea",
                "21");
    }
}
