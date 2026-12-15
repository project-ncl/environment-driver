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

import static java.util.Map.entry;

import java.math.BigInteger;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

/**
 * Orders tool versions by their numbers.
 */
final class VersionComparator implements Comparator<String> {

    private static final Pattern PARTS = Pattern.compile("\\d+|[A-Za-z]+");

    /** e.g. 4.0.0-alpha-1 < 4.0.0-beta-1 < 4.0.0-rc-1 < 4.0.0 */
    private static final Map<String, Integer> PRE_RELEASES = Map.ofEntries(
            entry("alpha", -4),
            entry("ea", -4),
            entry("pre", -4),
            entry("beta", -3),
            entry("m", -2),
            entry("milestone", -2),
            entry("rc", -1));

    /**
     * Compares the numbers of the versions one by one, a missing number is 0.
     * e.g.: 21.0.10 > 21.0.9, 21.0.5+11 > 21.0.5, 4.0.0 > 4.0.0-rc-4
     */
    @Override
    public int compare(String a, String b) {
        List<BigInteger> numbersA = numbers(a);
        List<BigInteger> numbersB = numbers(b);
        for (int i = 0; i < Math.max(numbersA.size(), numbersB.size()); i++) {
            int number = numberAt(numbersA, i).compareTo(numberAt(numbersB, i));
            if (number != 0) {
                return number;
            }
        }
        return a.compareTo(b);
    }

    private static List<BigInteger> numbers(String version) {
        return PARTS.matcher(version)
                .results()
                .map(MatchResult::group)
                .flatMap(part -> number(part).stream())
                .toList();
    }

    /** e.g. 21 → 21, rc → -1, temurin → empty */
    private static Optional<BigInteger> number(String part) {
        if (Character.isDigit(part.charAt(0))) {
            return Optional.of(new BigInteger(part));
        }

        Integer preRelease = PRE_RELEASES.get(part.toLowerCase(Locale.ROOT));
        if (preRelease == null) {
            return Optional.empty();
        }
        return Optional.of(BigInteger.valueOf(preRelease));
    }

    private static BigInteger numberAt(List<BigInteger> numbers, int i) {
        return i < numbers.size() ? numbers.get(i) : BigInteger.ZERO;
    }
}
