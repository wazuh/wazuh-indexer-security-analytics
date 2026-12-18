/*
 * Copyright (C) 2026, Wazuh Inc.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */
package org.opensearch.securityanalytics.rules.objects;

import org.opensearch.securityanalytics.rules.condition.ConditionOR;
import org.opensearch.securityanalytics.rules.exceptions.CompositeSigmaErrors;
import org.opensearch.securityanalytics.rules.exceptions.SigmaConditionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaDetectionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaLevelError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaLogsourceError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaModifierError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaRegularExpressionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaStatusError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.securityanalytics.rules.modifiers.SigmaContainsModifier;
import org.opensearch.securityanalytics.rules.modifiers.SigmaEndswithModifier;
import org.opensearch.securityanalytics.rules.types.SigmaNumber;
import org.opensearch.securityanalytics.rules.types.SigmaString;
import org.opensearch.securityanalytics.rules.utils.Either;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.text.ParseException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

public class SigmaRuleTests extends OpenSearchTestCase {

    public void testSigmaRuleBadUuid() {
        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            SigmaRule.fromDict(Collections.singletonMap("id", "no-uuid"), false);
                        });

        String expectedMessage = "Sigma rule identifier must be an UUID";
        String actualMessage = exception.getErrors().get(0).getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testSigmaRuleBadLevel() {
        Map<String, Object> sigmaRule = new HashMap<>();
        sigmaRule.put("id", java.util.UUID.randomUUID().toString());

        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            SigmaRule.fromDict(sigmaRule, false);
                        });

        String expectedMessage = "Sigma rule level cannot be null";
        String actualMessage = exception.getErrors().get(0).getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testSigmaRuleBadStatus() {
        Map<String, Object> sigmaRule = new HashMap<>();
        sigmaRule.put("id", java.util.UUID.randomUUID().toString());
        sigmaRule.put("level", "critical");

        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            SigmaRule.fromDict(sigmaRule, false);
                        });

        String expectedMessage = "Sigma rule status cannot be null";
        String actualMessage = exception.getErrors().get(0).getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testSigmaRuleBadDate() {
        Map<String, Object> sigmaRule = new HashMap<>();
        sigmaRule.put("id", java.util.UUID.randomUUID().toString());
        sigmaRule.put("level", "critical");
        sigmaRule.put("status", "experimental");
        sigmaRule.put("date", "15/05");

        assertThrows(
                CompositeSigmaErrors.class,
                () -> {
                    SigmaRule.fromDict(sigmaRule, false);
                });
    }

    public void testSigmaRuleBadTitle() {
        Map<String, Object> sigmaRule = new HashMap<>();
        sigmaRule.put("id", java.util.UUID.randomUUID().toString());
        sigmaRule.put("level", "critical");
        sigmaRule.put("status", "experimental");
        sigmaRule.put("date", "2017/05/15");

        // test empty string
        String invalidSigmaRuleTitle = "";
        sigmaRule.put("title", invalidSigmaRuleTitle);

        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            SigmaRule.fromDict(sigmaRule, false);
                        });

        String expectedMessage = "Sigma rule title can be max 256 characters";
        String actualMessage = exception.getErrors().get(0).getMessage();
        assertTrue(actualMessage.contains(expectedMessage));

        // test string over 256 chars
        invalidSigmaRuleTitle = "a".repeat(257);
        sigmaRule.put("title", invalidSigmaRuleTitle);

        exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            SigmaRule.fromDict(sigmaRule, false);
                        });

        actualMessage = exception.getErrors().get(0).getMessage();
        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testSigmaRuleNoLogSource() {
        Map<String, Object> sigmaRule = new HashMap<>();
        sigmaRule.put("id", java.util.UUID.randomUUID().toString());
        sigmaRule.put("level", "critical");
        sigmaRule.put("status", "experimental");
        sigmaRule.put("date", "2017/05/15");

        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            SigmaRule.fromDict(sigmaRule, false);
                        });

        String expectedMessage = "Sigma rule must have a log source";
        String actualMessage = exception.getErrors().get(0).getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testSigmaRuleNoDetections() {
        Map<String, Object> sigmaRule = new HashMap<>();
        sigmaRule.put("id", java.util.UUID.randomUUID().toString());
        sigmaRule.put("level", "critical");
        sigmaRule.put("status", "experimental");
        sigmaRule.put("date", "2017/05/15");

        Map<String, Object> logSource = new HashMap<>();
        logSource.put("product", "windows");
        sigmaRule.put("logsource", logSource);

        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            SigmaRule.fromDict(sigmaRule, false);
                        });

        String expectedMessage = "Sigma rule must have a detection definitions";
        String actualMessage = exception.getErrors().get(0).getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testSigmaRuleNoneToList()
            throws SigmaRegularExpressionError,
                    SigmaValueError,
                    SigmaModifierError,
                    SigmaDetectionError,
                    SigmaLogsourceError,
                    SigmaConditionError {
        SigmaLogSource logSource = new SigmaLogSource(null, "test", null);
        SigmaDetectionItem detectionItem =
                new SigmaDetectionItem(
                        "CommandLine",
                        Arrays.asList(SigmaContainsModifier.class),
                        List.of(new SigmaString("*test.exe*")),
                        null,
                        null,
                        false);

        SigmaDetection detection =
                new SigmaDetection(
                        Collections.singletonList(Either.left(detectionItem)), Either.right(ConditionOR.class));
        SigmaDetections detections =
                new SigmaDetections(
                        Collections.singletonMap("selection", detection),
                        Collections.singletonList("selection"),
                        null);
        SigmaRule rule =
                new SigmaRule(
                        "Test",
                        logSource,
                        detections,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null);

        Assert.assertEquals(0, rule.getReferences().size());
        Assert.assertEquals(0, rule.getFields().size());
        Assert.assertEquals(0, rule.getTags().size());
        Assert.assertEquals(0, rule.getFalsePositives().size());
    }

    public void testSigmaRuleFromYaml() throws ParseException, CompositeSigmaErrors, SigmaError {
        SigmaRule sigmaRuleFromYaml =
                SigmaRule.fromYaml(
                        "title: QuarksPwDump Clearing Access History\n"
                                + "id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                + "status: experimental\n"
                                + "description: Detects QuarksPwDump clearing access history in hive\n"
                                + "author: Florian Roth\n"
                                + "date: 2017/05/15\n"
                                + "modified: 2019/11/13\n"
                                + "tags:\n"
                                + "    - attack.credential_access\n"
                                + "    - attack.t1003          # an old one\n"
                                + "    - attack.t1003.002\n"
                                + "level: critical\n"
                                + "logsource:\n"
                                + "    product: windows\n"
                                + "    service: system\n"
                                + "detection:\n"
                                + "    selection:\n"
                                + "        EventID: 16\n"
                                + "        HiveName|contains: '\\AppData\\Local\\Temp\\SAM'\n"
                                + "        HiveName|endswith: '.dmp'\n"
                                + "    condition: selection\n"
                                + "falsepositives:\n"
                                + "    - Unknown",
                        true);

        SigmaRule expectedSigmaRule = sigmaRule();

        Assert.assertEquals(expectedSigmaRule.getTitle(), sigmaRuleFromYaml.getTitle());
        Assert.assertEquals(
                expectedSigmaRule.getLogSource().getProduct(),
                sigmaRuleFromYaml.getLogSource().getProduct());
        Assert.assertEquals(
                expectedSigmaRule.getLogSource().getService(),
                sigmaRuleFromYaml.getLogSource().getService());

        Assert.assertTrue(sigmaRuleFromYaml.getDetection().getDetections().containsKey("selection"));
        Assert.assertEquals(
                expectedSigmaRule
                        .getDetection()
                        .getDetections()
                        .get("selection")
                        .getDetectionItems()
                        .size(),
                sigmaRuleFromYaml
                        .getDetection()
                        .getDetections()
                        .get("selection")
                        .getDetectionItems()
                        .size());

        Assert.assertEquals(expectedSigmaRule.getId(), sigmaRuleFromYaml.getId());
        Assert.assertEquals(expectedSigmaRule.getStatus(), sigmaRuleFromYaml.getStatus());
        Assert.assertEquals(expectedSigmaRule.getDescription(), sigmaRuleFromYaml.getDescription());
        Assert.assertEquals(
                expectedSigmaRule.getReferences().size(), sigmaRuleFromYaml.getReferences().size());
        Assert.assertEquals(expectedSigmaRule.getTags().size(), sigmaRuleFromYaml.getTags().size());
        Assert.assertEquals(expectedSigmaRule.getAuthor(), sigmaRuleFromYaml.getAuthor());
        Assert.assertEquals(expectedSigmaRule.getDate(), sigmaRuleFromYaml.getDate());
        Assert.assertEquals(expectedSigmaRule.getFields().size(), sigmaRuleFromYaml.getFields().size());
        Assert.assertEquals(
                expectedSigmaRule.getFalsePositives().size(), sigmaRuleFromYaml.getFalsePositives().size());
        Assert.assertEquals(expectedSigmaRule.getLevel(), sigmaRuleFromYaml.getLevel());
        Assert.assertEquals(
                expectedSigmaRule.getErrors().getErrors().size(),
                sigmaRuleFromYaml.getErrors().getErrors().size());
    }

    public void testEmptyDetection() {
        Exception exception =
                assertThrows(
                        SigmaDetectionError.class,
                        () -> {
                            new SigmaDetections(Collections.emptyMap(), Collections.emptyList(), null);
                        });

        String expectedMessage = "No detections defined in Sigma rule";
        String actualMessage = exception.getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    private SigmaRule sigmaRule()
            throws SigmaRegularExpressionError,
                    SigmaValueError,
                    SigmaModifierError,
                    SigmaDetectionError,
                    ParseException,
                    SigmaLogsourceError,
                    SigmaConditionError {
        SigmaLogSource logSource = new SigmaLogSource("windows", null, "system");

        SigmaDetectionItem detectionItem1 =
                new SigmaDetectionItem(
                        "EventID", Collections.emptyList(), List.of(new SigmaNumber(16)), null, null, false);
        SigmaDetectionItem detectionItem2 =
                new SigmaDetectionItem(
                        "HiveName",
                        Collections.singletonList(SigmaContainsModifier.class),
                        List.of(new SigmaString("\\AppData\\Local\\Temp\\SAM")),
                        null,
                        null,
                        false);
        SigmaDetectionItem detectionItem4 =
                new SigmaDetectionItem(
                        "HiveName",
                        Collections.singletonList(SigmaEndswithModifier.class),
                        List.of(new SigmaString(".dmp")),
                        null,
                        null,
                        false);

        SigmaDetection detection =
                new SigmaDetection(
                        List.of(
                                Either.left(detectionItem1),
                                Either.left(detectionItem2),
                                Either.left(detectionItem4)),
                        Either.right(ConditionOR.class));
        SigmaDetections detections =
                new SigmaDetections(
                        Collections.singletonMap("selection", detection),
                        Collections.singletonList("selection"),
                        null);

        Date ruleDate = Date.from(Instant.parse("2017-05-15T00:00:00Z"));

        return new SigmaRule(
                "QuarksPwDump Clearing Access History",
                logSource,
                detections,
                UUID.fromString("39f919f3-980b-4e6f-a975-8af7e507ef2b"),
                SigmaStatus.EXPERIMENTAL,
                "Detects QuarksPwDump clearing access history in hive",
                Collections.emptyList(),
                List.of(
                        new SigmaRuleTag("attack", "credential_access"),
                        new SigmaRuleTag("attack", "t1003"),
                        new SigmaRuleTag("attack", "t1003.002")),
                "Florian Roth",
                ruleDate,
                Collections.emptyList(),
                List.of("Unknown"),
                SigmaLevel.CRITICAL,
                new CompositeSigmaErrors());
    }

    /**
     * A rule body shaped like the ones the Content Manager sends, with each key of {@code changes}
     * set to its raw JSON value.
     */
    private static String ruleWith(Map<String, String> changes) {
        Map<String, String> rule = new LinkedHashMap<>();
        rule.put("id", "\"5e8a2c4d-7b1f-4e3a-9c6d-2f4b8a1e7c3d\"");
        rule.put("metadata", "{\"title\":\"qa rule\"}");
        rule.put("status", "\"experimental\"");
        rule.put("level", "\"low\"");
        rule.put("tags", "[\"qa.alpha\"]");
        rule.put("logsource", "{\"product\":\"qa-product\"}");
        rule.put("detection", "{\"condition\":\"sel\",\"sel\":{\"event.action\":\"qa\"}}");
        rule.putAll(changes);
        return rule.entrySet().stream()
                .map(entry -> "\"" + entry.getKey() + "\":" + entry.getValue())
                .collect(Collectors.joining(",", "{", "}"));
    }

    private static String ruleWith(String field, String value) {
        return SigmaRuleTests.ruleWith(Map.of(field, value));
    }

    /**
     * Asserts that {@code body} parses with exactly one error, of {@code type} and {@code message}.
     */
    private static void assertOnlyError(
            String body, Class<? extends SigmaError> type, String message) {
        List<SigmaError> errors = SigmaRule.fromYaml(body, true).getErrors().getErrors();
        Assert.assertEquals(body + " " + errors, 1, errors.size());
        Assert.assertEquals(body, type, errors.get(0).getClass());
        Assert.assertEquals(body, message, errors.get(0).getMessage());
    }

    public void testTagWithoutDotIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("tags", "[\"qa-nodot\"]"),
                SigmaError.class,
                "Sigma tag 'qa-nodot' must be a dotted namespace.name pair");
    }

    public void testEmptyTagIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("tags", "[\"\"]"),
                SigmaError.class,
                "Sigma tag '' must be a dotted namespace.name pair");
    }

    public void testNullTagIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("tags", "[null]"),
                SigmaError.class,
                "Sigma tag 'null' must be a dotted namespace.name pair");
    }

    public void testTagsThatAreNotAListOfStringsAreReported() {
        for (String tags : List.of("\"qa.alpha\"", "[5]", "{\"a\":\"b\"}")) {
            SigmaRuleTests.assertOnlyError(
                    SigmaRuleTests.ruleWith("tags", tags),
                    SigmaError.class,
                    "Sigma rule tags must be a list of strings");
        }
    }

    public void testSeveralBadTagsAreReportedInOneError() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("tags", "[\"qa-one\",\"qa.alpha\",\"qa-two\"]"),
                SigmaError.class,
                "Sigma tag 'qa-one' must be a dotted namespace.name pair; "
                        + "Sigma tag 'qa-two' must be a dotted namespace.name pair");
    }

    public void testTagsWithAnEmptyPartOrSeveralDotsParse() {
        SigmaRule rule =
                SigmaRule.fromYaml(
                        SigmaRuleTests.ruleWith("tags", "[\".x\",\"x.\",\"qa.alpha.beta\"]"), true);

        Assert.assertTrue(
                rule.getErrors().getErrors().toString(), rule.getErrors().getErrors().isEmpty());
        Assert.assertEquals(
                List.of("", "x", "qa"),
                rule.getTags().stream().map(SigmaRuleTag::getNamespace).collect(Collectors.toList()));
        Assert.assertEquals(
                List.of("x", "", "alpha.beta"),
                rule.getTags().stream().map(SigmaRuleTag::getName).collect(Collectors.toList()));
    }

    public void testNullLevelIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("level", "null"),
                SigmaLevelError.class,
                "Sigma rule level cannot be null");
    }

    public void testNullStatusIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("status", "null"),
                SigmaStatusError.class,
                "Sigma rule status cannot be null");
    }

    public void testLevelAndStatusInAnyCaseParse() {
        SigmaRule rule =
                SigmaRule.fromYaml(
                        SigmaRuleTests.ruleWith(Map.of("level", "\"LOW\"", "status", "\"Stable\"")), true);

        Assert.assertTrue(
                rule.getErrors().getErrors().toString(), rule.getErrors().getErrors().isEmpty());
        Assert.assertEquals(SigmaLevel.LOW, rule.getLevel());
        Assert.assertEquals(SigmaStatus.STABLE, rule.getStatus());
    }

    public void testDetectionThatIsNotAnObjectIsReported() {
        for (String detection : List.of("\"x\"", "7", "[]")) {
            SigmaRuleTests.assertOnlyError(
                    SigmaRuleTests.ruleWith("detection", detection),
                    SigmaDetectionError.class,
                    "Sigma rule detection must be an object");
        }
    }

    public void testNullDetectionIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("detection", "null"),
                SigmaDetectionError.class,
                "Sigma rule must have a detection definitions");
    }

    public void testReferencesThatAreNotAListAreReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("references", "\"x\""),
                SigmaError.class,
                "Sigma rule references must be a list of strings");
    }

    public void testNonStringMetadataReferenceIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("metadata", "{\"title\":\"qa rule\",\"references\":[5]}"),
                SigmaError.class,
                "Sigma rule references must be a list of strings");
    }

    public void testFalsePositivesThatAreNotAListAreReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("falsepositives", "\"x\""),
                SigmaError.class,
                "Sigma rule falsepositives must be a list of strings");
    }

    public void testNonStringFalsePositiveIsReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("falsepositives", "[5]"),
                SigmaError.class,
                "Sigma rule falsepositives must be a list of strings");
    }

    public void testFieldsThatAreNotAListAreReported() {
        SigmaRuleTests.assertOnlyError(
                SigmaRuleTests.ruleWith("fields", "\"x\""),
                SigmaError.class,
                "Sigma rule fields must be a list");
    }

    public void testWcsErrorIsReportedAfterAListError() {
        WCSFieldValidator.initFromFieldSet(Set.of("event.action"));
        try {
            String body =
                    SigmaRuleTests.ruleWith(
                            Map.of(
                                    "falsepositives",
                                    "\"x\"",
                                    "detection",
                                    "{\"condition\":\"sel\",\"sel\":{\"qa.unknown\":\"x\"}}"));
            List<SigmaError> errors = SigmaRule.fromYaml(body, true).getErrors().getErrors();

            Assert.assertEquals(errors.toString(), 2, errors.size());
            Assert.assertEquals(
                    "Sigma rule falsepositives must be a list of strings", errors.get(0).getMessage());
            Assert.assertEquals(
                    "The following fields are not part of the Wazuh Common Schema (WCS): [qa.unknown]",
                    errors.get(1).getMessage());
        } finally {
            WCSFieldValidator.reset();
        }
    }

    public void testNonStringFieldParses() {
        SigmaRule rule = SigmaRule.fromYaml(SigmaRuleTests.ruleWith("fields", "[5]"), true);

        Assert.assertTrue(
                rule.getErrors().getErrors().toString(), rule.getErrors().getErrors().isEmpty());
        Assert.assertEquals(List.of(5), rule.getFields());
    }

    public void testNullFalsePositiveIsDropped() {
        SigmaRule rule =
                SigmaRule.fromYaml(SigmaRuleTests.ruleWith("falsepositives", "[null,\"qa reason\"]"), true);

        Assert.assertTrue(
                rule.getErrors().getErrors().toString(), rule.getErrors().getErrors().isEmpty());
        Assert.assertEquals(List.of("qa reason"), rule.getFalsePositives());
    }

    public void testNullMetadataReferenceIsDropped() {
        SigmaRule rule =
                SigmaRule.fromYaml(
                        SigmaRuleTests.ruleWith(
                                "metadata",
                                "{\"title\":\"qa rule\",\"references\":[null,\"https://qa.example/ref\"]}"),
                        true);

        Assert.assertTrue(
                rule.getErrors().getErrors().toString(), rule.getErrors().getErrors().isEmpty());
        Assert.assertEquals(List.of("https://qa.example/ref"), rule.getReferences());
    }

    public void testOnlyNullFalsePositiveGivesEmptyList() {
        SigmaRule rule = SigmaRule.fromYaml(SigmaRuleTests.ruleWith("falsepositives", "[null]"), true);

        Assert.assertTrue(
                rule.getErrors().getErrors().toString(), rule.getErrors().getErrors().isEmpty());
        Assert.assertEquals(List.of(), rule.getFalsePositives());
    }

    public void testOnlyNullReferenceGivesEmptyList() {
        SigmaRule rule = SigmaRule.fromYaml(SigmaRuleTests.ruleWith("references", "[null]"), true);

        Assert.assertTrue(
                rule.getErrors().getErrors().toString(), rule.getErrors().getErrors().isEmpty());
        Assert.assertEquals(List.of(), rule.getReferences());
    }
}
