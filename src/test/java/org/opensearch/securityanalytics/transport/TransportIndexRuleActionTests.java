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
package org.opensearch.securityanalytics.transport;

import org.opensearch.OpenSearchException;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.metadata.ComposableIndexTemplate;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.metadata.Template;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.compress.CompressedXContent;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.rest.RestRequest;
import org.opensearch.securityanalytics.action.IndexRuleRequest;
import org.opensearch.securityanalytics.action.IndexRuleResponse;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.rules.objects.WCSFieldValidator;
import org.opensearch.securityanalytics.rules.types.SigmaRegularExpression;
import org.opensearch.securityanalytics.util.DetectorIndices;
import org.opensearch.securityanalytics.util.IndexUtils;
import org.opensearch.securityanalytics.util.RuleIndices;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.TestThreadPool;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A custom rule (draft, test or custom space) refused for its content answers a bad request, never
 * an internal server error.
 */
public class TransportIndexRuleActionTests extends OpenSearchTestCase {

    private ThreadPool threadPool;

    private Boolean customRuleIndexUpdated;

    private TransportIndexRuleAction action;

    /**
     * A client that fails at once every call made with a listener. A rule refused for its content
     * never reaches it; a rule accepted by mistake then fails the test straight away, instead of
     * waiting for a response that never comes.
     */
    private static Client failingClient() {
        return mock(
                Client.class,
                invocation -> {
                    for (Object argument : invocation.getArguments()) {
                        if (argument instanceof ActionListener) {
                            ((ActionListener<?>) argument)
                                    .onFailure(new IllegalStateException("reached the client"));
                        }
                    }
                    return null;
                });
    }

    @Before
    public void setUpAction() {
        this.threadPool = new TestThreadPool(this.getTestName());
        // Skips the mapping update the first custom rule of a node triggers.
        this.customRuleIndexUpdated = IndexUtils.customRuleIndexUpdated;
        IndexUtils.customRuleIndexUpdated = true;

        LogTypeService logTypeService = mock(LogTypeService.class);
        doAnswer(
                        invocation -> {
                            ActionListener<Boolean> listener = invocation.getArgument(1);
                            listener.onResponse(true);
                            return null;
                        })
                .when(logTypeService)
                .doesLogTypeExist(anyString(), any());
        doAnswer(
                        invocation -> {
                            ActionListener<Map<String, String>> listener = invocation.getArgument(1);
                            listener.onResponse(Collections.emptyMap());
                            return null;
                        })
                .when(logTypeService)
                .getRuleFieldMappings(anyString(), any());
        RuleIndices ruleIndices = mock(RuleIndices.class);
        when(ruleIndices.getThreadPool()).thenReturn(this.threadPool);
        when(ruleIndices.ruleIndexExists(false)).thenReturn(true);

        this.action =
                new TransportIndexRuleAction(
                        mock(TransportService.class),
                        failingClient(),
                        new ActionFilters(Collections.emptySet()),
                        mock(ClusterService.class),
                        mock(DetectorIndices.class),
                        ruleIndices,
                        NamedXContentRegistry.EMPTY,
                        logTypeService,
                        Settings.EMPTY);
    }

    @After
    public void tearDownAction() {
        WCSFieldValidator.reset();
        IndexUtils.customRuleIndexUpdated = this.customRuleIndexUpdated;
        ThreadPool.terminate(this.threadPool, 10, TimeUnit.SECONDS);
    }

    private OpenSearchException failure(String condition) {
        return this.failureWithDetection(
                "  sel:\n" + "    event.action: login\n" + "  condition: '" + condition + "'\n");
    }

    private OpenSearchException failureWithDetection(String detection) {
        return this.failureWithRule(
                "title: refused rule\n"
                        + "id: 3b9e1c7d-2a4f-4d6e-8f1a-5c7b9d2e4f6a\n"
                        + "status: test\n"
                        + "level: low\n"
                        + "logsource:\n"
                        + "  product: test\n"
                        + "detection:\n"
                        + detection);
    }

    private OpenSearchException failureWithRule(String rule) {
        IndexRuleRequest request =
                new IndexRuleRequest(
                        "rule-id",
                        WriteRequest.RefreshPolicy.IMMEDIATE,
                        "test",
                        RestRequest.Method.POST,
                        rule,
                        true,
                        "document-id",
                        "draft");
        PlainActionFuture<IndexRuleResponse> future = new PlainActionFuture<>();
        this.action.doExecute(null, request, future);
        return Assert.assertThrows(
                OpenSearchException.class, () -> future.actionGet(10, TimeUnit.SECONDS));
    }

    public void testMalformedConditionAnswersBadRequest() {
        OpenSearchException e = this.failure("sel and not");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(e.getMessage(), e.getMessage().contains("SigmaConditionError"));
        Assert.assertTrue(
                e.getMessage(), e.getMessage().contains("Sigma condition 'sel and not' is not valid"));
    }

    public void testWideWithoutEncodingAnswersBadRequest() {
        OpenSearchException e =
                this.failureWithDetection("  sel:\n" + "    event.action|wide: x\n" + "  condition: sel\n");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(),
                e.getMessage().contains("Modifier 'wide' must be followed by 'base64' or 'base64offset'"));
    }

    public void testKeywordModifierAnswersBadRequest() {
        OpenSearchException e =
                this.failureWithDetection("  sel:\n" + "    '|cidr': 10.0.0.0/8\n" + "  condition: sel\n");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(),
                e.getMessage()
                        .contains(
                                "Modifier 'cidr' needs a field name, it cannot be used in a keyword detection"));
    }

    public void testUndefinedDetectionAnswersBadRequest() {
        // Only the conversion finds this one: the rule itself reads without errors.
        OpenSearchException e = this.failure("sel and missing");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(), e.getMessage().contains("Detection 'missing' not defined in detections"));
    }

    public void testUndefinedLoneDetectionAnswersBadRequest() {
        // A lone name is resolved on its own, not by the visitor: it answered 500 too.
        OpenSearchException e = this.failure("missing");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(), e.getMessage().contains("Detection 'missing' not defined in detections"));
    }

    public void testRegexTooLongOnceConvertedAnswersBadRequest() {
        // Within the limit as written, one character over it once padded with .*( and ).*: a
        // detector's query index could not store the query, so the rule is refused before it is.
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 5);
        OpenSearchException e =
                this.failureWithDetection(
                        "  sel:\n" + "    event.action|re: '" + pattern + "'\n" + "  condition: sel\n");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(),
                e.getMessage()
                        .contains(
                                (SigmaRegularExpression.MAX_REGEX_LENGTH + 1)
                                        + " characters long once converted to a query"));
    }

    public void testEmptyKeywordListAnswersBadRequest() {
        // Only the conversion finds this one too: the rule itself reads without errors.
        OpenSearchException e =
                this.failureWithDetection("  keywords: []\n" + "  condition: keywords\n");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(), e.getMessage().contains("Null value must be bound to a field"));
    }

    public void testSelectorMatchingNoDetectionAnswersBadRequest() {
        // Only the conversion finds this one: the rule itself reads without errors.
        for (String condition : List.of("1 of other*", "sel and not 1 of other*")) {
            OpenSearchException e = this.failure(condition);

            Assert.assertEquals(condition, RestStatus.BAD_REQUEST, e.status());
            Assert.assertTrue(
                    e.getMessage(),
                    e.getMessage().contains("Selector '1 of other*' doesn't match any detection"));
        }
    }

    public void testSelectorMatchingNoDetectionInALaterConditionAnswersBadRequest() {
        // Every condition of the list is converted, not only the first one.
        OpenSearchException e =
                this.failureWithDetection(
                        "  sel:\n"
                                + "    event.action: login\n"
                                + "  condition:\n"
                                + "    - sel\n"
                                + "    - '1 of other*'\n");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(),
                e.getMessage().contains("Selector '1 of other*' doesn't match any detection"));
    }

    public void testComparisonOfKeywordFieldAnswersBadRequest() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put(
                                "wazuh-events-v5-other-template",
                                new ComposableIndexTemplate(
                                        List.of("wazuh-events-v5-other*"),
                                        new Template(
                                                null,
                                                new CompressedXContent(
                                                        "{\"dynamic_templates\":[{\"wcs_event_code\":"
                                                                + "{\"path_match\":\"event.code\","
                                                                + "\"mapping\":{\"type\":\"keyword\"}}}]}"),
                                                null),
                                        null,
                                        null,
                                        null,
                                        null,
                                        new ComposableIndexTemplate.DataStreamTemplate()))
                        .build());

        OpenSearchException e =
                this.failureWithDetection("  sel:\n" + "    event.code|gt: 900\n" + "  condition: sel\n");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(e.getMessage(), e.getMessage().contains("[event.code (keyword)]"));
    }

    /**
     * A rule body shaped like the ones the Content Manager sends, with {@code field} set to the raw
     * JSON {@code value}.
     */
    private static String ruleWith(String field, String value) {
        Map<String, String> rule = new LinkedHashMap<>();
        rule.put("id", "\"3b9e1c7d-2a4f-4d6e-8f1a-5c7b9d2e4f6a\"");
        rule.put("metadata", "{\"title\":\"refused rule\"}");
        rule.put("status", "\"test\"");
        rule.put("level", "\"low\"");
        rule.put("tags", "[\"qa.alpha\"]");
        rule.put("logsource", "{\"product\":\"test\"}");
        rule.put("detection", "{\"condition\":\"sel\",\"sel\":{\"event.action\":\"login\"}}");
        rule.put(field, value);
        return rule.entrySet().stream()
                .map(entry -> "\"" + entry.getKey() + "\":" + entry.getValue())
                .collect(Collectors.joining(",", "{", "}"));
    }

    private void assertBadRequest(String field, String value, String message) {
        OpenSearchException e =
                this.failureWithRule(TransportIndexRuleActionTests.ruleWith(field, value));

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(e.getMessage(), e.getMessage().contains(message));
    }

    public void testTagWithoutDotAnswersBadRequest() {
        this.assertBadRequest(
                "tags", "[\"qa-nodot\"]", "Sigma tag 'qa-nodot' must be a dotted namespace.name pair");
    }

    public void testEmptyTagAnswersBadRequest() {
        this.assertBadRequest("tags", "[\"\"]", "Sigma tag '' must be a dotted namespace.name pair");
    }

    public void testTagsNotAListAnswersBadRequest() {
        this.assertBadRequest("tags", "\"qa.alpha\"", "Sigma rule tags must be a list of strings");
    }

    public void testNonStringTagAnswersBadRequest() {
        this.assertBadRequest("tags", "[5]", "Sigma rule tags must be a list of strings");
    }

    public void testNullLevelAnswersBadRequest() {
        this.assertBadRequest("level", "null", "Sigma rule level cannot be null");
    }

    public void testNullStatusAnswersBadRequest() {
        this.assertBadRequest("status", "null", "Sigma rule status cannot be null");
    }

    public void testDetectionNotAnObjectAnswersBadRequest() {
        this.assertBadRequest("detection", "\"x\"", "Sigma rule detection must be an object");
    }

    public void testNullDetectionAnswersBadRequest() {
        this.assertBadRequest("detection", "null", "Sigma rule must have a detection definitions");
    }
}
