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

import org.opensearch.action.search.SearchPhaseExecutionException;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.ShardSearchFailure;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.core.action.ActionListener;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.TermQueryBuilder;
import org.opensearch.node.NodeClosedException;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.transport.WTransportIndexDetectorAction.RuleClassificationResult;
import org.opensearch.securityanalytics.transport.WTransportIndexDetectorAction.RuleHit;
import org.opensearch.securityanalytics.util.CapturedLevels;
import org.opensearch.securityanalytics.util.NodeShutdown;
import org.opensearch.securityanalytics.util.NodeShutdownTests;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import com.wazuh.securityanalytics.action.WIndexDetectorRequest;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

public class WTransportIndexDetectorActionTests extends OpenSearchTestCase {

    // -----------------------------------------------------------------------
    // classifyRuleHits tests
    // -----------------------------------------------------------------------

    public void testClassifyRuleHits_allPrePackaged() {
        List<RuleHit> hits =
                List.of(
                        new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "rule-1", "standard"),
                        new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "rule-2", "standard"));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertEquals(2, result.prePackagedRuleIds.size());
        assertTrue(result.prePackagedRuleIds.contains("rule-1"));
        assertTrue(result.prePackagedRuleIds.contains("rule-2"));
        assertTrue(result.customRuleIds.isEmpty());
        assertTrue(result.invalidCustomRules.isEmpty());
        assertEquals(2, result.foundRuleIds.size());
    }

    public void testClassifyRuleHits_allCustomWithCustomSpace() {
        List<RuleHit> hits =
                List.of(
                        new RuleHit(Rule.CUSTOM_RULES_INDEX, "rule-1", "custom"),
                        new RuleHit(Rule.CUSTOM_RULES_INDEX, "rule-2", "custom"));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertTrue(result.prePackagedRuleIds.isEmpty());
        assertEquals(2, result.customRuleIds.size());
        assertTrue(result.invalidCustomRules.isEmpty());
    }

    public void testClassifyRuleHits_customRuleWithDraftSpace_invalid() {
        List<RuleHit> hits = List.of(new RuleHit(Rule.CUSTOM_RULES_INDEX, "rule-1", "draft"));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertTrue(result.prePackagedRuleIds.isEmpty());
        assertTrue(result.customRuleIds.isEmpty());
        assertEquals(1, result.invalidCustomRules.size());
        assertEquals("rule-1", result.invalidCustomRules.get(0));
    }

    public void testClassifyRuleHits_customRuleWithTestSpace_invalid() {
        List<RuleHit> hits = List.of(new RuleHit(Rule.CUSTOM_RULES_INDEX, "rule-1", "test"));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertTrue(result.customRuleIds.isEmpty());
        assertEquals(1, result.invalidCustomRules.size());
    }

    public void testClassifyRuleHits_customRuleWithNullSpace_invalid() {
        List<RuleHit> hits = List.of(new RuleHit(Rule.CUSTOM_RULES_INDEX, "rule-1", null));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertTrue(result.customRuleIds.isEmpty());
        assertEquals(1, result.invalidCustomRules.size());
    }

    public void testClassifyRuleHits_mixedPrePackagedAndCustom() {
        List<RuleHit> hits =
                List.of(
                        new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "rule-std", "standard"),
                        new RuleHit(Rule.CUSTOM_RULES_INDEX, "rule-cust", "custom"));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertEquals(1, result.prePackagedRuleIds.size());
        assertEquals(1, result.customRuleIds.size());
        assertTrue(result.invalidCustomRules.isEmpty());
        assertEquals(2, result.foundRuleIds.size());
    }

    public void testClassifyRuleHits_emptyHits() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(new ArrayList<>());

        assertTrue(result.prePackagedRuleIds.isEmpty());
        assertTrue(result.customRuleIds.isEmpty());
        assertTrue(result.invalidCustomRules.isEmpty());
        assertTrue(result.foundRuleIds.isEmpty());
    }

    public void testClassifyRuleHits_prePackagedWithAnySpace_accepted() {
        // Pre-packaged rules are accepted regardless of their space value
        List<RuleHit> hits =
                List.of(
                        new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "rule-1", "standard"),
                        new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "rule-2", null),
                        new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "rule-3", "SomeOther"));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertEquals(3, result.prePackagedRuleIds.size());
        assertTrue(result.customRuleIds.isEmpty());
        assertTrue(result.invalidCustomRules.isEmpty());
    }

    public void testClassifyRuleHits_customRuleWithEmptySpace_invalid() {
        List<RuleHit> hits = List.of(new RuleHit(Rule.CUSTOM_RULES_INDEX, "rule-1", ""));

        RuleClassificationResult result = WTransportIndexDetectorAction.classifyRuleHits(hits);

        assertTrue(result.customRuleIds.isEmpty());
        assertEquals(1, result.invalidCustomRules.size());
    }

    // -----------------------------------------------------------------------
    // validateClassificationResult tests
    // -----------------------------------------------------------------------

    public void testValidate_allPrePackaged_returnsNull() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(
                                new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "r1", "standard"),
                                new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "r2", "standard")));

        assertNull(WTransportIndexDetectorAction.validateClassificationResult(result, "test-type"));
    }

    public void testValidate_allCustom_returnsNull() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r1", "custom"),
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r2", "custom")));

        assertNull(WTransportIndexDetectorAction.validateClassificationResult(result, "test-type"));
    }

    public void testValidate_mixed_returnsError() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(
                                new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "r-std", "standard"),
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r-cust", "custom")));

        String error =
                WTransportIndexDetectorAction.validateClassificationResult(result, "my-integration");

        assertNotNull(error);
        assertTrue(error.contains("my-integration"));
        assertTrue(error.contains("pre-packaged or all custom"));
    }

    public void testValidate_invalidCustomSpace_returnsError() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(new RuleHit(Rule.CUSTOM_RULES_INDEX, "r-draft", "draft")));

        String error = WTransportIndexDetectorAction.validateClassificationResult(result, "my-type");

        assertNotNull(error);
        assertTrue(error.contains("my-type"));
        assertTrue(error.contains("not in \"custom\" space"));
        assertTrue(error.contains("r-draft"));
    }

    public void testValidate_invalidCustomSpace_takePrecedenceOverMixedCheck() {
        // If there are invalid custom rules AND pre-packaged rules, the invalid space
        // error should be reported (it's checked first)
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(
                                new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "r-std", "standard"),
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r-draft", "draft")));

        String error = WTransportIndexDetectorAction.validateClassificationResult(result, "test");

        assertNotNull(error);
        assertTrue(error.contains("not in \"custom\" space"));
    }

    public void testValidate_empty_returnsNull() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(new ArrayList<>());

        assertNull(WTransportIndexDetectorAction.validateClassificationResult(result, "test"));
    }

    public void testValidate_singlePrePackaged_returnsNull() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(new RuleHit(Rule.PRE_PACKAGED_RULES_INDEX, "only-rule", "standard")));

        assertNull(WTransportIndexDetectorAction.validateClassificationResult(result, "test"));
    }

    public void testValidate_singleCustom_returnsNull() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(new RuleHit(Rule.CUSTOM_RULES_INDEX, "only-rule", "custom")));

        assertNull(WTransportIndexDetectorAction.validateClassificationResult(result, "test"));
    }

    public void testValidate_multipleInvalidCustomSpaces_allReported() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r-draft", "draft"),
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r-test", "test")));

        String error = WTransportIndexDetectorAction.validateClassificationResult(result, "my-type");

        assertNotNull(error);
        assertTrue(error.contains("r-draft"));
        assertTrue(error.contains("r-test"));
    }

    public void testValidate_customCaseInsensitive_accepted() {
        RuleClassificationResult result =
                WTransportIndexDetectorAction.classifyRuleHits(
                        List.of(
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r1", "CUSTOM"),
                                new RuleHit(Rule.CUSTOM_RULES_INDEX, "r2", "custom")));

        assertNull(WTransportIndexDetectorAction.validateClassificationResult(result, "test"));
    }

    // -----------------------------------------------------------------------
    // integrationQuery tests
    // -----------------------------------------------------------------------

    public void testIntegrationQuery_matchesTheStandardCopyById() {
        QueryBuilder query = WTransportIndexDetectorAction.integrationQuery("integration-id");

        assertTrue(query instanceof BoolQueryBuilder);
        BoolQueryBuilder bool = (BoolQueryBuilder) query;
        assertTrue(bool.must().isEmpty());
        assertTrue(bool.should().isEmpty());
        assertTrue(bool.mustNot().isEmpty());
        Map<String, Object> filters =
                bool.filter().stream()
                        .map(TermQueryBuilder.class::cast)
                        .collect(Collectors.toMap(TermQueryBuilder::fieldName, TermQueryBuilder::value));
        assertEquals(Map.of("document.id", "integration-id", "space.name", "standard"), filters);
    }

    public void testIntegrationQuery_ignoresTheTitle() {
        // A user integration may share the standard one's title in any space; the title must not
        // take part in the lookup at all.
        String query = WTransportIndexDetectorAction.integrationQuery("integration-id").toString();

        assertFalse(query.contains("title"));
    }

    // -----------------------------------------------------------------------
    // Failed queries
    // -----------------------------------------------------------------------

    /**
     * Requests a detector over a client whose searches fail, and returns how it was logged at WARN or above.
     *
     * @param detectorId the integration id, or {@code null} to go straight to the rules query
     */
    private static List<String> errorsWhenTheSearchFails(String detectorId, Exception failure) {
        Client client = mock(Client.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onFailure(failure);
                            return null;
                        })
                .when(client)
                .search(any(SearchRequest.class), any());
        WTransportIndexDetectorAction action =
                new WTransportIndexDetectorAction(
                        mock(TransportService.class), client, new ActionFilters(Collections.emptySet()));
        AtomicReference<Exception> received = new AtomicReference<>();
        try (CapturedLevels logs = new CapturedLevels(WTransportIndexDetectorAction.class)) {
            action.doExecute(
                    null,
                    new WIndexDetectorRequest(
                            detectorId,
                            "test",
                            "test",
                            List.of("rule-1"),
                            WriteRequest.RefreshPolicy.IMMEDIATE,
                            List.of("source"),
                            1,
                            true),
                    ActionListener.wrap(r -> fail("the request must fail"), received::set));
            assertSame("the failure must reach the caller", failure, received.get());
            // Without an integration id, the action also warns about that, whatever the node does.
            return logs.visible().stream().filter(line -> line.startsWith("Failed")).toList();
        }
    }

    /** A query cut by this node stopping is not an error, but the caller still gets the failure. */
    public void testQueryCutByTheNodeStoppingIsNotAnError() {
        Exception closed =
                new SearchPhaseExecutionException(
                        "query",
                        "all shards failed",
                        new NodeClosedException((DiscoveryNode) null),
                        ShardSearchFailure.EMPTY_ARRAY);
        for (String detectorId : new String[] {"integration-1", null}) {
            assertEquals(1, errorsWhenTheSearchFails(detectorId, closed).size());
            NodeShutdownTests.stopNode();
            try {
                assertEquals(List.of(), errorsWhenTheSearchFails(detectorId, closed));
            } finally {
                NodeShutdown.watch(NodeShutdownTests.idleComponent());
            }
        }
    }
}
