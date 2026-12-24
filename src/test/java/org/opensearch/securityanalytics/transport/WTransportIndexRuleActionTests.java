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
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchService;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.util.RuleIndices;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.TestThreadPool;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.util.Collections;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import com.wazuh.securityanalytics.action.WIndexRuleRequest;
import com.wazuh.securityanalytics.action.WIndexRuleResponse;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** A rule refused for its content answers a bad request, never an internal server error. */
public class WTransportIndexRuleActionTests extends OpenSearchTestCase {

    /** search.query.max_query_string_length of the cluster the tests run against. */
    static final int MAX_QUERY_LENGTH = 200;

    private ThreadPool threadPool;

    private Client client;

    private WTransportIndexRuleAction action;

    private RuleIndices ruleIndices;

    /**
     * A cluster with the given {@code search.query.max_query_string_length} and no events index
     * template.
     */
    static ClusterService clusterService(int maxQueryLength) {
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.getClusterSettings())
                .thenReturn(
                        new ClusterSettings(
                                Settings.builder()
                                        .put(SearchService.SEARCH_MAX_QUERY_STRING_LENGTH.getKey(), maxQueryLength)
                                        .build(),
                                Set.of(
                                        SearchService.SEARCH_MAX_QUERY_STRING_LENGTH,
                                        SearchService.SEARCH_MAX_QUERY_STRING_LENGTH_MONITOR_ONLY)));
        when(clusterService.state()).thenReturn(ClusterState.EMPTY_STATE);
        return clusterService;
    }

    @Before
    public void setUpAction() {
        this.threadPool = new TestThreadPool(this.getTestName());
        RuleIndices ruleIndices = mock(RuleIndices.class);
        when(ruleIndices.getThreadPool()).thenReturn(this.threadPool);
        when(ruleIndices.ruleIndexExists(true)).thenReturn(true);
        this.client = mock(Client.class);
        this.ruleIndices = ruleIndices;
        this.action = this.action(MAX_QUERY_LENGTH);
    }

    private WTransportIndexRuleAction action(int maxQueryLength) {
        return new WTransportIndexRuleAction(
                mock(TransportService.class),
                this.client,
                new ActionFilters(Collections.emptySet()),
                clusterService(maxQueryLength),
                mock(LogTypeService.class),
                this.ruleIndices,
                NamedXContentRegistry.EMPTY);
    }

    @After
    public void tearDownThreadPool() {
        ThreadPool.terminate(this.threadPool, 10, TimeUnit.SECONDS);
    }

    private OpenSearchException failure(String condition) {
        return this.failureWithDetection(
                "  sel:\n" + "    event.action: login\n" + "  condition: '" + condition + "'\n");
    }

    private OpenSearchException failureWithDetection(String detection) {
        String rule =
                "title: refused rule\n"
                        + "id: 7d3c2b1a-4e5f-4a6b-9c8d-1e2f3a4b5c6d\n"
                        + "status: test\n"
                        + "level: low\n"
                        + "logsource:\n"
                        + "  product: test\n"
                        + "detection:\n"
                        + detection;
        WIndexRuleRequest request =
                new WIndexRuleRequest(
                        "rule-id",
                        WriteRequest.RefreshPolicy.IMMEDIATE,
                        "test",
                        RestRequest.Method.POST,
                        rule,
                        false,
                        "document-id",
                        "draft");
        PlainActionFuture<WIndexRuleResponse> future = new PlainActionFuture<>();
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

    public void testEmptyKeywordListAnswersBadRequest() {
        // Only the conversion finds this one too: the rule itself reads without errors.
        OpenSearchException e =
                this.failureWithDetection("  keywords: []\n" + "  condition: keywords\n");

        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(), e.getMessage().contains("Null value must be bound to a field"));
    }

    public void testQueryLongerThanADetectorStoresAnswersBadRequest() {
        // A Sigma filter with many values can make a rule this long: a detector would drop it.
        OpenSearchException e =
                this.failureWithDetection(
                        "  sel:\n"
                                + "    event.action: "
                                + "x".repeat(MAX_QUERY_LENGTH)
                                + "\n  condition: sel\n");
        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(), e.getMessage().contains("once a detector stores it, more than the 200 of"));
        verifyNoInteractions(this.client);
    }

    public void testQueryADetectorCannotParseAnswersBadRequest() {
        // Short enough to store, but more clauses than a detector's query parser accepts.
        this.action = this.action(Integer.MAX_VALUE);
        StringBuilder values = new StringBuilder();
        for (int i = 0; i <= 1100; i++) {
            values.append("      - v").append(i).append('\n');
        }
        OpenSearchException e =
                this.failureWithDetection("  sel:\n    event.action:\n" + values + "  condition: sel\n");
        Assert.assertEquals(RestStatus.BAD_REQUEST, e.status());
        Assert.assertTrue(
                e.getMessage(), e.getMessage().contains("indices.query.bool.max_clause_count"));
        verifyNoInteractions(this.client);
    }
}
