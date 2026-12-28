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
import org.opensearch.action.admin.indices.refresh.RefreshRequestBuilder;
import org.opensearch.action.admin.indices.refresh.RefreshResponse;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.util.RuleIndices;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.TestThreadPool;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;
import org.junit.After;
import org.junit.Assert;
import org.junit.Before;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import com.wazuh.securityanalytics.action.WIndexRuleRequest;
import com.wazuh.securityanalytics.action.WIndexRuleResponse;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A rule refused for its content answers a bad request, never an internal server error. A rule is
 * written only when it changes something, and is searchable when the request asks for it.
 */
public class WTransportIndexRuleActionTests extends OpenSearchTestCase {

    private ThreadPool threadPool;

    private WTransportIndexRuleAction action;
    private Client client;
    private LogTypeService logTypeService;

    /** The document the index holds for the rule, or null. */
    private Map<String, Object> stored;

    /** What the action asked for, in order. */
    private final List<String> calls = Collections.synchronizedList(new ArrayList<>());

    @Before
    public void setUpAction() {
        this.threadPool = new TestThreadPool(this.getTestName());
        RuleIndices ruleIndices = mock(RuleIndices.class);
        when(ruleIndices.getThreadPool()).thenReturn(this.threadPool);
        when(ruleIndices.ruleIndexExists(true)).thenReturn(true);
        this.client = mock(Client.class);
        this.logTypeService = mock(LogTypeService.class);
        when(this.logTypeService.getDefaultSchemaField()).thenReturn("ecs");
        this.answerFieldMappings(null);
        this.answerClient();
        this.action =
                new WTransportIndexRuleAction(
                        mock(TransportService.class),
                        this.client,
                        new ActionFilters(Collections.emptySet()),
                        this.logTypeService,
                        ruleIndices,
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

    private void answerFieldMappings(Exception failure) {
        doAnswer(
                        invocation -> {
                            this.calls.add("mappings");
                            ActionListener<Void> listener = invocation.getArgument(1);
                            if (failure == null) {
                                listener.onResponse(null);
                            } else {
                                listener.onFailure(failure);
                            }
                            return null;
                        })
                .when(this.logTypeService)
                .indexFieldMappingsForWazuh(any(), any());
    }

    /** An index that holds {@link #stored}, takes writes, and has no detectors. */
    private void answerClient() {
        doAnswer(
                        invocation -> {
                            GetResponse response = mock(GetResponse.class);
                            when(response.isExists()).thenReturn(this.stored != null);
                            when(response.getSourceAsMap()).thenReturn(this.stored);
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(response);
                            return null;
                        })
                .when(this.client)
                .get(any(), any());
        doAnswer(
                        invocation -> {
                            IndexRequest request = invocation.getArgument(0);
                            this.calls.add("index " + request.getRefreshPolicy());
                            this.stored = request.sourceAsMap();
                            invocation
                                    .<ActionListener<IndexResponse>>getArgument(1)
                                    .onResponse(mock(IndexResponse.class));
                            return null;
                        })
                .when(this.client)
                .index(any(), any());
        doAnswer(
                        invocation -> {
                            this.calls.add("search detectors");
                            SearchResponse response = mock(SearchResponse.class);
                            when(response.getHits()).thenReturn(SearchHits.empty());
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(response);
                            return null;
                        })
                .when(this.client)
                .search(any(), any());
        AdminClient admin = mock(AdminClient.class);
        IndicesAdminClient indices = mock(IndicesAdminClient.class);
        RefreshRequestBuilder refresh = mock(RefreshRequestBuilder.class);
        when(this.client.admin()).thenReturn(admin);
        when(admin.indices()).thenReturn(indices);
        when(indices.prepareRefresh(any(String[].class))).thenReturn(refresh);
        doAnswer(
                        invocation -> {
                            this.calls.add("refresh");
                            invocation.<ActionListener<RefreshResponse>>getArgument(0).onResponse(null);
                            return null;
                        })
                .when(refresh)
                .execute(any());
    }

    private RestStatus send(WriteRequest.RefreshPolicy refreshPolicy, String value, boolean enabled) {
        // JSON, as the content manager sends it: the enabled flag is only read from JSON.
        String rule =
                "{\"title\":\"sent rule\",\"id\":\"7d3c2b1a-4e5f-4a6b-9c8d-1e2f3a4b5c6d\","
                        + "\"status\":\"test\",\"level\":\"low\",\"enabled\":"
                        + enabled
                        + ",\"logsource\":{\"product\":\"test\"},"
                        + "\"detection\":{\"sel\":{\"event.action\":\""
                        + value
                        + "\"},\"condition\":\"sel\"}}";
        this.calls.clear();
        PlainActionFuture<WIndexRuleResponse> future = new PlainActionFuture<>();
        this.action.doExecute(
                null,
                new WIndexRuleRequest(
                        "rule-id",
                        refreshPolicy,
                        "test",
                        RestRequest.Method.POST,
                        rule,
                        true,
                        "rule-id",
                        "standard"),
                future);
        return future.actionGet(10, TimeUnit.SECONDS).getStatus();
    }

    public void testRuleIsWrittenWithTheRefreshPolicyOfTheRequest() {
        Assert.assertEquals(
                RestStatus.CREATED, this.send(WriteRequest.RefreshPolicy.NONE, "login", true));
        Assert.assertEquals(List.of("mappings", "index NONE"), this.calls);

        Assert.assertEquals(
                RestStatus.CREATED, this.send(WriteRequest.RefreshPolicy.IMMEDIATE, "logout", true));
        Assert.assertEquals(List.of("mappings", "index IMMEDIATE"), this.calls);
    }

    public void testStoredRuleIsNotWrittenAgain() {
        this.send(WriteRequest.RefreshPolicy.NONE, "login", true);

        Assert.assertEquals(RestStatus.OK, this.send(WriteRequest.RefreshPolicy.NONE, "login", true));
        Assert.assertEquals(List.of("mappings"), this.calls);

        // A caller that asked for a refresh gets it, whoever stored the rule.
        Assert.assertEquals(
                RestStatus.OK, this.send(WriteRequest.RefreshPolicy.IMMEDIATE, "login", true));
        Assert.assertEquals(List.of("mappings", "refresh"), this.calls);
    }

    /**
     * After an upgrade that changes the rule compiler the text is the same and the queries are not.
     */
    @SuppressWarnings("unchecked")
    public void testRuleCompiledByAnotherVersionIsWrittenAgain() {
        this.send(WriteRequest.RefreshPolicy.NONE, "login", true);
        Map<String, Object> rule = (Map<String, Object>) this.stored.get("rule");
        Object current = rule.put("queries", List.of(Map.of("value", "event.action: older")));

        Assert.assertEquals(
                RestStatus.CREATED, this.send(WriteRequest.RefreshPolicy.NONE, "login", true));
        Assert.assertEquals(current, ((Map<String, Object>) this.stored.get("rule")).get("queries"));
    }

    /** The rebuild searches the rules, so a rule written without a refresh is refreshed before it. */
    public void testEnabledChangeIsSearchableBeforeTheDetectorsAreRebuilt() {
        this.send(WriteRequest.RefreshPolicy.NONE, "login", true);

        this.send(WriteRequest.RefreshPolicy.NONE, "login", false);

        Assert.assertEquals(
                List.of("mappings", "index NONE", "refresh", "search detectors"), this.calls);
    }

    /** Stored without its mappings, the rule would never be sent again to get them. */
    public void testRuleIsNotStoredWithoutItsFieldMappings() {
        this.answerFieldMappings(new IllegalStateException("invented failure"));

        Assert.assertThrows(
                Exception.class, () -> this.send(WriteRequest.RefreshPolicy.NONE, "login", true));
        Assert.assertNull(this.stored);
    }
}
