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

import org.apache.lucene.search.TotalHits;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.common.io.stream.BytesStreamOutput;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.get.GetResult;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.rules.objects.SigmaRule;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.securityanalytics.action.WGetRuleRequest;
import com.wazuh.securityanalytics.action.WGetRuleResponse;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The rule read finds a Standard rule by its Content Manager id and any other rule by that id and
 * its space, reads as the plugin, answers in the caller's context and never returns Security
 * Analytics' own id of the rule.
 */
public class WTransportGetRuleActionTests extends OpenSearchTestCase {

    private static final String CALLER = "caller";
    private static final String CM_ID = "26a8d32e-0838-5589-948c-501b5a301cf5";
    private static final String SAP_ID = "Xq3v1ZcBp8XrLw9Tm4aQ";
    private static final String QUERY =
            "(url.original: *.git\\/*) AND ((NOT user_agent.original: internal\\-scanner*))";

    private ThreadContext threadContext;
    private Client client;
    private WTransportGetRuleAction action;

    @Override
    public void setUp() throws Exception {
        super.setUp();
        this.threadContext = new ThreadContext(Settings.EMPTY);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(this.threadContext);
        this.client = mock(Client.class);
        this.action =
                new WTransportGetRuleAction(
                        mock(TransportService.class),
                        new ActionFilters(Collections.emptySet()),
                        this.client,
                        NamedXContentRegistry.EMPTY,
                        threadPool);
    }

    /** A rule document as Security Analytics stores it, under its own id. */
    private static BytesReference stored(String space) throws Exception {
        String yaml =
                "title: Git folder\n"
                        + "id: "
                        + CM_ID
                        + "\n"
                        + "status: test\n"
                        + "level: medium\n"
                        + "description: Git folder\n"
                        + "author: Wazuh\n"
                        + "date: 2026/12/21\n"
                        + "logsource:\n"
                        + "  product: apache-http\n"
                        + "detection:\n"
                        + "  selection:\n"
                        + "    url.original|contains: .git/\n"
                        + "  condition: selection\n";
        Rule rule =
                new Rule(
                        SAP_ID,
                        1L,
                        SigmaRule.fromYaml(yaml, true),
                        "applications",
                        List.of(QUERY),
                        List.of("url.original", "user_agent.original"),
                        yaml);
        rule.setDocumentId(CM_ID);
        rule.setSpace(space);
        return BytesReference.bytes(
                rule.toXContent(
                        XContentFactory.jsonBuilder(), new ToXContent.MapParams(Map.of("with_type", "true"))));
    }

    private static SearchResponse hits(SearchHit... hits) {
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits())
                .thenReturn(
                        new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 1f));
        return response;
    }

    /** Runs the action; the read answers with {@code answer}, given the request and the listener. */
    private Result run(WGetRuleRequest request, Answer answer) {
        Result result = new Result();
        doAnswer(
                        invocation -> {
                            result.seenByRead.set(this.threadContext.getTransient(CALLER));
                            result.read.set(invocation.getArgument(0));
                            answer.answer(invocation.getArgument(0), invocation.getArgument(1));
                            return null;
                        })
                .when(this.client)
                .get(any(GetRequest.class), any());
        doAnswer(
                        invocation -> {
                            result.seenByRead.set(this.threadContext.getTransient(CALLER));
                            result.read.set(invocation.getArgument(0));
                            answer.answer(invocation.getArgument(0), invocation.getArgument(1));
                            return null;
                        })
                .when(this.client)
                .search(any(SearchRequest.class), any());
        this.threadContext.putTransient(CALLER, "user-a");
        this.action.doExecute(
                null,
                request,
                new ActionListener<WGetRuleResponse>() {
                    @Override
                    public void onResponse(WGetRuleResponse response) {
                        result.seenByListener.set(threadContext.getTransient(CALLER));
                        result.response.set(response);
                    }

                    @Override
                    public void onFailure(Exception e) {
                        result.seenByListener.set(threadContext.getTransient(CALLER));
                        result.failure.set(e);
                    }
                });
        return result;
    }

    private interface Answer {
        void answer(Object request, ActionListener<Object> listener) throws Exception;
    }

    private static class Result {
        final AtomicReference<Object> read = new AtomicReference<>();
        final AtomicReference<String> seenByRead = new AtomicReference<>("not called");
        final AtomicReference<String> seenByListener = new AtomicReference<>("not called");
        final AtomicReference<WGetRuleResponse> response = new AtomicReference<>();
        final AtomicReference<Exception> failure = new AtomicReference<>();
    }

    /** Answers on a thread that holds another context, as an asynchronous read does. */
    private void inAnotherContext(Runnable answer) {
        try (ThreadContext.StoredContext ignored = this.threadContext.stashContext()) {
            this.threadContext.putTransient(CALLER, "plugin-thread");
            answer.run();
        }
    }

    public void testStandardRuleIsReadByItsContentManagerId() {
        Result result =
                this.run(
                        new WGetRuleRequest(CM_ID, "standard"),
                        (request, listener) -> {
                            GetResult found =
                                    new GetResult(
                                            Rule.PRE_PACKAGED_RULES_INDEX,
                                            CM_ID,
                                            0,
                                            1,
                                            1,
                                            true,
                                            stored("standard"),
                                            Collections.emptyMap(),
                                            Collections.emptyMap());
                            this.inAnotherContext(() -> listener.onResponse(new GetResponse(found)));
                        });

        GetRequest read = (GetRequest) result.read.get();
        assertEquals(Rule.PRE_PACKAGED_RULES_INDEX, read.index());
        assertEquals(CM_ID, read.id());
        assertNull("the rules are read as the plugin", result.seenByRead.get());
        assertEquals(
                "the answer reaches the caller in its context", "user-a", result.seenByListener.get());
        assertEquals("user-a", this.threadContext.getTransient(CALLER));
        assertEquals(List.of(QUERY), result.response.get().getQueries());
        assertEquals(
                List.of("url.original", "user_agent.original"), result.response.get().getQueryFieldNames());
    }

    public void testCustomRuleIsFoundByItsContentManagerIdAndSpace() {
        Result result =
                this.run(
                        new WGetRuleRequest(CM_ID, "custom"),
                        (request, listener) -> {
                            SearchHit hit =
                                    new SearchHit(1, SAP_ID, Collections.emptyMap(), Collections.emptyMap());
                            hit.sourceRef(stored("custom"));
                            this.inAnotherContext(() -> listener.onResponse(hits(hit)));
                        });

        SearchRequest read = (SearchRequest) result.read.get();
        assertArrayEquals(new String[] {Rule.CUSTOM_RULES_INDEX}, read.indices());
        String query = read.source().query().toString();
        assertTrue(query, query.contains("\"rule.document.id\"") && query.contains(CM_ID));
        assertTrue(query, query.contains("\"rule.space\"") && query.contains("\"custom\""));
        assertNull(result.seenByRead.get());
        assertEquals("user-a", result.seenByListener.get());
        assertEquals(List.of(QUERY), result.response.get().getQueries());
    }

    public void testResponseNeverCarriesTheSecurityAnalyticsId() throws Exception {
        WGetRuleResponse response =
                new WGetRuleResponse(List.of(QUERY), List.of("url.original", "user_agent.original"));

        String json =
                response.toXContent(XContentFactory.jsonBuilder(), ToXContent.EMPTY_PARAMS).toString();

        assertEquals(
                "{\"queries\":[\""
                        + QUERY.replace("\\", "\\\\")
                        + "\"],\"query_field_names\":[\"url.original\",\"user_agent.original\"]}",
                json);
        assertFalse(json.contains(SAP_ID));
    }

    public void testUnknownStandardRuleIsNotFound() {
        Result result =
                this.run(
                        new WGetRuleRequest("unknown", "standard"),
                        (request, listener) ->
                                listener.onResponse(
                                        new GetResponse(
                                                new GetResult(
                                                        Rule.PRE_PACKAGED_RULES_INDEX,
                                                        "unknown",
                                                        -2,
                                                        0,
                                                        -1,
                                                        false,
                                                        null,
                                                        null,
                                                        null))));

        assertEquals(RestStatus.NOT_FOUND, ((OpenSearchStatusException) result.failure.get()).status());
        assertEquals("user-a", result.seenByListener.get());
    }

    public void testUnknownCustomRuleIsNotFound() {
        Result result =
                this.run(
                        new WGetRuleRequest(CM_ID, "test"),
                        (request, listener) -> this.inAnotherContext(() -> listener.onResponse(hits())));

        assertEquals(RestStatus.NOT_FOUND, ((OpenSearchStatusException) result.failure.get()).status());
        assertEquals("user-a", result.seenByListener.get());
    }

    public void testMissingRulesIndexIsNotFound() {
        Result result =
                this.run(
                        new WGetRuleRequest(CM_ID, "custom"),
                        (request, listener) ->
                                listener.onFailure(new IndexNotFoundException(Rule.CUSTOM_RULES_INDEX)));

        assertEquals(RestStatus.NOT_FOUND, ((OpenSearchStatusException) result.failure.get()).status());
    }

    public void testOtherReadFailuresArePassedOn() {
        IllegalStateException failure = new IllegalStateException("shard unavailable");
        Result result =
                this.run(
                        new WGetRuleRequest(CM_ID, "standard"),
                        (request, listener) -> this.inAnotherContext(() -> listener.onFailure(failure)));

        assertSame(failure, result.failure.get());
        assertEquals("user-a", result.seenByListener.get());
    }

    public void testRequestNeedsTheIdAndTheSpace() {
        assertNull(new WGetRuleRequest(CM_ID, "standard").validate());
        assertEquals(
                List.of("rule id is missing", "rule space is missing"),
                new WGetRuleRequest("", null).validate().validationErrors());
    }

    public void testRequestAndResponseSurviveTheWire() throws Exception {
        BytesStreamOutput out = new BytesStreamOutput();
        new WGetRuleRequest(CM_ID, "custom").writeTo(out);
        WGetRuleRequest request = new WGetRuleRequest(out.bytes().streamInput());
        assertEquals(CM_ID, request.getDocumentId());
        assertEquals("custom", request.getSpace());
        assertFalse(request.isStandard());

        out = new BytesStreamOutput();
        new WGetRuleResponse(List.of(QUERY), List.of("url.original")).writeTo(out);
        WGetRuleResponse response = new WGetRuleResponse(out.bytes().streamInput());
        assertEquals(List.of(QUERY), response.getQueries());
        assertEquals(List.of("url.original"), response.getQueryFieldNames());
    }
}
