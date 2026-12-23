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
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.TermQueryBuilder;
import org.opensearch.node.NodeClosedException;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeAction;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeRequest;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeResponse;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.util.CapturedLevels;
import org.opensearch.securityanalytics.util.NodeShutdown;
import org.opensearch.securityanalytics.util.NodeShutdownTests;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.RemoteTransportException;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import com.wazuh.securityanalytics.action.WIndexIntegrationRequest;
import com.wazuh.securityanalytics.action.WIndexIntegrationResponse;
import com.wazuh.securityanalytics.model.Integration;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link WTransportIndexIntegrationAction}: a custom integration has one log type
 * per space, and an update outside {@code draft} updates the log type of that space, found by
 * {@code document.id} and space, instead of one under an id no log type has.
 */
public class WTransportIndexIntegrationActionTests extends OpenSearchTestCase {

    private static final String INTEGRATION_ID = "integration-1";

    /** Records what the action sends through the client and answers it as configured. */
    private static final class FakeClient {
        final Client client = mock(Client.class);
        final List<SearchRequest> searches = new ArrayList<>();
        final List<IndexCustomLogTypeRequest> logTypeRequests = new ArrayList<>();
        final List<IndexRequest> indexRequests = new ArrayList<>();

        @SuppressWarnings("unchecked")
        FakeClient(SearchResponse searchResponse, Exception searchFailure, Exception logTypeFailure) {
            doAnswer(
                            invocation -> {
                                this.searches.add(invocation.getArgument(0));
                                ActionListener<SearchResponse> listener = invocation.getArgument(1);
                                if (searchFailure != null) {
                                    listener.onFailure(searchFailure);
                                } else {
                                    listener.onResponse(searchResponse);
                                }
                                return null;
                            })
                    .when(this.client)
                    .search(any(SearchRequest.class), any(ActionListener.class));
            doAnswer(
                            invocation -> {
                                IndexCustomLogTypeRequest request = invocation.getArgument(1);
                                this.logTypeRequests.add(request);
                                ActionListener<IndexCustomLogTypeResponse> listener = invocation.getArgument(2);
                                if (logTypeFailure != null) {
                                    listener.onFailure(logTypeFailure);
                                } else {
                                    listener.onResponse(
                                            new IndexCustomLogTypeResponse(
                                                    request.getLogTypeId(),
                                                    1L,
                                                    RestStatus.CREATED,
                                                    request.getCustomLogType()));
                                }
                                return null;
                            })
                    .when(this.client)
                    .execute(eq(IndexCustomLogTypeAction.INSTANCE), any(), any());
            doAnswer(
                            invocation -> {
                                IndexRequest request = invocation.getArgument(0);
                                this.indexRequests.add(request);
                                invocation
                                        .<ActionListener<IndexResponse>>getArgument(1)
                                        .onResponse(
                                                new IndexResponse(
                                                        new ShardId(request.index(), "uuid", 0), request.id(), 0, 1, 1, true));
                                return null;
                            })
                    .when(this.client)
                    .index(any(IndexRequest.class), any(ActionListener.class));
        }
    }

    /** The outcome the action reported to its listener, and how many times it reported one. */
    private static final class Outcome {
        final AtomicReference<WIndexIntegrationResponse> response = new AtomicReference<>();
        final AtomicReference<Exception> failure = new AtomicReference<>();
        final AtomicInteger calls = new AtomicInteger();
    }

    private static SearchResponse hits(String... ids) {
        SearchHit[] hits = new SearchHit[ids.length];
        for (int i = 0; i < ids.length; i++) {
            hits[i] = new SearchHit(i, ids[i], Map.of(), Map.of());
        }
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits())
                .thenReturn(
                        new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 1.0f));
        return response;
    }

    private static Outcome run(FakeClient fake, String space, RestRequest.Method method) {
        return WTransportIndexIntegrationActionTests.run(
                fake, space, method, WTransportIndexIntegrationActionTests.INTEGRATION_ID);
    }

    /**
     * Runs the action on an integration of the given space and checks that it answered its listener
     * exactly once. The fake client answers on the calling thread, so the answer is in when {@code
     * doExecute} returns.
     */
    private static Outcome run(
            FakeClient fake, String space, RestRequest.Method method, String documentId) {
        WTransportIndexIntegrationAction action =
                new WTransportIndexIntegrationAction(
                        mock(TransportService.class), fake.client, mock(ActionFilters.class));
        Integration integration =
                new Integration(
                        null,
                        null,
                        "Invented integration",
                        "Second revision",
                        "Other",
                        space,
                        new HashMap<>(),
                        documentId);
        Outcome outcome = new Outcome();
        action.doExecute(
                mock(Task.class),
                new WIndexIntegrationRequest(
                        WTransportIndexIntegrationActionTests.INTEGRATION_ID,
                        WriteRequest.RefreshPolicy.IMMEDIATE,
                        method,
                        integration),
                ActionListener.wrap(
                        response -> {
                            outcome.calls.incrementAndGet();
                            outcome.response.set(response);
                        },
                        e -> {
                            outcome.calls.incrementAndGet();
                            outcome.failure.set(e);
                        }));
        assertEquals("listener calls", 1, outcome.calls.get());
        return outcome;
    }

    /** The term filters of the lookup query, as {@code field=value}. */
    private static List<String> termFilters(SearchRequest search) {
        QueryBuilder query = search.source().query();
        assertTrue(
                "expected a bool query but got " + query.getClass().getName(),
                query instanceof BoolQueryBuilder);
        return ((BoolQueryBuilder) query)
                .filter().stream()
                        .map(TermQueryBuilder.class::cast)
                        .map(term -> term.fieldName() + "=" + term.value())
                        .collect(Collectors.toList());
    }

    private static void assertUpdatesTheLogTypeOfTheSpace(String space) {
        FakeClient fake =
                new FakeClient(
                        WTransportIndexIntegrationActionTests.hits("log-type-of-" + space), null, null);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, space, RestRequest.Method.PUT);

        assertEquals(1, fake.searches.size());
        SearchRequest search = fake.searches.get(0);
        assertArrayEquals(new String[] {LogTypeService.LOG_TYPE_INDEX}, search.indices());
        assertEquals(
                List.of(
                        "document.id=" + WTransportIndexIntegrationActionTests.INTEGRATION_ID,
                        "space.keyword=" + space),
                WTransportIndexIntegrationActionTests.termFilters(search));
        assertEquals(Preference.PRIMARY_FIRST.type(), search.preference());
        assertEquals("asks for two hits, to tell duplicates", 2, search.source().size());

        assertEquals(1, fake.logTypeRequests.size());
        IndexCustomLogTypeRequest sent = fake.logTypeRequests.get(0);
        assertEquals(RestRequest.Method.PUT, sent.getMethod());
        assertEquals("log-type-of-" + space, sent.getLogTypeId());
        assertEquals("log-type-of-" + space, sent.getCustomLogType().getId());
        assertEquals(space, sent.getCustomLogType().getSpace());
        assertEquals("Second revision", sent.getCustomLogType().getDescription());
        assertEquals(
                WTransportIndexIntegrationActionTests.INTEGRATION_ID,
                sent.getCustomLogType().getDocumentId());

        assertNull(outcome.failure.get());
        assertEquals("log-type-of-" + space, outcome.response.get().getId());
    }

    /** An update promoted to test updates the log type test already holds. */
    public void testUpdateInTestUpdatesTheLogTypeOfTest() {
        WTransportIndexIntegrationActionTests.assertUpdatesTheLogTypeOfTheSpace("test");
    }

    /** An update promoted to custom updates the log type custom already holds. */
    public void testUpdateInCustomUpdatesTheLogTypeOfCustom() {
        WTransportIndexIntegrationActionTests.assertUpdatesTheLogTypeOfTheSpace("custom");
    }

    private static void assertCreatesTheLogType(FakeClient fake, Outcome outcome) {
        assertEquals(1, fake.logTypeRequests.size());
        IndexCustomLogTypeRequest sent = fake.logTypeRequests.get(0);
        assertEquals(RestRequest.Method.POST, sent.getMethod());
        assertNotEquals(WTransportIndexIntegrationActionTests.INTEGRATION_ID, sent.getLogTypeId());
        assertEquals(sent.getLogTypeId(), sent.getCustomLogType().getId());
        assertEquals("test", sent.getCustomLogType().getSpace());
        assertNull(outcome.failure.get());
        assertNotNull(outcome.response.get());
    }

    /** An update of a space that holds no log type for the integration creates it there. */
    public void testUpdateWithoutALogTypeInTheSpaceCreatesIt() {
        FakeClient fake = new FakeClient(WTransportIndexIntegrationActionTests.hits(), null, null);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, "test", RestRequest.Method.PUT);

        assertEquals(1, fake.searches.size());
        WTransportIndexIntegrationActionTests.assertCreatesTheLogType(fake, outcome);
    }

    /** Without a log type index there is nothing to update: the log type is created. */
    public void testUpdateWithoutTheLogTypeIndexCreatesIt() {
        FakeClient fake =
                new FakeClient(null, new IndexNotFoundException(LogTypeService.LOG_TYPE_INDEX), null);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, "test", RestRequest.Method.PUT);

        WTransportIndexIntegrationActionTests.assertCreatesTheLogType(fake, outcome);
    }

    /** A lookup that fails for any other reason fails the update, and nothing is written. */
    public void testFailedLookupFailsTheUpdate() {
        OpenSearchStatusException denied =
                new OpenSearchStatusException("invented denial", RestStatus.FORBIDDEN);
        FakeClient fake = new FakeClient(null, denied, null);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, "custom", RestRequest.Method.PUT);

        assertTrue(fake.logTypeRequests.isEmpty());
        assertNull(outcome.response.get());
        assertSame(denied, outcome.failure.get());
    }

    /** A failure of the log type update reaches the caller. */
    public void testFailedUpdateReachesTheListener() {
        OpenSearchStatusException refused =
                new OpenSearchStatusException("invented refusal", RestStatus.BAD_REQUEST);
        FakeClient fake =
                new FakeClient(
                        WTransportIndexIntegrationActionTests.hits("log-type-of-test"), null, refused);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, "test", RestRequest.Method.PUT);

        assertEquals(1, fake.logTypeRequests.size());
        assertNull(outcome.response.get());
        assertSame(refused, outcome.failure.get());
    }

    /** In draft the log type's id is the integration's id, so an update needs no lookup. */
    public void testUpdateInDraftUsesTheIntegrationId() {
        FakeClient fake = new FakeClient(null, null, null);

        WTransportIndexIntegrationActionTests.run(fake, "draft", RestRequest.Method.PUT);

        assertTrue(fake.searches.isEmpty());
        assertEquals(1, fake.logTypeRequests.size());
        assertEquals(RestRequest.Method.PUT, fake.logTypeRequests.get(0).getMethod());
        assertEquals(
                WTransportIndexIntegrationActionTests.INTEGRATION_ID,
                fake.logTypeRequests.get(0).getLogTypeId());
    }

    /**
     * A creation outside draft takes a fresh id, so that it does not collide with the draft log type,
     * and needs no lookup.
     */
    public void testCreateOutsideDraftUsesAFreshId() {
        FakeClient fake = new FakeClient(null, null, null);

        WTransportIndexIntegrationActionTests.run(fake, "test", RestRequest.Method.POST);

        assertTrue(fake.searches.isEmpty());
        assertEquals(1, fake.logTypeRequests.size());
        assertEquals(RestRequest.Method.POST, fake.logTypeRequests.get(0).getMethod());
        assertNotEquals(
                WTransportIndexIntegrationActionTests.INTEGRATION_ID,
                fake.logTypeRequests.get(0).getLogTypeId());
    }

    /**
     * If a space holds two log types for one integration, the update goes to the first one found and
     * still answers once.
     */
    public void testUpdateWithDuplicateLogTypesUpdatesTheFirst() {
        FakeClient fake =
                new FakeClient(
                        WTransportIndexIntegrationActionTests.hits("first-log-type", "second-log-type"),
                        null,
                        null);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, "custom", RestRequest.Method.PUT);

        assertEquals(1, fake.logTypeRequests.size());
        assertEquals(RestRequest.Method.PUT, fake.logTypeRequests.get(0).getMethod());
        assertEquals("first-log-type", fake.logTypeRequests.get(0).getLogTypeId());
        assertNull(outcome.failure.get());
    }

    /** A missing log type index reported from another node is unwrapped and handled the same way. */
    public void testUpdateWithoutTheLogTypeIndexOnAnotherNodeCreatesIt() {
        FakeClient fake =
                new FakeClient(
                        null,
                        new RemoteTransportException(
                                "invented remote failure",
                                new IndexNotFoundException(LogTypeService.LOG_TYPE_INDEX)),
                        null);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, "test", RestRequest.Method.PUT);

        WTransportIndexIntegrationActionTests.assertCreatesTheLogType(fake, outcome);
    }

    /** When the log type that was missing cannot be created either, the caller gets that failure. */
    public void testFailedCreateOfAMissingLogTypeReachesTheListener() {
        OpenSearchStatusException refused =
                new OpenSearchStatusException("invented refusal", RestStatus.INTERNAL_SERVER_ERROR);
        FakeClient fake = new FakeClient(WTransportIndexIntegrationActionTests.hits(), null, refused);

        Outcome outcome =
                WTransportIndexIntegrationActionTests.run(fake, "test", RestRequest.Method.PUT);

        assertEquals(1, fake.logTypeRequests.size());
        assertEquals(RestRequest.Method.POST, fake.logTypeRequests.get(0).getMethod());
        assertNull(outcome.response.get());
        assertSame(refused, outcome.failure.get());
    }

    /**
     * An update without a document id has no log type to be matched to: it is refused with a 400 in
     * every custom space, and nothing is searched or written.
     */
    public void testUpdateWithoutADocumentIdIsRefused() {
        for (String space : List.of("draft", "test", "custom")) {
            FakeClient fake = new FakeClient(null, null, null);

            Outcome outcome =
                    WTransportIndexIntegrationActionTests.run(fake, space, RestRequest.Method.PUT, null);

            assertTrue(space, fake.searches.isEmpty());
            assertTrue(space, fake.logTypeRequests.isEmpty());
            assertNull(space, outcome.response.get());
            assertEquals(
                    space,
                    RestStatus.BAD_REQUEST,
                    ((OpenSearchStatusException) outcome.failure.get()).status());
        }
    }

    /** A creation in draft takes the integration's id, with no lookup. */
    public void testCreateInDraftUsesTheIntegrationId() {
        FakeClient fake = new FakeClient(null, null, null);

        WTransportIndexIntegrationActionTests.run(fake, "draft", RestRequest.Method.POST);

        assertTrue(fake.searches.isEmpty());
        assertEquals(1, fake.logTypeRequests.size());
        assertEquals(RestRequest.Method.POST, fake.logTypeRequests.get(0).getMethod());
        assertEquals(
                WTransportIndexIntegrationActionTests.INTEGRATION_ID,
                fake.logTypeRequests.get(0).getLogTypeId());
    }

    /**
     * A standard integration is indexed directly under its id, for a creation and an update alike,
     * without the lookup or the custom log type action.
     */
    public void testStandardIntegrationIsIndexedUnderItsId() {
        for (RestRequest.Method method : List.of(RestRequest.Method.POST, RestRequest.Method.PUT)) {
            FakeClient fake = new FakeClient(null, null, null);

            Outcome outcome = WTransportIndexIntegrationActionTests.run(fake, "standard", method);

            assertTrue(method.name(), fake.searches.isEmpty());
            assertTrue(method.name(), fake.logTypeRequests.isEmpty());
            assertEquals(method.name(), 1, fake.indexRequests.size());
            IndexRequest sent = fake.indexRequests.get(0);
            assertEquals(LogTypeService.LOG_TYPE_INDEX, sent.index());
            assertEquals(WTransportIndexIntegrationActionTests.INTEGRATION_ID, sent.id());
            assertNull(outcome.failure.get());
            assertNotNull(outcome.response.get());
        }
    }

    /** Indexes a standard integration that fails, and returns the lines logged at WARN or above. */
    private static List<String> visibleWhenTheIndexingFails(Exception failure) {
        FakeClient fake = new FakeClient(null, null, null);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<IndexResponse>>getArgument(1).onFailure(failure);
                            return null;
                        })
                .when(fake.client)
                .index(any(IndexRequest.class), any());
        try (CapturedLevels logs = new CapturedLevels(WTransportIndexIntegrationAction.class)) {
            Outcome outcome =
                    WTransportIndexIntegrationActionTests.run(fake, "standard", RestRequest.Method.POST);
            assertSame("the caller still gets the failure", failure, outcome.failure.get());
            return logs.visible();
        }
    }

    /** An integration of the synchronization cut by this node stopping is not an error. */
    public void testStandardIntegrationCutByTheNodeStopping() {
        Exception closed = new NodeClosedException((DiscoveryNode) null);
        assertEquals(
                List.of("Error indexing Wazuh integration: "),
                WTransportIndexIntegrationActionTests.visibleWhenTheIndexingFails(closed));
        NodeShutdownTests.stopNode();
        try {
            assertEquals(
                    List.of(), WTransportIndexIntegrationActionTests.visibleWhenTheIndexingFails(closed));
        } finally {
            NodeShutdown.watch(NodeShutdownTests.idleComponent());
        }
    }
}
