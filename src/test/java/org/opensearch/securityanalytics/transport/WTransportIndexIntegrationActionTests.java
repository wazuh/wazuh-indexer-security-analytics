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
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.TermQueryBuilder;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeAction;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeRequest;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeResponse;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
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
        }
    }

    /** The outcome the action reported to its listener. */
    private static final class Outcome {
        final AtomicReference<WIndexIntegrationResponse> response = new AtomicReference<>();
        final AtomicReference<Exception> failure = new AtomicReference<>();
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
                        WTransportIndexIntegrationActionTests.INTEGRATION_ID);
        Outcome outcome = new Outcome();
        action.doExecute(
                mock(Task.class),
                new WIndexIntegrationRequest(
                        WTransportIndexIntegrationActionTests.INTEGRATION_ID,
                        WriteRequest.RefreshPolicy.IMMEDIATE,
                        method,
                        integration),
                ActionListener.wrap(outcome.response::set, outcome.failure::set));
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
}
