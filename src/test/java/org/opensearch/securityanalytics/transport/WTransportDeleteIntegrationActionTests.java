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
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.TermQueryBuilder;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.action.DeleteCustomLogTypeAction;
import org.opensearch.securityanalytics.action.DeleteCustomLogTypeRequest;
import org.opensearch.securityanalytics.action.DeleteCustomLogTypeResponse;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import com.wazuh.securityanalytics.action.WDeleteIntegrationRequest;
import com.wazuh.securityanalytics.action.WDeleteIntegrationResponse;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link WTransportDeleteIntegrationAction}: a delete that names the integration and
 * its space removes the log type that space holds for it, found by {@code document.id} and space.
 */
public class WTransportDeleteIntegrationActionTests extends OpenSearchTestCase {

    private static final String INTEGRATION_ID = "integration-1";

    /** Records the lookups and deletes the action sends, and answers them. */
    private static final class FakeClient {
        final Client client = mock(Client.class);
        final List<SearchRequest> searches = new ArrayList<>();
        final List<String> deletedLogTypeIds = new ArrayList<>();

        @SuppressWarnings("unchecked")
        FakeClient(String... logTypeIds) {
            doAnswer(
                            invocation -> {
                                this.searches.add(invocation.getArgument(0));
                                invocation
                                        .<ActionListener<SearchResponse>>getArgument(1)
                                        .onResponse(WTransportDeleteIntegrationActionTests.hits(logTypeIds));
                                return null;
                            })
                    .when(this.client)
                    .search(any(SearchRequest.class), any(ActionListener.class));
            doAnswer(
                            invocation -> {
                                DeleteCustomLogTypeRequest request = invocation.getArgument(1);
                                this.deletedLogTypeIds.add(request.getLogTypeId());
                                invocation
                                        .<ActionListener<DeleteCustomLogTypeResponse>>getArgument(2)
                                        .onResponse(
                                                new DeleteCustomLogTypeResponse(request.getLogTypeId(), 2L, RestStatus.OK));
                                return null;
                            })
                    .when(this.client)
                    .execute(eq(DeleteCustomLogTypeAction.INSTANCE), any(), any());
        }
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

    /** Runs the action and checks that it answered its listener exactly once. */
    private static AtomicReference<Object> run(FakeClient fake, WDeleteIntegrationRequest request) {
        WTransportDeleteIntegrationAction action =
                new WTransportDeleteIntegrationAction(
                        mock(TransportService.class), fake.client, mock(ActionFilters.class));
        AtomicReference<Object> outcome = new AtomicReference<>();
        AtomicInteger calls = new AtomicInteger();
        action.doExecute(
                mock(Task.class),
                request,
                ActionListener.<WDeleteIntegrationResponse>wrap(
                        response -> {
                            calls.incrementAndGet();
                            outcome.set(response);
                        },
                        e -> {
                            calls.incrementAndGet();
                            outcome.set(e);
                        }));
        assertEquals("listener calls", 1, calls.get());
        return outcome;
    }

    private static WDeleteIntegrationRequest inSpace(String space) {
        return new WDeleteIntegrationRequest(
                WTransportDeleteIntegrationActionTests.INTEGRATION_ID,
                WriteRequest.RefreshPolicy.IMMEDIATE,
                WTransportDeleteIntegrationActionTests.INTEGRATION_ID,
                space);
    }

    /**
     * The log type of the space is looked up by document id and space, on the primary first, and that
     * log type is deleted.
     */
    public void testDeleteRemovesTheLogTypeOfTheSpace() {
        FakeClient fake = new FakeClient("log-type-of-custom");

        AtomicReference<Object> outcome =
                WTransportDeleteIntegrationActionTests.run(
                        fake, WTransportDeleteIntegrationActionTests.inSpace("custom"));

        assertEquals(1, fake.searches.size());
        SearchRequest search = fake.searches.get(0);
        assertArrayEquals(new String[] {LogTypeService.LOG_TYPE_INDEX}, search.indices());
        assertEquals(Preference.PRIMARY_FIRST.type(), search.preference());
        assertEquals(
                List.of(
                        "document.id=" + WTransportDeleteIntegrationActionTests.INTEGRATION_ID,
                        "space.keyword=custom"),
                ((BoolQueryBuilder) search.source().query())
                        .filter().stream()
                                .map(TermQueryBuilder.class::cast)
                                .map(term -> term.fieldName() + "=" + term.value())
                                .collect(Collectors.toList()));
        assertEquals(List.of("log-type-of-custom"), fake.deletedLogTypeIds);
        assertEquals("log-type-of-custom", ((WDeleteIntegrationResponse) outcome.get()).getId());
    }

    /** A space with no log type for the integration answers 404, and nothing is deleted. */
    public void testDeleteWithoutALogTypeInTheSpaceIsNotFound() {
        FakeClient fake = new FakeClient();

        AtomicReference<Object> outcome =
                WTransportDeleteIntegrationActionTests.run(
                        fake, WTransportDeleteIntegrationActionTests.inSpace("test"));

        assertTrue(fake.deletedLogTypeIds.isEmpty());
        assertEquals(RestStatus.NOT_FOUND, ((OpenSearchStatusException) outcome.get()).status());
    }

    /** If a space holds two log types for the integration, the first one found is deleted. */
    public void testDeleteWithDuplicateLogTypesDeletesTheFirst() {
        FakeClient fake = new FakeClient("first-log-type", "second-log-type");

        WTransportDeleteIntegrationActionTests.run(
                fake, WTransportDeleteIntegrationActionTests.inSpace("test"));

        assertEquals(List.of("first-log-type"), fake.deletedLogTypeIds);
    }

    /** A delete that names the log type itself needs no lookup. */
    public void testDeleteByLogTypeIdNeedsNoLookup() {
        FakeClient fake = new FakeClient();

        WTransportDeleteIntegrationActionTests.run(
                fake, new WDeleteIntegrationRequest("log-type-id", WriteRequest.RefreshPolicy.IMMEDIATE));

        assertTrue(fake.searches.isEmpty());
        assertEquals(List.of("log-type-id"), fake.deletedLogTypeIds);
    }
}
