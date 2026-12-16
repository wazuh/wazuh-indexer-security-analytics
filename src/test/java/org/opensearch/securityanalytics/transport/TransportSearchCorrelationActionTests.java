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
import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.document.DocumentField;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.OpenSearchExecutors;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.action.CorrelatedFindingRequest;
import org.opensearch.securityanalytics.action.CorrelatedFindingResponse;
import org.opensearch.securityanalytics.util.CorrelationIndices;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.Assert;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link TransportSearchCorrelationAction}: the lookup of the finding decides
 * whether the correlated findings search goes on or answers that the finding is not found.
 */
public class TransportSearchCorrelationActionTests extends OpenSearchTestCase {

    private static final String FINDING_ID = "finding-that-does-not-exist";
    private static final String DETECTOR_TYPE = "windows";

    /** Records the searches the action sends, and answers them in order from a queue. */
    private static final class FakeClient {
        final Client client = mock(Client.class);
        final List<SearchRequest> searches = new ArrayList<>();
        final Deque<Object> answers = new ArrayDeque<>();

        @SuppressWarnings("unchecked")
        FakeClient() {
            ThreadPool threadPool = mock(ThreadPool.class);
            when(threadPool.executor(any(String.class)))
                    .thenReturn(OpenSearchExecutors.newDirectExecutorService());
            when(this.client.threadPool()).thenReturn(threadPool);
            doAnswer(
                            invocation -> {
                                this.searches.add(invocation.getArgument(0));
                                ActionListener<SearchResponse> listener = invocation.getArgument(1);
                                Object answer = this.answers.poll();
                                if (answer instanceof Exception) {
                                    listener.onFailure((Exception) answer);
                                    return null;
                                }
                                // The search action hands an exception thrown by onResponse back to
                                // the same listener's onFailure.
                                try {
                                    listener.onResponse((SearchResponse) answer);
                                } catch (Exception e) {
                                    listener.onFailure(e);
                                }
                                return null;
                            })
                    .when(this.client)
                    .search(any(SearchRequest.class), any(ActionListener.class));
        }
    }

    private static SearchResponse hits(SearchHit... hits) {
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits())
                .thenReturn(
                        new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 1.0f));
        return response;
    }

    /** Runs the action and checks that it answered its listener exactly once. */
    private static Object run(FakeClient fake) {
        TransportSearchCorrelationAction action =
                new TransportSearchCorrelationAction(
                        mock(TransportService.class),
                        fake.client,
                        mock(NamedXContentRegistry.class),
                        mock(ClusterService.class),
                        Settings.EMPTY,
                        mock(ActionFilters.class));
        AtomicReference<Object> outcome = new AtomicReference<>();
        AtomicInteger calls = new AtomicInteger();
        action.doExecute(
                mock(Task.class),
                new CorrelatedFindingRequest(
                        TransportSearchCorrelationActionTests.FINDING_ID,
                        TransportSearchCorrelationActionTests.DETECTOR_TYPE,
                        300000L,
                        10),
                ActionListener.<CorrelatedFindingResponse>wrap(
                        response -> {
                            calls.incrementAndGet();
                            outcome.set(response);
                        },
                        e -> {
                            calls.incrementAndGet();
                            outcome.set(e);
                        }));
        Assert.assertEquals("listener calls", 1, calls.get());
        return outcome.get();
    }

    /**
     * A finding id that the findings indices of the detector type do not hold answers 404, and
     * nothing else is searched.
     */
    public void testUnknownFindingIsNotFound() {
        FakeClient fake = new FakeClient();
        fake.answers.add(TransportSearchCorrelationActionTests.hits());

        Object outcome = TransportSearchCorrelationActionTests.run(fake);

        Assert.assertTrue(
                "expected an exception, got " + outcome, outcome instanceof OpenSearchException);
        OpenSearchException e = (OpenSearchException) outcome;
        Assert.assertEquals(
                "got " + e.getClass().getName() + ": " + e.getMessage(),
                RestStatus.NOT_FOUND,
                e.status());
        Assert.assertEquals(OpenSearchStatusException.class, e.getClass());
        Assert.assertEquals(
                "Finding with id finding-that-does-not-exist is not found for detector type windows",
                e.getMessage());
        Assert.assertEquals("no lookup after the finding search", 1, fake.searches.size());
        Assert.assertArrayEquals(
                new String[] {".opensearch-sap-windows-findings*"}, fake.searches.get(0).indices());
    }

    /** A finding that is found goes on to the lookup of the correlation scores. */
    public void testFoundFindingGoesOnToTheScoreLookup() {
        FakeClient fake = new FakeClient();
        fake.answers.add(
                TransportSearchCorrelationActionTests.hits(
                        new SearchHit(
                                0,
                                TransportSearchCorrelationActionTests.FINDING_ID,
                                Map.of("timestamp", new DocumentField("timestamp", List.of(1_000_000L))),
                                Map.of())));
        fake.answers.add(new OpenSearchStatusException("stop here", RestStatus.SERVICE_UNAVAILABLE));

        Object outcome = TransportSearchCorrelationActionTests.run(fake);

        Assert.assertEquals(2, fake.searches.size());
        Assert.assertArrayEquals(
                new String[] {CorrelationIndices.CORRELATION_METADATA_INDEX},
                fake.searches.get(1).indices());
        Assert.assertEquals(
                RestStatus.SERVICE_UNAVAILABLE, ((OpenSearchException) outcome).status());
    }
}
