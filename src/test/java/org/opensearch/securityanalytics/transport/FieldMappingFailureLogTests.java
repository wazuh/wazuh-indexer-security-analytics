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

import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.node.NodeClosedException;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.logtype.BuiltinLogTypeLoader;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.securityanalytics.util.CapturedLevels;
import org.opensearch.securityanalytics.util.NodeShutdown;
import org.opensearch.securityanalytics.util.NodeShutdownTests;
import org.opensearch.securityanalytics.util.RuleIndices;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.TestThreadPool;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.NodeNotConnectedException;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;
import org.junit.After;

import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import com.wazuh.securityanalytics.action.WIndexRuleRequest;
import com.wazuh.securityanalytics.action.WIndexRuleResponse;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Indexes a rule whose field mappings cannot be written, over the real {@link LogTypeService}. The
 * rule is answered as indexed either way, so the level of the two log lines is the only trace.
 */
public class FieldMappingFailureLogTests extends OpenSearchTestCase {

    private static final Exception CLOSED = new NodeClosedException((DiscoveryNode) null);

    @After
    public void resetShutdown() {
        NodeShutdown.watch(NodeShutdownTests.idleComponent());
    }

    private static void answer(Object response, org.mockito.invocation.InvocationOnMock invocation) {
        invocation.<ActionListener<Object>>getArgument(1).onResponse(response);
    }

    /**
     * Indexes a rule whose field mapping bulk fails with {@code cause}, and returns the ERROR lines
     * of the log type service followed by those of the rule action.
     */
    private List<List<String>> errorsWhenTheBulkFails(Exception cause) {
        Client client = mock(Client.class);
        SearchResponse noMappings = mock(SearchResponse.class);
        when(noMappings.getHits()).thenReturn(SearchHits.empty());
        GetResponse noRule = mock(GetResponse.class);
        BulkResponse failed =
                new BulkResponse(
                        new BulkItemResponse[] {
                            new BulkItemResponse(
                                    0,
                                    DocWriteRequest.OpType.INDEX,
                                    new BulkItemResponse.Failure("log-types", "id", cause))
                        },
                        1);
        doAnswer(
                        i -> {
                            answer(noRule, i);
                            return null;
                        })
                .when(client)
                .get(any(GetRequest.class), any());
        doAnswer(
                        i -> {
                            answer(noMappings, i);
                            return null;
                        })
                .when(client)
                .search(any(SearchRequest.class), any());
        doAnswer(
                        i -> {
                            answer(
                                    new IndexResponse(new ShardId("rules", "_na_", 0), "rule-id", 1, 1, 1, true), i);
                            return null;
                        })
                .when(client)
                .index(any(IndexRequest.class), any());
        doAnswer(
                        i -> {
                            answer(failed, i);
                            return null;
                        })
                .when(client)
                .bulk(any(BulkRequest.class), any());

        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.getSettings()).thenReturn(Settings.EMPTY);
        when(clusterService.getClusterSettings())
                .thenReturn(
                        new ClusterSettings(
                                Settings.EMPTY, Set.of(SecurityAnalyticsSettings.DEFAULT_MAPPING_SCHEMA)));
        LogTypeService logTypeService =
                new LogTypeService(
                        client, clusterService, NamedXContentRegistry.EMPTY, mock(BuiltinLogTypeLoader.class)) {
                    @Override
                    public void ensureConfigIndexIsInitialized(ActionListener<Void> listener) {
                        listener.onResponse(null);
                    }
                };
        ThreadPool threadPool = new TestThreadPool(this.getTestName());
        try (CapturedLevels service = new CapturedLevels(LogTypeService.class);
                CapturedLevels action = new CapturedLevels(WTransportIndexRuleAction.class)) {
            RuleIndices ruleIndices = mock(RuleIndices.class);
            when(ruleIndices.getThreadPool()).thenReturn(threadPool);
            when(ruleIndices.ruleIndexExists(true)).thenReturn(true);
            PlainActionFuture<WIndexRuleResponse> future = new PlainActionFuture<>();
            new WTransportIndexRuleAction(
                            mock(TransportService.class),
                            client,
                            new ActionFilters(Collections.emptySet()),
                            logTypeService,
                            ruleIndices,
                            NamedXContentRegistry.EMPTY)
                    .doExecute(
                            null,
                            new WIndexRuleRequest(
                                    "rule-id",
                                    WriteRequest.RefreshPolicy.IMMEDIATE,
                                    "test",
                                    RestRequest.Method.POST,
                                    "title: test rule\n"
                                            + "id: 7d3c2b1a-4e5f-4a6b-9c8d-1e2f3a4b5c6d\n"
                                            + "status: test\n"
                                            + "level: low\n"
                                            + "logsource:\n"
                                            + "  product: test\n"
                                            + "detection:\n"
                                            + "  sel:\n"
                                            + "    event.action: login\n"
                                            + "  condition: sel\n",
                                    false,
                                    "document-id",
                                    "standard"),
                            future);
            assertNotNull("the rule is still indexed", future.actionGet(10, TimeUnit.SECONDS));
            return List.of(service.visible(), action.visible());
        } finally {
            ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS);
        }
    }

    /** Field mappings cut by this node stopping are written again by the sync of the next start. */
    public void testBulkCutByTheNodeStoppingIsNotAnError() {
        NodeShutdownTests.stopNode();

        assertEquals(List.of(List.of(), List.of()), this.errorsWhenTheBulkFails(CLOSED));
    }

    /**
     * While this node runs, nothing writes them again, so it is an error even when what failed is a
     * peer that is closing or has left, and the line says why.
     */
    public void testBulkFailuresOfARunningNodeAreErrors() {
        for (Exception cause :
                List.of(
                        new IllegalArgumentException("mapping"),
                        new NodeNotConnectedException(null, "Node not connected"),
                        CLOSED)) {
            List<List<String>> errors = this.errorsWhenTheBulkFails(cause);
            assertEquals(1, errors.get(0).size());
            assertTrue(errors.get(0).get(0), errors.get(0).get(0).contains(cause.getMessage()));
            assertEquals(1, errors.get(1).size());
        }
    }
}
