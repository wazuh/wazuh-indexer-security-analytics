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
package org.opensearch.securityanalytics.correlation;

import org.opensearch.Version;
import org.opensearch.action.FailedNodeException;
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest;
import org.opensearch.action.support.clustermanager.AcknowledgedResponse;
import org.opensearch.cluster.ClusterChangedEvent;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.DataStream;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.io.stream.BytesStreamOutput;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.Index;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusAction;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusResponse;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.Scheduler;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.ActionNotFoundTransportException;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;
import org.junit.Assert;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.function.Function;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class EventsWriteBlockTests extends OpenSearchTestCase {

    private static final String STREAM = "wazuh-events-v5-system-activity";
    private static final String FIRST = ".ds-" + EventsWriteBlockTests.STREAM + "-000001";
    private static final String SECOND = ".ds-" + EventsWriteBlockTests.STREAM + "-000002";
    private static final String FINDINGS = "wazuh-findings-v5-system-activity";
    private static final String BLOCK_KEY = IndexMetadata.INDEX_BLOCKS_WRITE_SETTING.getKey();
    private static final String MARKER_KEY =
            SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_BLOCK.getKey();

    private final List<UpdateSettingsRequest> updates = new ArrayList<>();
    private final List<ActionListener<AcknowledgedResponse>> updateListeners = new ArrayList<>();
    private final List<ActionListener<EventsBackpressureStatusResponse>> statusRequests =
            new ArrayList<>();
    private final List<Runnable> checks = new ArrayList<>();
    private final List<Runnable> delayed = new ArrayList<>();
    private Scheduler.Cancellable checkHandle;
    private ClusterSettings clusterSettings;
    private DiscoveryNode localNode;
    private DiscoveryNode otherNode;
    private ClusterState previous;
    private EventsWriteBlock eventsWriteBlock;

    /**
     * Builds an {@link EventsWriteBlock} on this fixture's client, cluster service and thread pool.
     */
    private Function<Settings, EventsWriteBlock> newEventsWriteBlock;

    @Override
    @SuppressWarnings("unchecked")
    public void setUp() throws Exception {
        super.setUp();
        this.localNode =
                new DiscoveryNode(
                        "node-1", OpenSearchTestCase.buildNewFakeTransportAddress(), Version.CURRENT);
        this.otherNode =
                new DiscoveryNode(
                        "node-2", OpenSearchTestCase.buildNewFakeTransportAddress(), Version.CURRENT);
        this.previous = ClusterState.EMPTY_STATE;

        Client client = mock(Client.class);
        AdminClient admin = mock(AdminClient.class);
        IndicesAdminClient indices = mock(IndicesAdminClient.class);
        when(client.admin()).thenReturn(admin);
        when(admin.indices()).thenReturn(indices);
        doAnswer(
                        inv -> {
                            this.updates.add(inv.getArgument(0));
                            this.updateListeners.add(inv.getArgument(1));
                            return null;
                        })
                .when(indices)
                .updateSettings(any(UpdateSettingsRequest.class), any());
        doAnswer(
                        inv -> {
                            this.statusRequests.add(inv.getArgument(2));
                            return null;
                        })
                .when(client)
                .execute(eq(EventsBackpressureStatusAction.INSTANCE), any(), any());

        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        ExecutorService generic = mock(ExecutorService.class);
        doAnswer(
                        inv -> {
                            ((Runnable) inv.getArgument(0)).run();
                            return null;
                        })
                .when(generic)
                .execute(any());
        when(threadPool.generic()).thenReturn(generic);
        this.checkHandle = mock(Scheduler.Cancellable.class);
        when(threadPool.scheduleWithFixedDelay(any(), any(), anyString()))
                .thenAnswer(
                        inv -> {
                            this.checks.add(inv.getArgument(0));
                            return this.checkHandle;
                        });
        when(threadPool.schedule(any(), any(), anyString()))
                .thenAnswer(
                        inv -> {
                            this.delayed.add(inv.getArgument(0));
                            return mock(Scheduler.ScheduledCancellable.class);
                        });

        Settings nodeSettings =
                Settings.builder()
                        .put(SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS.getKey(), 10)
                        .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.getKey(), true)
                        .build();
        this.clusterSettings =
                new ClusterSettings(
                        nodeSettings,
                        Set.of(
                                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED,
                                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_HIGH_WATERMARK_PERCENT,
                                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_LOW_WATERMARK_PERCENT));
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.getClusterSettings()).thenReturn(this.clusterSettings);

        this.newEventsWriteBlock =
                settings ->
                        new EventsWriteBlock(
                                settings,
                                client,
                                clusterService,
                                threadPool,
                                new IndexNameExpressionResolver(new ThreadContext(Settings.EMPTY)));
        this.eventsWriteBlock = this.newEventsWriteBlock.apply(nodeSettings);
    }

    /** Without a value for the switch, a full backlog neither holds the block nor applies it. */
    public void testDefaultSettings_fullBacklogLeavesEventsWritable() {
        this.eventsWriteBlock =
                this.newEventsWriteBlock.apply(
                        Settings.builder()
                                .put(SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS.getKey(), 10)
                                .build());
        this.publish(false, EventsWriteBlockTests.open(FIRST));

        this.eventsWriteBlock.onBacklog(10, 10);

        Assert.assertFalse(this.eventsWriteBlock.isHolding());
        Assert.assertTrue(this.updates.isEmpty());
    }

    /** A node whose backlog fills blocks the events indices that have no block, with the marker. */
    public void testFullBacklog_blocksTheEventsIndicesWithoutABlock() {
        this.publish(
                false, EventsWriteBlockTests.open(FIRST), EventsWriteBlockTests.blockedElsewhere(SECOND));

        this.eventsWriteBlock.onBacklog(10, 10);

        Assert.assertTrue(this.eventsWriteBlock.isHolding());
        Assert.assertEquals(1, this.updates.size());
        UpdateSettingsRequest update = this.updates.get(0);
        Assert.assertEquals(List.of(FIRST), Arrays.asList(update.indices()));
        Assert.assertEquals("true", update.settings().get(BLOCK_KEY));
        Assert.assertEquals("true", update.settings().get(MARKER_KEY));
    }

    /** A full backlog sends no update while every events index already has a write block. */
    public void testFullBacklog_everyIndexBlocked_sendsNoUpdate() {
        this.publish(
                false,
                EventsWriteBlockTests.blockedHere(FIRST),
                EventsWriteBlockTests.blockedElsewhere(SECOND));

        this.eventsWriteBlock.onBacklog(10, 10);

        Assert.assertTrue(this.eventsWriteBlock.isHolding());
        Assert.assertTrue(this.updates.isEmpty());
    }

    /** Below the high watermark a node does not hold the block. */
    public void testBacklogBelowHighWatermark_doesNotHold() {
        this.publish(false, EventsWriteBlockTests.open(FIRST));

        this.eventsWriteBlock.onBacklog(9, 10);

        Assert.assertFalse(this.eventsWriteBlock.isHolding());
        Assert.assertTrue(this.updates.isEmpty());
    }

    /**
     * Issue #2209: another node lifts the block while this node's backlog is still above the low
     * watermark. This node applies the block again as soon as it sees it lifted.
     */
    public void testBlockLiftedWhileHeld_isAppliedAgain() {
        this.publish(false, EventsWriteBlockTests.open(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);
        this.updateListeners.get(0).onResponse(new AcknowledgedResponse(true));
        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        this.eventsWriteBlock.onBacklog(8, 10);
        Assert.assertEquals(1, this.updates.size());

        this.publish(false, EventsWriteBlockTests.open(FIRST));

        Assert.assertTrue(this.eventsWriteBlock.isHolding());
        Assert.assertEquals(2, this.updates.size());
        Assert.assertEquals(List.of(FIRST), Arrays.asList(this.updates.get(1).indices()));
        Assert.assertEquals("true", this.updates.get(1).settings().get(BLOCK_KEY));
    }

    /** The write index of a rollover made while the block is held is blocked too. */
    public void testRolloverWhileHeld_blocksTheNewWriteIndex() {
        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);
        Assert.assertTrue(this.updates.isEmpty());

        this.publish(
                false, EventsWriteBlockTests.blockedHere(FIRST), EventsWriteBlockTests.open(SECOND));

        Assert.assertEquals(1, this.updates.size());
        Assert.assertEquals(List.of(SECOND), Arrays.asList(this.updates.get(0).indices()));
    }

    /**
     * Issue #2209: a node whose backlog falls to the low watermark keeps the block while another node
     * holds it.
     */
    public void testBacklogAtLowWatermark_otherNodeHolds_keepsTheBlock() {
        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);

        this.eventsWriteBlock.onBacklog(6, 10);

        Assert.assertFalse(this.eventsWriteBlock.isHolding());
        Assert.assertEquals(1, this.statusRequests.size());
        this.statusRequests.get(0).onResponse(this.status(false, true));
        Assert.assertTrue(this.updates.isEmpty());
    }

    /** The last node to stop holding the block lifts it, from the indices it marked only. */
    public void testLastHolder_liftsOnlyTheMarkedIndices() {
        this.publish(
                false,
                EventsWriteBlockTests.blockedHere(FIRST),
                EventsWriteBlockTests.blockedElsewhere(SECOND));
        this.eventsWriteBlock.onBacklog(10, 10);

        this.eventsWriteBlock.onBacklog(6, 10);
        this.statusRequests.get(0).onResponse(this.status(false, false));

        Assert.assertEquals(1, this.updates.size());
        UpdateSettingsRequest lift = this.updates.get(0);
        Assert.assertEquals(List.of(FIRST), Arrays.asList(lift.indices()));
        Assert.assertTrue(lift.settings().keySet().containsAll(Set.of(BLOCK_KEY, MARKER_KEY)));
        Assert.assertNull(lift.settings().get(BLOCK_KEY));
        Assert.assertNull(lift.settings().get(MARKER_KEY));
    }

    /** A node that does not answer may still hold the block, so the block stays. */
    public void testUnansweredNode_keepsTheBlock() {
        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);

        this.eventsWriteBlock.onBacklog(0, 10);
        this.statusRequests
                .get(0)
                .onResponse(
                        this.status(
                                List.of(
                                        new FailedNodeException(
                                                "node-2", "timed out", new RuntimeException("timed out"))),
                                false));

        Assert.assertTrue(this.updates.isEmpty());
    }

    /**
     * An older node without the status action, during a rolling upgrade, does not keep the block in
     * place.
     */
    public void testNodeWithoutStatusAction_doesNotKeepTheBlock() {
        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);

        this.eventsWriteBlock.onBacklog(0, 10);
        this.statusRequests
                .get(0)
                .onResponse(
                        this.status(
                                List.of(
                                        new FailedNodeException(
                                                "node-2",
                                                "no handler",
                                                new ActionNotFoundTransportException(
                                                        EventsBackpressureStatusAction.NAME + "[n]"))),
                                false));

        Assert.assertEquals(1, this.updates.size());
        Assert.assertNull(this.updates.get(0).settings().get(BLOCK_KEY));
    }

    /**
     * A block whose holder restarted or left the cluster has no node left to lift it: the elected
     * cluster manager lifts it on its periodic check.
     */
    public void testBlockNoNodeHolds_isLiftedByTheClusterManager() {
        this.publish(true, EventsWriteBlockTests.blockedHere(FIRST));
        Assert.assertEquals(1, this.checks.size());

        this.checks.get(0).run();
        this.statusRequests.get(0).onResponse(this.status(false, false));

        Assert.assertFalse(this.eventsWriteBlock.isHolding());
        Assert.assertEquals(1, this.updates.size());
        Assert.assertEquals(List.of(FIRST), Arrays.asList(this.updates.get(0).indices()));
        Assert.assertNull(this.updates.get(0).settings().get(BLOCK_KEY));
    }

    /** The periodic check runs only on the elected cluster manager. */
    public void testPeriodicCheck_runsOnlyOnTheClusterManager() {
        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        Assert.assertTrue(this.checks.isEmpty());

        this.publish(true, EventsWriteBlockTests.blockedHere(FIRST));
        this.publish(true, EventsWriteBlockTests.blockedHere(FIRST));
        Assert.assertEquals(1, this.checks.size());

        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        verify(this.checkHandle).cancel();
    }

    /** Without a block applied here, the periodic check asks nothing and lifts nothing. */
    public void testPeriodicCheck_noMarkedIndex_asksNothing() {
        this.publish(true, EventsWriteBlockTests.blockedElsewhere(FIRST));

        this.checks.get(0).run();

        Assert.assertTrue(this.statusRequests.isEmpty());
        Assert.assertTrue(this.updates.isEmpty());
    }

    /** Disabling the backpressure releases this node's hold on the block. */
    public void testDisabling_releasesTheBlock() {
        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);

        this.clusterSettings.applySettings(
                Settings.builder()
                        .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.getKey(), false)
                        .build());
        this.statusRequests.get(0).onResponse(this.status(false, false));

        Assert.assertFalse(this.eventsWriteBlock.isHolding());
        Assert.assertEquals(1, this.updates.size());
        Assert.assertNull(this.updates.get(0).settings().get(BLOCK_KEY));
    }

    /** A failed update is not sent again for every finding, but after a delay. */
    public void testFailedApply_isRetriedAfterADelay() {
        this.publish(false, EventsWriteBlockTests.open(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);
        this.updateListeners.get(0).onFailure(new RuntimeException("cluster manager not available"));

        this.eventsWriteBlock.onBacklog(10, 10);
        Assert.assertEquals(1, this.updates.size());

        this.delayed.forEach(Runnable::run);
        this.eventsWriteBlock.onBacklog(10, 10);
        Assert.assertEquals(2, this.updates.size());
    }

    /** A backlog that drains while the block is being applied lifts it once the update lands. */
    public void testBacklogDrainedDuringApply_liftsOnceApplied() {
        this.publish(false, EventsWriteBlockTests.open(FIRST));
        this.eventsWriteBlock.onBacklog(10, 10);
        this.eventsWriteBlock.onBacklog(6, 10);
        Assert.assertTrue(this.statusRequests.isEmpty());

        this.publish(false, EventsWriteBlockTests.blockedHere(FIRST));
        this.updateListeners.get(0).onResponse(new AcknowledgedResponse(true));
        this.statusRequests.get(0).onResponse(this.status(false, false));

        Assert.assertEquals(2, this.updates.size());
        Assert.assertNull(this.updates.get(1).settings().get(BLOCK_KEY));
    }

    public void testNodeStatus_serializationRoundTrip() throws Exception {
        EventsBackpressureStatusResponse response = this.status(true, false);
        try (BytesStreamOutput out = new BytesStreamOutput()) {
            response.writeTo(out);
            EventsBackpressureStatusResponse read =
                    new EventsBackpressureStatusResponse(out.bytes().streamInput());
            Assert.assertEquals(2, read.getNodes().size());
            EventsBackpressureStatusResponse.NodeStatus first = read.getNodes().get(0);
            Assert.assertEquals("node-1", first.getNode().getId());
            Assert.assertTrue(first.isHolding());
            Assert.assertEquals(7, first.getPending());
            Assert.assertEquals(10, first.getMaxPending());
            Assert.assertFalse(read.getNodes().get(1).isHolding());
        }
    }

    /** The answers of both nodes: whether each holds the block. */
    private EventsBackpressureStatusResponse status(boolean localHolds, boolean otherHolds) {
        return new EventsBackpressureStatusResponse(
                new ClusterName("test"),
                List.of(
                        new EventsBackpressureStatusResponse.NodeStatus(this.localNode, localHolds, 7, 10),
                        new EventsBackpressureStatusResponse.NodeStatus(this.otherNode, otherHolds, 7, 10)),
                List.of());
    }

    /** The answer of the local node, with the other node failed. */
    private EventsBackpressureStatusResponse status(
            List<FailedNodeException> failures, boolean localHolds) {
        return new EventsBackpressureStatusResponse(
                new ClusterName("test"),
                List.of(new EventsBackpressureStatusResponse.NodeStatus(this.localNode, localHolds, 0, 10)),
                failures);
    }

    /**
     * Applies a cluster state with one events data stream backed by {@code backingIndices} and a
     * findings index, with the local node as the cluster manager or not.
     */
    private void publish(boolean localIsClusterManager, IndexMetadata... backingIndices) {
        Metadata.Builder metadata = Metadata.builder();
        List<Index> backing = new ArrayList<>();
        for (IndexMetadata index : backingIndices) {
            metadata.put(index, false);
            backing.add(index.getIndex());
        }
        metadata.put(new DataStream(STREAM, new DataStream.TimestampField("@timestamp"), backing));
        metadata.put(EventsWriteBlockTests.index(FINDINGS, Settings.EMPTY), false);
        DiscoveryNodes nodes =
                DiscoveryNodes.builder()
                        .add(this.localNode)
                        .add(this.otherNode)
                        .localNodeId(this.localNode.getId())
                        .clusterManagerNodeId(
                                localIsClusterManager ? this.localNode.getId() : this.otherNode.getId())
                        .build();
        ClusterState state =
                ClusterState.builder(new ClusterName("test")).metadata(metadata).nodes(nodes).build();
        this.eventsWriteBlock.clusterChanged(new ClusterChangedEvent("test", state, this.previous));
        this.previous = state;
    }

    private static IndexMetadata open(String name) {
        return EventsWriteBlockTests.index(name, Settings.builder().put("index.hidden", true).build());
    }

    private static IndexMetadata blockedHere(String name) {
        return EventsWriteBlockTests.index(
                name,
                Settings.builder()
                        .put("index.hidden", true)
                        .put(BLOCK_KEY, true)
                        .put(MARKER_KEY, true)
                        .build());
    }

    private static IndexMetadata blockedElsewhere(String name) {
        return EventsWriteBlockTests.index(
                name, Settings.builder().put("index.hidden", true).put(BLOCK_KEY, true).build());
    }

    private static IndexMetadata index(String name, Settings settings) {
        return IndexMetadata.builder(name)
                .settings(OpenSearchTestCase.settings(Version.CURRENT).put(settings))
                .numberOfShards(1)
                .numberOfReplicas(0)
                .build();
    }
}
