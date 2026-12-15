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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.action.FailedNodeException;
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.action.support.clustermanager.AcknowledgedResponse;
import org.opensearch.cluster.ClusterChangedEvent;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.ClusterStateListener;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusAction;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusRequest;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusResponse;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.securityanalytics.util.IndexUtils;
import org.opensearch.threadpool.Scheduler;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.ActionNotFoundTransportException;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Write-blocks the events indices while the correlation backlog of any node needs it, so no new
 * events (and therefore no new findings) are ingested and the backlogs can drain.
 *
 * <p>The write block is an index setting, so it applies to the whole cluster, while each node only
 * knows its own correlation backlog. Each node therefore keeps its own holding state: it starts to
 * hold the block when its backlog reaches the high watermark and stops when the backlog falls to
 * the low watermark. Then:
 *
 * <ul>
 *   <li>A node that holds the block applies it to every events index that has none, whenever it
 *       finds one: when its backlog changes and when the cluster state changes. A block lifted
 *       while the node still holds it, or an events index created since, such as the new write
 *       index of a rollover, is blocked again.
 *   <li>A node that stops holding the block asks every node whether one still holds it, and lifts
 *       the block only when none does.
 *   <li>While a block is in place, the elected cluster manager asks the same at a fixed interval
 *       and lifts the block when no node holds it. This lifts a block whose holder restarted or
 *       left the cluster, which no node would otherwise lift, and a block whose lift failed.
 * </ul>
 *
 * <p>Every index blocked here also gets {@link SecurityAnalyticsSettings#EVENTS_BACKPRESSURE_BLOCK}
 * in the same settings update, and only indices with that marker are unblocked, so a write block
 * set by anything else stays in place.
 */
public class EventsWriteBlock implements ClusterStateListener {
    private static final Logger log = LogManager.getLogger(EventsWriteBlock.class);

    /**
     * Index/data-stream pattern of the events indices to write-block. Fixed by design — the events
     * data stream is always {@code wazuh-events-v5-*}; making it configurable risks blocking the
     * wrong indices (or none), so it is intentionally not a setting.
     */
    public static final String EVENTS_INDEX_PATTERN = IndexUtils.WCS_EVENTS_INDEX_PATTERN;

    /** How often the elected cluster manager looks for a block that no node holds. */
    static final TimeValue CHECK_INTERVAL = TimeValue.timeValueSeconds(10);

    /** How long a node may take to report whether it holds the block. */
    static final TimeValue STATUS_TIMEOUT = TimeValue.timeValueSeconds(30);

    /** How long to wait before applying the block again after a failed attempt. */
    static final TimeValue APPLY_RETRY_DELAY = TimeValue.timeValueSeconds(1);

    private static final Settings BLOCK =
            Settings.builder()
                    .put(IndexMetadata.INDEX_BLOCKS_WRITE_SETTING.getKey(), true)
                    .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_BLOCK.getKey(), true)
                    .build();

    private static final Settings UNBLOCK =
            Settings.builder()
                    .putNull(IndexMetadata.INDEX_BLOCKS_WRITE_SETTING.getKey())
                    .putNull(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_BLOCK.getKey())
                    .build();

    private final Client client;
    private final ThreadPool threadPool;
    private final IndexNameExpressionResolver indexNameExpressionResolver;

    private volatile boolean enabled;
    private volatile int highWatermarkPercent;
    private volatile int lowWatermarkPercent;

    /** Whether this node's correlation backlog needs the block. */
    private final AtomicBoolean holding = new AtomicBoolean(false);

    /** The correlation backlog of this node, as last reported, for the status and the logs. */
    private volatile int pending;

    private volatile int maxPending;

    /** Events indices without a write block, as of the last cluster state. */
    private volatile List<String> unblockedIndices = List.of();

    /** Events indices with the marker of a block applied here, as of the last cluster state. */
    private volatile List<String> markedIndices = List.of();

    private final AtomicBoolean applyInFlight = new AtomicBoolean(false);
    private final AtomicBoolean liftInFlight = new AtomicBoolean(false);

    /** The periodic check, scheduled while this node is the elected cluster manager. */
    private Scheduler.Cancellable check;

    public EventsWriteBlock(
            Settings settings,
            Client client,
            ClusterService clusterService,
            ThreadPool threadPool,
            IndexNameExpressionResolver indexNameExpressionResolver) {
        this.client = client;
        this.threadPool = threadPool;
        this.indexNameExpressionResolver = indexNameExpressionResolver;
        this.enabled = SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.get(settings);
        this.highWatermarkPercent =
                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_HIGH_WATERMARK_PERCENT.get(settings);
        this.lowWatermarkPercent =
                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_LOW_WATERMARK_PERCENT.get(settings);
        this.maxPending = SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS.get(settings);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED, this::setEnabled);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_HIGH_WATERMARK_PERCENT,
                        it -> this.highWatermarkPercent = it);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_LOW_WATERMARK_PERCENT,
                        it -> this.lowWatermarkPercent = it);
        clusterService.addListener(this);
    }

    /**
     * Takes the correlation backlog of this node after a change: starts holding the block at the high
     * watermark, stops at the low watermark, and applies the block where it is missing while holding
     * it.
     */
    public void onBacklog(int pending, int maxPending) {
        this.pending = pending;
        this.maxPending = maxPending;
        if (this.enabled == false) {
            this.release();
            return;
        }
        long high = (long) maxPending * this.highWatermarkPercent / 100L;
        long low = (long) maxPending * this.lowWatermarkPercent / 100L;
        if (pending >= high) {
            if (this.holding.compareAndSet(false, true)) {
                log.debug(
                        "Correlation backlog {}/{} reached the high watermark: this node holds the events write block",
                        pending,
                        maxPending);
            }
        } else if (pending <= low) {
            this.release();
        }
        if (this.holding.get()) {
            this.applyIfMissing();
        }
    }

    /**
     * Whether this node holds the block, with its backlog, for {@link
     * EventsBackpressureStatusAction}.
     */
    public EventsBackpressureStatusResponse.NodeStatus localStatus(DiscoveryNode localNode) {
        return new EventsBackpressureStatusResponse.NodeStatus(
                localNode, this.holding.get(), this.pending, this.maxPending);
    }

    public boolean isHolding() {
        return this.holding.get();
    }

    @Override
    public void clusterChanged(ClusterChangedEvent event) {
        if (event.localNodeClusterManager()) {
            this.scheduleCheck();
        } else {
            this.cancelCheck();
        }
        if (event.metadataChanged() == false) {
            return;
        }
        this.refresh(event.state());
        if (this.holding.get() && this.unblockedIndices.isEmpty() == false) {
            // Not on the cluster applier thread: the update reads the cluster state.
            this.threadPool.generic().execute(this::applyIfMissing);
        }
    }

    /** Lists the events indices without a write block and those with the marker. */
    void refresh(ClusterState state) {
        List<String> unblocked = new ArrayList<>();
        List<String> marked = new ArrayList<>();
        try {
            String[] names =
                    this.indexNameExpressionResolver.concreteIndexNames(
                            state, IndicesOptions.lenientExpandOpen(), true, EVENTS_INDEX_PATTERN);
            for (String name : names) {
                IndexMetadata index = state.metadata().index(name);
                if (index == null) {
                    continue;
                }
                if (IndexMetadata.INDEX_BLOCKS_WRITE_SETTING.get(index.getSettings()) == false) {
                    unblocked.add(name);
                }
                if (SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_BLOCK.get(index.getSettings())) {
                    marked.add(name);
                }
            }
        } catch (Exception e) {
            log.warn("Could not list the events indices of '{}'", EVENTS_INDEX_PATTERN, e);
            return;
        }
        this.unblockedIndices = List.copyOf(unblocked);
        this.markedIndices = List.copyOf(marked);
    }

    private void setEnabled(boolean enabled) {
        this.enabled = enabled;
        if (enabled == false) {
            // Not on the cluster applier thread: the lift reads the cluster state.
            this.threadPool.generic().execute(this::release);
        }
    }

    /** Stops holding the block and, if this node held it, lifts it unless another node holds it. */
    private void release() {
        if (this.holding.compareAndSet(true, false)) {
            log.debug(
                    "Correlation backlog {}/{} is at the low watermark: this node no longer holds the events write block",
                    this.pending,
                    this.maxPending);
            this.liftIfNoNodeHolds(false);
        }
    }

    /** Write-blocks the events indices that have no write block, marking them as blocked here. */
    void applyIfMissing() {
        List<String> targets = this.unblockedIndices;
        if (targets.isEmpty() || this.applyInFlight.compareAndSet(false, true) == false) {
            return;
        }
        log.warn(
                "Events ingestion backpressure: Applying write block on '{}' (correlation backlog {}/{})",
                EVENTS_INDEX_PATTERN,
                this.pending,
                this.maxPending);
        this.updateSettings(
                targets,
                BLOCK,
                ActionListener.wrap(
                        response -> {
                            this.applyInFlight.set(false);
                            if (this.holding.get() == false) {
                                // The backlog drained while the block was being applied.
                                this.liftIfNoNodeHolds(false);
                            }
                        },
                        e -> {
                            log.error("Failed to apply events write block on '{}'", EVENTS_INDEX_PATTERN, e);
                            // Hold back the next attempt, so a failing update is not sent again for
                            // every finding.
                            this.threadPool.schedule(
                                    () -> this.applyInFlight.set(false), APPLY_RETRY_DELAY, ThreadPool.Names.GENERIC);
                        }));
    }

    /**
     * Asks every node whether it holds the block and, when none does, lifts the block from the
     * indices marked as blocked here. A node that does not answer counts as holding it, unless it
     * lacks the status action (an older node during a rolling upgrade).
     *
     * @param periodic whether the periodic check of the elected cluster manager asks
     */
    void liftIfNoNodeHolds(boolean periodic) {
        if (this.markedIndices.isEmpty() || this.liftInFlight.compareAndSet(false, true) == false) {
            return;
        }
        EventsBackpressureStatusRequest request = new EventsBackpressureStatusRequest();
        request.timeout(STATUS_TIMEOUT);
        ActionListener<EventsBackpressureStatusResponse> listener =
                ActionListener.wrap(
                        response -> {
                            String holder = EventsWriteBlock.holder(response);
                            if (holder != null) {
                                log.debug("Events write block kept: {}", holder);
                                this.liftInFlight.set(false);
                                return;
                            }
                            this.lift(periodic);
                        },
                        e -> {
                            log.warn("Could not ask the nodes whether they hold the events write block", e);
                            this.liftInFlight.set(false);
                        });
        try (ThreadContext.StoredContext ignored = this.threadPool.getThreadContext().stashContext()) {
            this.client.execute(EventsBackpressureStatusAction.INSTANCE, request, listener);
        }
    }

    private void lift(boolean periodic) {
        List<String> targets = this.markedIndices;
        if (targets.isEmpty()) {
            this.liftInFlight.set(false);
            return;
        }
        if (periodic) {
            log.warn(
                    "Events ingestion backpressure: Lifting write block on '{}', which no node holds any more",
                    EVENTS_INDEX_PATTERN);
        } else {
            log.warn(
                    "Events ingestion backpressure: Lifting write block on '{}' (correlation backlog {}/{})",
                    EVENTS_INDEX_PATTERN,
                    this.pending,
                    this.maxPending);
        }
        this.updateSettings(
                targets,
                UNBLOCK,
                ActionListener.wrap(
                        response -> this.liftInFlight.set(false),
                        e -> {
                            log.error("Failed to lift events write block on '{}'", EVENTS_INDEX_PATTERN, e);
                            this.liftInFlight.set(false);
                        }));
    }

    /**
     * Why the block must stay, from the nodes' answers: a node that holds it, or one that did not
     * answer. Null when no node holds it.
     */
    static String holder(EventsBackpressureStatusResponse response) {
        for (EventsBackpressureStatusResponse.NodeStatus status : response.getNodes()) {
            if (status.isHolding()) {
                return String.format(
                        Locale.ROOT,
                        "node [%s] holds it (correlation backlog %d/%d)",
                        status.getNode().getName(),
                        status.getPending(),
                        status.getMaxPending());
            }
        }
        for (FailedNodeException failure : response.failures()) {
            if (ExceptionsHelper.unwrapCause(failure.getCause())
                            instanceof ActionNotFoundTransportException
                    == false) {
                return String.format(Locale.ROOT, "node [%s] did not answer", failure.nodeId());
            }
        }
        return null;
    }

    private void updateSettings(
            List<String> indices, Settings settings, ActionListener<AcknowledgedResponse> listener) {
        UpdateSettingsRequest request =
                new UpdateSettingsRequest(indices.toArray(String[]::new))
                        .settings(settings)
                        .indicesOptions(IndicesOptions.lenientExpandOpen());
        try (ThreadContext.StoredContext ignored = this.threadPool.getThreadContext().stashContext()) {
            this.client.admin().indices().updateSettings(request, listener);
        }
    }

    private synchronized void scheduleCheck() {
        if (this.check == null) {
            this.check =
                    this.threadPool.scheduleWithFixedDelay(
                            () -> this.liftIfNoNodeHolds(true), CHECK_INTERVAL, ThreadPool.Names.GENERIC);
        }
    }

    private synchronized void cancelCheck() {
        if (this.check != null) {
            this.check.cancel();
            this.check = null;
        }
    }
}
