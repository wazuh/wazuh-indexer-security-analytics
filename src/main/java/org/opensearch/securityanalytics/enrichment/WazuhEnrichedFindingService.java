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
package org.opensearch.securityanalytics.enrichment;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.get.MultiGetItemResponse;
import org.opensearch.action.get.MultiGetRequest;
import org.opensearch.action.get.MultiGetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.cluster.metadata.IndexAbstraction;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.MappingMetadata;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.commons.alerting.model.DocLevelQuery;
import org.opensearch.commons.alerting.model.Finding;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.index.shard.ShardId;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.engine.Engine;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.shard.IndexingOperationListener;
import org.opensearch.node.NodeClosedException;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.config.monitors.DetectorMonitorConfig;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.LOG_CATEGORY;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.model.RuleMetadata;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.threadpool.Scheduler;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.ConnectTransportException;
import org.opensearch.transport.client.Client;

import java.io.Closeable;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

/**
 * Enriches Alerting findings with the full triggering event source and Sigma rule metadata, then
 * indexes the result into {@code wazuh-findings-v5-{category}-*}.
 *
 * <p>Enrichment is fire-and-forget: failures are logged at WARN level and never propagate to the
 * caller. The existing {@code .opensearch-sap-{category}-findings-*} write path is unaffected.
 *
 * <p>Rule metadata is cached in memory to avoid repeated round-trips for the same rule across
 * findings, and dropped as soon as a rule changes (see {@link #postIndex}), so a finding never
 * describes a rule as it no longer is. Index requests are batched into bulk requests every {@link
 * #bulkBatchSize} items, with a periodic flush every {@link #flushIntervalSeconds} seconds to drain
 * any remainder.
 *
 * <p>Concurrent in-flight enrichment chains are bounded by {@link #maxInFlight} to prevent
 * transport-layer overload on resource-constrained nodes.
 *
 * <p>Writes are idempotent: every enriched finding carries a deterministic {@code _id} derived from
 * the match it describes (see {@link #dedupId}), so a detector that reprocesses the same event —
 * after an outage, a retry, or a checkpoint that failed to advance — rewrites the same document
 * instead of appending an indistinguishable copy.
 */
public class WazuhEnrichedFindingService implements Closeable, IndexingOperationListener {

    private static final Logger log = LogManager.getLogger(WazuhEnrichedFindingService.class);

    /** Number of enriched findings accumulated before a bulk index request is fired. */
    private volatile int bulkBatchSize;

    /** Maximum number of concurrent async enrichment chains (MultiGet + build + buffer). */
    private volatile int maxInFlight;

    /**
     * Maximum number of findings drained from the queue per in-flight permit. The batch's triggering
     * events are fetched in a single combined source-doc MultiGet instead of one MultiGet per
     * finding, eliminating ~{@code enrichBatchSize}-1 of every {@code enrichBatchSize} round-trips to
     * the event index under load.
     */
    private volatile int enrichBatchSize;

    /**
     * Interval in seconds at which leftover pending requests are flushed regardless of batch size.
     */
    private volatile int flushIntervalSeconds;

    /**
     * Maximum number of times a write that failed for a transient reason is resent, and a triggering
     * event that could not be read is read again.
     */
    private volatile int maxRetries;

    /**
     * Maximum number of writes allowed to wait in {@link #retryQueue}, and of findings allowed to
     * wait in {@link #readRetryQueue}.
     */
    private volatile int maxPendingRetries;

    /** Maximum number of findings allowed to wait in {@link #findingsQueue}. */
    private volatile int maxPending;

    /** Valid base categories derived from {@link LOG_CATEGORY}. */
    private static final Set<String> VALID_CATEGORIES =
            Arrays.stream(LOG_CATEGORY.values())
                    .map(LOG_CATEGORY::getLowerCaseName)
                    .collect(Collectors.toUnmodifiableSet());

    /**
     * The schema version of the findings template that maps {@code wazuh.detector}, {@code
     * wazuh.monitor} and {@code wazuh.finding}: 5.1.0.
     */
    static final int TRACEABILITY_SCHEMA_VERSION = 50100;

    /** Whether the write index of each findings data stream maps the fields above. */
    private final Map<String, FindingsMapping> findingsMappings = new ConcurrentHashMap<>();

    private final Client client;
    private final ClusterService clusterService;
    private final ThreadPool threadPool;
    private final TimeValue indexTimeout;
    private volatile boolean enabled;

    /**
     * Bounded LRU cache of rule metadata keyed by rule ID. Avoids repeated MultiGet RPCs for the same
     * rule across many findings, while capping heap growth: each value holds a full rule document
     * (including compliance and MITRE maps). Least-recently-used entries are evicted past {@code
     * ruleCacheMaxSize} and re-fetched on demand. Wrapped in a synchronized map because access-order
     * reordering mutates the structure on every read.
     */
    private final Map<String, CachedRule> ruleMetadataCache;

    /**
     * How long rule metadata is reused. A rule change drops the cache at once on every node that
     * holds a copy of the rule index, which is every data node unless the cluster has more of them
     * than the index has copies. This bounds how long a change goes unnoticed on the others, and
     * after a read that raced with the change.
     */
    static final TimeValue RULE_CACHE_TTL = TimeValue.timeValueSeconds(60);

    /** Findings waiting to be enriched, processed when an in-flight slot becomes available. */
    private final ConcurrentLinkedQueue<PendingRead> findingsQueue = new ConcurrentLinkedQueue<>();

    /**
     * Size of {@link #findingsQueue}, reserved before a finding is added and released when it is
     * taken into a batch.
     */
    private final AtomicInteger findingsQueueSize = new AtomicInteger(0);

    /**
     * Findings whose triggering events could not be read, waiting to read them again. Drained only by
     * the periodic flush, back into {@link #findingsQueue}, so the flush interval is the backoff
     * between attempts, as for {@link #retryQueue}.
     */
    private final ConcurrentLinkedQueue<PendingRead> readRetryQueue = new ConcurrentLinkedQueue<>();

    private final AtomicInteger readRetryQueueSize = new AtomicInteger(0);

    /**
     * Set when a triggering-event read fails for a transient reason, cleared by the next periodic
     * flush. While it is set, {@link #processQueue} starts no batch. A node that rejected a read is
     * then not sent the rest of the queue one batch after another, which would spend the attempts of
     * findings that were never read, and the findings that arrive in the meantime leave in fewer,
     * fuller MultiGets.
     */
    private volatile boolean readsPaused;

    /** Number of findings put back on {@link #readRetryQueue}, once per attempt. */
    private final AtomicLong retriedReadCount = new AtomicLong(0);

    /**
     * Number of triggering events given up on because they could not be read: permanent failures,
     * reads out of attempts, and reads that found {@link #readRetryQueue} full. The findings they
     * triggered are missing from the index.
     */
    private final AtomicLong unreadCount = new AtomicLong(0);

    /**
     * Number of triggering events that do not exist: still not found after every read, or held by an
     * index that no longer exists. The findings they triggered are missing from the index.
     */
    private final AtomicLong missingCount = new AtomicLong(0);

    /**
     * Number of findings refused because {@link #findingsQueue} was full. Each one is a finding
     * missing from the index.
     */
    private final AtomicLong rejectedCount = new AtomicLong(0);

    /** Findings refused since the last report; see {@link #reportRejections()}. */
    private final AtomicLong unreportedRejections = new AtomicLong(0);

    /** Monitor of the most recently refused finding, named in the next report. */
    private volatile String lastRejectedMonitorId;

    /** Set by the first {@link #close()}, so the findings it discards are reported once. */
    private final AtomicBoolean closed = new AtomicBoolean(false);

    /** Limits the number of concurrent async enrichment chains to avoid transport-layer overload. */
    private final Semaphore inFlightPermits;

    /**
     * Buffer of pending index requests, flushed as a bulk request every {@link #bulkBatchSize} items.
     */
    private final ConcurrentLinkedQueue<IndexRequest> pendingRequests = new ConcurrentLinkedQueue<>();

    private final AtomicInteger pendingCount = new AtomicInteger(0);

    /**
     * Writes that failed for a transient reason, waiting to be resent. Drained only by the periodic
     * flush, so the flush interval is the backoff between attempts and a node shedding load is not
     * hit again by the next size-triggered bulk.
     */
    private final ConcurrentLinkedQueue<PendingWrite> retryQueue = new ConcurrentLinkedQueue<>();

    private final AtomicInteger retryQueueSize = new AtomicInteger(0);

    /** Number of writes put back on {@link #retryQueue} after a transient failure. */
    private final AtomicLong retriedCount = new AtomicLong(0);

    /**
     * Number of enriched findings given up on: permanent failures, writes out of attempts, and writes
     * that found {@link #retryQueue} full. Each one is a finding missing from the index.
     */
    private final AtomicLong droppedCount = new AtomicLong(0);

    /**
     * Number of replayed enriched findings the deterministic {@code _id} has rejected as duplicates.
     * A non-zero value means deduplication engaged, not that a write failed.
     */
    private final AtomicLong dedupedCount = new AtomicLong(0);

    private volatile Scheduler.Cancellable flushSchedule;

    public WazuhEnrichedFindingService(
            Client client,
            boolean enabled,
            TimeValue indexTimeout,
            ThreadPool threadPool,
            int ruleCacheMaxSize,
            ClusterService clusterService) {
        this.client = client;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
        this.enabled = enabled;
        this.indexTimeout = indexTimeout;
        this.bulkBatchSize =
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_BULK_SIZE.get(clusterService.getSettings());
        this.maxInFlight =
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_IN_FLIGHT.get(clusterService.getSettings());
        this.flushIntervalSeconds =
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_FLUSH_INTERVAL.get(
                        clusterService.getSettings());
        this.enrichBatchSize =
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_ENRICH_BATCH_SIZE.get(
                        clusterService.getSettings());
        this.maxRetries =
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_RETRIES.get(clusterService.getSettings());
        this.maxPendingRetries =
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_PENDING_RETRIES.get(
                        clusterService.getSettings());
        this.maxPending =
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_PENDING.get(clusterService.getSettings());
        this.inFlightPermits = new AdjustableSemaphore(this.maxInFlight);
        this.ruleMetadataCache =
                Collections.synchronizedMap(
                        new LinkedHashMap<>(16, 0.75f, true) {
                            @Override
                            protected boolean removeEldestEntry(Map.Entry<String, CachedRule> eldest) {
                                return ruleCacheMaxSize > 0 && size() > ruleCacheMaxSize;
                            }
                        });
        this.flushSchedule =
                threadPool.scheduleWithFixedDelay(
                        this::periodicFlush,
                        TimeValue.timeValueSeconds(this.flushIntervalSeconds),
                        ThreadPool.Names.GENERIC);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_BULK_SIZE, this::setBulkBatchSize);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_IN_FLIGHT, this::setMaxInFlight);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_FLUSH_INTERVAL, this::setFlushInterval);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_ENRICH_BATCH_SIZE,
                        this::setEnrichBatchSize);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_RETRIES, this::setMaxRetries);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_PENDING_RETRIES,
                        this::setMaxPendingRetries);
        clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_PENDING, this::setMaxPending);
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public void setBulkBatchSize(int bulkBatchSize) {
        this.bulkBatchSize = bulkBatchSize;
    }

    public void setEnrichBatchSize(int enrichBatchSize) {
        this.enrichBatchSize = enrichBatchSize;
    }

    public void setMaxRetries(int maxRetries) {
        this.maxRetries = maxRetries;
    }

    public void setMaxPendingRetries(int maxPendingRetries) {
        this.maxPendingRetries = maxPendingRetries;
    }

    public void setMaxPending(int maxPending) {
        this.maxPending = maxPending;
    }

    public synchronized void setMaxInFlight(int newMax) {
        int permitChange = newMax - this.maxInFlight;
        this.maxInFlight = newMax;
        if (permitChange > 0) {
            this.inFlightPermits.release(permitChange);
        } else if (permitChange < 0) {
            ((AdjustableSemaphore) this.inFlightPermits).reducePermits(-permitChange);
        }
    }

    public synchronized void setFlushInterval(int seconds) {
        this.flushIntervalSeconds = seconds;
        this.flushSchedule.cancel();
        if (this.closed.get()) {
            return;
        }
        this.flushSchedule =
                this.threadPool.scheduleWithFixedDelay(
                        this::periodicFlush, TimeValue.timeValueSeconds(seconds), ThreadPool.Names.GENERIC);
    }

    /**
     * Stops the periodic flush. Whatever the service still holds is not written: the refusals no
     * flush has reported yet are reported, and the findings waiting for enrichment, the enriched
     * findings waiting to be written and the writes waiting for a retry are counted in one WARN line,
     * so a node that stops mid-burst says what it discarded.
     */
    @Override
    public synchronized void close() {
        if (!this.closed.compareAndSet(false, true)) {
            return;
        }
        this.flushSchedule.cancel();
        this.reportRejections();
        int queued = this.findingsQueueSize.get();
        int rereading = this.readRetryQueueSize.get();
        int unwritten = this.pendingRequests.size();
        int retrying = this.retryQueueSize.get();
        if (queued > 0 || rereading > 0 || unwritten > 0 || retrying > 0) {
            log.warn(
                    "Enrichment service closed with findings not written to the findings index: {} waiting for enrichment, {} waiting to read their triggering events again, {} enriched and waiting to be written, {} waiting for a retry",
                    queued,
                    rereading,
                    unwritten,
                    retrying);
        }
    }

    /** Drops the rule metadata when a rule is stored on this node, whatever wrote it. */
    @Override
    public void postIndex(ShardId shardId, Engine.Index index, Engine.IndexResult result) {
        this.invalidateRules();
    }

    /** Drops the rule metadata when a rule is deleted from this node, whatever deleted it. */
    @Override
    public void postDelete(ShardId shardId, Engine.Delete delete, Engine.DeleteResult result) {
        this.invalidateRules();
    }

    /**
     * Forgets the metadata of every rule. Rules change rarely and all are read again in a request or
     * two, so finding out which entry a document backs is not worth it: the document id of a custom
     * rule is not the id the rule is cached by, and a promotion can move the rule to a new document.
     */
    private void invalidateRules() {
        this.ruleMetadataCache.clear();
    }

    /**
     * Entry point. Called from {@code TransportCorrelateFindingAction} after the detector is
     * resolved. All work is async; the caller is not blocked.
     *
     * @param finding the finding to enrich.
     * @param detector the detector that owns the monitor that generated the finding.
     */
    public void enrich(Finding finding, Detector detector) {
        if (!this.enabled) {
            return;
        }

        List<String> relatedDocIds = finding.getRelatedDocIds();
        if (relatedDocIds.isEmpty()) {
            log.warn("Finding {} has no related_doc_ids, skipping enrichment", finding.getId());
            return;
        }

        // Check and reserve in one atomic step, so concurrent callers cannot all see room and push
        // the queue past the limit.
        int max = this.maxPending;
        if (this.findingsQueueSize.getAndUpdate(size -> size < max ? size + 1 : size) >= max) {
            // Reported by the next periodic flush, with every other refusal since the last report.
            this.lastRejectedMonitorId = finding.getMonitorId();
            this.rejectedCount.incrementAndGet();
            this.unreportedRejections.incrementAndGet();
            log.debug(
                    "Enrichment queue full, refused finding {} of monitor {}",
                    finding.getId(),
                    finding.getMonitorId());
            return;
        }
        this.findingsQueue.add(
                new PendingRead(
                        new DetectedFinding(finding, detector.getId(), detector.getName()), relatedDocIds, 0));
        this.processQueue();
    }

    /**
     * Drains the findings queue up to the number of available in-flight permits. Each acquired permit
     * covers a batch of up to {@link #enrichBatchSize} findings whose triggering events are fetched
     * in one combined MultiGet; the permit is released once the whole batch completes. Starts nothing
     * while {@link #readsPaused} is set.
     */
    private void processQueue() {
        while (!this.readsPaused && this.inFlightPermits.tryAcquire()) {
            int batchSize = this.enrichBatchSize;
            List<PendingRead> batch = new ArrayList<>(batchSize);
            PendingRead read;
            while (batch.size() < batchSize && (read = this.findingsQueue.poll()) != null) {
                this.findingsQueueSize.decrementAndGet();
                batch.add(read);
            }
            if (batch.isEmpty()) {
                this.inFlightPermits.release();
                break;
            }
            this.doEnrichBatch(batch);
        }
    }

    /**
     * Releases an in-flight permit and attempts to process more queued findings. Called at every
     * terminal point of the async enrichment chain (success or failure).
     */
    private void enrichmentComplete() {
        this.inFlightPermits.release();
        this.processQueue();
    }

    /** Exposes {@link Semaphore#reducePermits(int)} so the dynamic setting can shrink the cap. */
    private static final class AdjustableSemaphore extends Semaphore {
        AdjustableSemaphore(int permits) {
            super(permits);
        }

        @Override
        public void reducePermits(int reduction) {
            super.reducePermits(reduction);
        }
    }

    /**
     * Runs the async enrichment chain for a batch of findings. Fetches every triggering document
     * across the whole batch in one combined MultiGet (deduplicated by {@code index|docId}), then
     * hands each finding off to the rule-metadata step. The single in-flight permit acquired for this
     * batch is released exactly once — after the last finding completes, or immediately on a path
     * that starts no per-finding chains. Must reach {@link #enrichmentComplete()} (directly, or via
     * the per-finding {@code onComplete} callbacks) at every terminal point.
     *
     * <p>The events are read from the primary when it is available. The detector matched them, so
     * they are in the index, but a replica that has not applied them yet would answer that they do
     * not exist.
     */
    private void doEnrichBatch(List<PendingRead> batch) {
        // One combined MultiGet across the whole batch, deduplicated by index|docId so the same
        // event referenced by multiple findings is fetched only once.
        MultiGetRequest mget = new MultiGetRequest().preference(Preference.PRIMARY_FIRST.type());
        List<String> requestedKeys = new ArrayList<>();
        Set<String> seenKeys = new HashSet<>();
        for (PendingRead read : batch) {
            String index = read.finding().getIndex();
            for (String docId : read.docIds()) {
                String key = WazuhEnrichedFindingService.docKey(index, docId);
                if (seenKeys.add(key)) {
                    mget.add(new MultiGetRequest.Item(index, docId));
                    requestedKeys.add(key);
                }
            }
        }

        if (mget.getItems().isEmpty()) {
            this.enrichmentComplete();
            return;
        }

        try {
            this.client.multiGet(
                    mget,
                    ActionListener.wrap(
                            response -> this.enrichFromResponse(batch, requestedKeys, response),
                            e -> {
                                this.handleReadFailure(batch, e);
                                this.enrichmentComplete();
                            }));
        } catch (Exception e) {
            // Synchronous failure (e.g. thread pool rejection) before the listener is wired in.
            // Release the single in-flight permit so it is not leaked.
            this.handleReadFailure(batch, e);
            this.enrichmentComplete();
        }
    }

    /**
     * Sorts the source MultiGet's answer into events that were read, events that do not exist and
     * events that failed to read, then starts the rule-metadata step for every finding with at least
     * one event read. The events not read are read again or given up on, see {@link #handleUnread}.
     *
     * @param requestedKeys the {@code index|docId} key of each MultiGet item, in request order; the
     *     response lists one item per request item, in the same order
     */
    private void enrichFromResponse(
            List<PendingRead> batch, List<String> requestedKeys, MultiGetResponse response) {
        // index|docId -> (source, category) shared across the batch.
        Map<String, Map<String, Object>> keyToSource = new HashMap<>();
        Map<String, String> keyToCategory = new HashMap<>();
        // index|docId -> why the event was not read: the failure, or null if it does not exist.
        Map<String, Exception> keyToUnread = new HashMap<>();
        MultiGetItemResponse[] items = response.getResponses();
        for (int i = 0; i < items.length; i++) {
            MultiGetItemResponse item = items[i];
            String key = requestedKeys.get(i);
            if (item.isFailed()) {
                keyToUnread.put(key, item.getFailure().getFailure());
                continue;
            }
            if (!item.getResponse().isExists()) {
                keyToUnread.put(key, null);
                continue;
            }
            Map<String, Object> eventSource = item.getResponse().getSourceAsMap();
            String category = WazuhEnrichedFindingService.resolveCategory(eventSource);
            if (category == null) {
                log.warn(
                        "No valid wazuh.integration.category in event {}/{}, skipping",
                        item.getIndex(),
                        item.getId());
                continue;
            }
            keyToSource.put(key, eventSource);
            keyToCategory.put(key, category);
        }

        // Resolve each finding's valid docs from the shared lookup.
        List<FindingDocs> validEntries = new ArrayList<>(batch.size());
        UnreadEvents unread = new UnreadEvents();
        for (PendingRead read : batch) {
            String index = read.finding().getIndex();
            List<String> validDocIds = new ArrayList<>();
            List<Map<String, Object>> validSources = new ArrayList<>();
            List<String> validCategories = new ArrayList<>();
            Map<String, Exception> unreadDocs = new LinkedHashMap<>();
            for (String docId : read.docIds()) {
                String key = WazuhEnrichedFindingService.docKey(index, docId);
                Map<String, Object> src = keyToSource.get(key);
                String cat = keyToCategory.get(key);
                if (src != null && cat != null) {
                    validDocIds.add(docId);
                    validSources.add(src);
                    validCategories.add(cat);
                } else if (keyToUnread.containsKey(key)) {
                    unreadDocs.put(docId, keyToUnread.get(key));
                }
            }
            if (!unreadDocs.isEmpty()) {
                this.handleUnread(read, unreadDocs, unread);
            }
            if (!validSources.isEmpty()) {
                validEntries.add(
                        new FindingDocs(read.detected(), validDocIds, validSources, validCategories));
            }
        }
        this.reportUnread(unread);

        if (validEntries.isEmpty()) {
            this.enrichmentComplete();
            return;
        }

        // One permit covers the whole batch; release after the last finding completes.
        AtomicInteger remaining = new AtomicInteger(validEntries.size());
        Runnable onOneDone =
                () -> {
                    if (remaining.decrementAndGet() == 0) {
                        this.enrichmentComplete();
                    }
                };

        for (FindingDocs fd : validEntries) {
            this.fetchRuleMetadataAndIndex(
                    fd.detected, fd.docIds, fd.eventSources, fd.categories, onOneDone);
        }
    }

    /**
     * Handles a source MultiGet that failed as a whole, before any event was read: every event in the
     * batch shares the same cause, so each finding is read again or given up on for it.
     */
    private void handleReadFailure(List<PendingRead> batch, Exception e) {
        UnreadEvents unread = new UnreadEvents();
        for (PendingRead read : batch) {
            Map<String, Exception> unreadDocs = new LinkedHashMap<>();
            for (String docId : read.docIds()) {
                unreadDocs.put(docId, e);
            }
            this.handleUnread(read, unreadDocs, unread);
        }
        this.reportUnread(unread);
    }

    /**
     * Decides what happens to the events of one finding that were not read. An event that was not
     * found, or whose read failed for a transient reason, is read again on a later flush: the
     * detector matched it, so a miss can come from a replica that had not applied it yet, read while
     * the primary was unavailable. An event held by an index that no longer exists, or whose read
     * failed for any other reason, is given up on at once, as is every event of a finding out of
     * attempts or that finds {@link #readRetryQueue} full. A transient failure also sets {@link
     * #readsPaused}.
     *
     * @param unreadDocs id of each event not read, with the failure, or {@code null} if not found
     */
    private void handleUnread(
            PendingRead read, Map<String, Exception> unreadDocs, UnreadEvents unread) {
        String index = read.finding().getIndex();
        List<String> retryDocIds = new ArrayList<>();
        for (Map.Entry<String, Exception> entry : unreadDocs.entrySet()) {
            if (!WazuhEnrichedFindingService.isRetryableRead(entry.getValue())) {
                unread.giveUp(index, entry.getKey(), entry.getValue());
                continue;
            }
            if (entry.getValue() != null) {
                // The node is shedding load or the shard is unavailable: no batch starts before the
                // next flush.
                this.readsPaused = true;
            }
            retryDocIds.add(entry.getKey());
        }
        if (retryDocIds.isEmpty()) {
            return;
        }
        boolean queued = this.retryRead(read, retryDocIds);
        for (String docId : retryDocIds) {
            if (queued) {
                unread.retry(index, docId, unreadDocs.get(docId));
            } else {
                unread.giveUp(index, docId, unreadDocs.get(docId));
            }
        }
    }

    /**
     * Puts a finding back on {@link #readRetryQueue}, to read the given events again on the next
     * periodic flush.
     *
     * @return {@code false} if the finding is out of attempts or the queue is full, in which case the
     *     caller gives up on its events
     */
    private boolean retryRead(PendingRead read, List<String> docIds) {
        if (read.attempts() >= this.maxRetries) {
            return false;
        }
        if (this.readRetryQueueSize.incrementAndGet() > this.maxPendingRetries) {
            this.readRetryQueueSize.decrementAndGet();
            return false;
        }
        this.readRetryQueue.add(new PendingRead(read.detected(), docIds, read.attempts() + 1));
        this.retriedReadCount.incrementAndGet();
        return true;
    }

    /**
     * Whether a triggering event that was not read may be read if asked again: one that was not found
     * ({@code null}), or one whose read failed for a reason {@link #isRetryable} accepts.
     */
    static boolean isRetryableRead(Exception failure) {
        if (failure == null) {
            return true;
        }
        Throwable cause = ExceptionsHelper.unwrapCause(failure);
        return WazuhEnrichedFindingService.isRetryable(ExceptionsHelper.status(cause), cause);
    }

    /**
     * Logs what one source MultiGet left unread, in at most one line per outcome: the events to read
     * again, the events that do not exist, and the events whose read failed for good. The last two
     * are added to their running totals, since the findings they triggered are not written.
     */
    private void reportUnread(UnreadEvents unread) {
        if (!unread.retried.isEmpty()) {
            log.warn(
                    "Could not read {} triggering events, reading them again on the next flush: {}",
                    unread.retried.size(),
                    WazuhEnrichedFindingService.sample(unread.retried));
        }
        if (!unread.missing.isEmpty()) {
            long total = this.missingCount.addAndGet(unread.missing.size());
            log.warn(
                    "{} triggering events do not exist, so their findings are not written to the findings index (total so far: {}): {}",
                    unread.missing.size(),
                    total,
                    WazuhEnrichedFindingService.sample(unread.missing));
        }
        if (!unread.failed.isEmpty()) {
            long total = this.unreadCount.addAndGet(unread.failed.size());
            log.error(
                    "Could not read {} triggering events, so their findings are not written to the findings index (total so far: {}): {}",
                    unread.failed.size(),
                    total,
                    WazuhEnrichedFindingService.sample(unread.failed));
        }
    }

    /** Lists at most the first 10 entries, so a large batch does not produce a huge log line. */
    private static String sample(List<String> entries) {
        int shown = Math.min(entries.size(), 10);
        String listed = String.join(", ", entries.subList(0, shown));
        return shown == entries.size() ? listed : listed + " and " + (entries.size() - shown) + " more";
    }

    /** Composite lookup key for a triggering document: {@code index|docId}. */
    private static String docKey(String index, String docId) {
        return index + '|' + docId;
    }

    /** Groups a finding with its resolved triggering documents from the combined batch MultiGet. */
    private static final class FindingDocs {
        final DetectedFinding detected;
        final List<String> docIds;
        final List<Map<String, Object>> eventSources;
        final List<String> categories;

        FindingDocs(
                DetectedFinding detected,
                List<String> docIds,
                List<Map<String, Object>> eventSources,
                List<String> categories) {
            this.detected = detected;
            this.docIds = docIds;
            this.eventSources = eventSources;
            this.categories = categories;
        }
    }

    /**
     * The triggering events one source MultiGet did not read, sorted by outcome, each entry as {@code
     * index/docId: cause}, so {@link #reportUnread} logs a batch in one line per outcome.
     */
    private static final class UnreadEvents {
        /** Events to read again on the next flush. */
        final List<String> retried = new ArrayList<>();

        /** Events given up on because they do not exist. */
        final List<String> missing = new ArrayList<>();

        /** Events given up on because their read failed. */
        final List<String> failed = new ArrayList<>();

        void retry(String index, String docId, Exception failure) {
            this.retried.add(UnreadEvents.describe(index, docId, failure));
        }

        /**
         * Gives up on an event: it does not exist if it was not found or its index is gone, otherwise
         * its read failed.
         */
        void giveUp(String index, String docId, Exception failure) {
            boolean missing =
                    failure == null || ExceptionsHelper.unwrap(failure, IndexNotFoundException.class) != null;
            (missing ? this.missing : this.failed).add(UnreadEvents.describe(index, docId, failure));
        }

        private static String describe(String index, String docId, Exception failure) {
            String cause =
                    failure == null ? "not found" : ExceptionsHelper.unwrapCause(failure).toString();
            return index + "/" + docId + ": " + cause;
        }
    }

    // ── Category resolution ─────────────────────────────────────────────────

    /**
     * Extracts the findings category from the triggering event's {@code wazuh.integration.category}
     * field. Returns {@code null} when the field is missing or contains an unrecognized value,
     * signaling that enrichment should be skipped for this event.
     */
    @SuppressWarnings("unchecked")
    private static String resolveCategory(Map<String, Object> eventSource) {
        Object wazuhObj = eventSource.get("wazuh");
        if (!(wazuhObj instanceof Map)) {
            return null;
        }
        Object integrationObj = ((Map<String, Object>) wazuhObj).get("integration");
        if (!(integrationObj instanceof Map)) {
            return null;
        }
        Object categoryObj = ((Map<String, Object>) integrationObj).get("category");
        if (categoryObj == null) {
            return null;
        }
        String category = categoryObj.toString();
        return VALID_CATEGORIES.contains(category) ? category : null;
    }

    // ── Step 2: fetch rule metadata (with cache), then build and index ────────

    /**
     * Fetches rule metadata for every N {@link DocLevelQuery} in the finding (using the cache for
     * already-seen rules and reading the rest together), then generates M×N enriched findings via
     * {@link #buildAllFindingsAndComplete}.
     *
     * <p>The metadata travels with the finding rather than being read back from the cache, which a
     * rule change can empty at any point in between.
     */
    private void fetchRuleMetadataAndIndex(
            DetectedFinding detected,
            List<String> docIds,
            List<Map<String, Object>> eventSources,
            List<String> categories,
            Runnable onComplete) {

        List<DocLevelQuery> queries = detected.finding().getDocLevelQueries();
        Map<String, Map<String, Object>> rules = new HashMap<>();
        Set<String> uncachedRuleIds = new LinkedHashSet<>();
        for (DocLevelQuery query : queries) {
            Map<String, Object> cached = this.cachedRule(query.getId());
            if (cached == null) {
                uncachedRuleIds.add(query.getId());
            } else {
                rules.put(query.getId(), cached);
            }
        }
        if (uncachedRuleIds.isEmpty()) {
            this.buildAllFindingsAndComplete(
                    detected, docIds, eventSources, categories, queries, rules, onComplete);
            return;
        }

        this.fetchRules(
                uncachedRuleIds,
                ActionListener.wrap(
                        fetched -> {
                            rules.putAll(fetched);
                            this.buildAllFindingsAndComplete(
                                    detected, docIds, eventSources, categories, queries, rules, onComplete);
                        },
                        e -> {
                            // Not cached: the next finding of these rules reads them again.
                            log.warn(
                                    "Failed to fetch rule metadata for finding {}, indexing without rule fields",
                                    detected.finding().getId(),
                                    e);
                            this.buildAllFindingsAndComplete(
                                    detected, docIds, eventSources, categories, queries, rules, onComplete);
                        }));
    }

    /** The cached metadata of a rule, or {@code null} when it has to be read. */
    private Map<String, Object> cachedRule(String ruleId) {
        CachedRule cached = this.ruleMetadataCache.get(ruleId);
        if (cached == null
                || this.threadPool.relativeTimeInMillis() - cached.readAt() >= RULE_CACHE_TTL.millis()) {
            return null;
        }
        return cached.source();
    }

    /**
     * Reads the stored rules behind a set of monitor queries and caches them. A rule that is not
     * stored is cached as empty, so that its findings do not look for it one by one.
     *
     * <p>The query of a standard rule carries the id of its document. The query of a custom rule
     * carries its Content Manager id, which its copy in the custom space holds as {@code
     * document.id}, except in a monitor built before 5.1.0 and not rebuilt yet, which carries the id
     * of that copy. So the rules are read by document id first, and what is left is searched.
     *
     * @param ruleIds the ids of the queries.
     * @param listener receives the rules found, by query id.
     */
    private void fetchRules(
            Set<String> ruleIds, ActionListener<Map<String, Map<String, Object>>> listener) {
        MultiGetRequest mget = new MultiGetRequest();
        for (String ruleId : ruleIds) {
            mget.add(new MultiGetRequest.Item(Rule.PRE_PACKAGED_RULES_INDEX, ruleId));
            mget.add(new MultiGetRequest.Item(Rule.CUSTOM_RULES_INDEX, ruleId));
        }
        try {
            this.client.multiGet(
                    mget,
                    ActionListener.wrap(
                            response -> {
                                Map<String, Map<String, Object>> found = new HashMap<>();
                                Set<String> unread = new HashSet<>();
                                for (MultiGetItemResponse item : response.getResponses()) {
                                    if (item.isFailed()) {
                                        if (ExceptionsHelper.unwrap(
                                                        item.getFailure().getFailure(), IndexNotFoundException.class)
                                                == null) {
                                            unread.add(item.getId());
                                        }
                                    } else if (item.getResponse().isExists()) {
                                        found.putIfAbsent(item.getId(), item.getResponse().getSourceAsMap());
                                    }
                                }
                                Set<String> left = new LinkedHashSet<>(ruleIds);
                                left.removeAll(found.keySet());
                                if (left.isEmpty()) {
                                    this.cacheRules(found);
                                    listener.onResponse(found);
                                    return;
                                }
                                this.searchCustomRules(
                                        left,
                                        ActionListener.wrap(
                                                custom -> {
                                                    found.putAll(custom);
                                                    left.removeAll(custom.keySet());
                                                    // A rule whose read failed may well exist.
                                                    left.removeAll(unread);
                                                    left.forEach(ruleId -> found.put(ruleId, Map.of()));
                                                    this.cacheRules(found);
                                                    listener.onResponse(found);
                                                },
                                                e -> {
                                                    // The finding may match standard rules too, which were read.
                                                    log.warn("Failed to read the metadata of custom rules {}", left, e);
                                                    this.cacheRules(found);
                                                    listener.onResponse(found);
                                                }));
                            },
                            listener::onFailure));
        } catch (Exception e) {
            // Synchronous failure (e.g. thread pool rejection) before the listener is wired in.
            listener.onFailure(e);
        }
    }

    /** Reads the custom space copy of the rules with the given Content Manager ids. */
    @SuppressWarnings("unchecked")
    private void searchCustomRules(
            Set<String> ruleIds, ActionListener<Map<String, Map<String, Object>>> listener) {
        SearchRequest request =
                new SearchRequest(Rule.CUSTOM_RULES_INDEX)
                        .indicesOptions(IndicesOptions.lenientExpandOpenHidden())
                        .preference(Preference.PRIMARY_FIRST.type())
                        .source(
                                new SearchSourceBuilder()
                                        .query(
                                                QueryBuilders.boolQuery()
                                                        .filter(
                                                                QueryBuilders.termsQuery(
                                                                        Rule.RULE + "." + Rule.DOCUMENT_ID_FIELD, ruleIds))
                                                        .filter(
                                                                QueryBuilders.termQuery(
                                                                        Rule.RULE + "." + Rule.SPACE_FIELD, "custom")))
                                        .size(10000));
        try {
            this.client.search(
                    request,
                    ActionListener.wrap(
                            response -> {
                                Map<String, Map<String, Object>> found = new HashMap<>();
                                for (SearchHit hit : response.getHits()) {
                                    Map<String, Object> source = hit.getSourceAsMap();
                                    String publicId = WazuhEnrichedFindingService.publicRuleId(source);
                                    if (publicId != null) {
                                        found.putIfAbsent(publicId, source);
                                    }
                                }
                                listener.onResponse(found);
                            },
                            listener::onFailure));
        } catch (Exception e) {
            listener.onFailure(e);
        }
    }

    private void cacheRules(Map<String, Map<String, Object>> rules) {
        long now = this.threadPool.relativeTimeInMillis();
        rules.forEach(
                (ruleId, source) -> this.ruleMetadataCache.put(ruleId, new CachedRule(source, now)));
    }

    /** The body of a stored rule: the rule indices keep each document as {@code {"rule": {...}}}. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> ruleBody(Map<String, Object> source) {
        return source.get(Rule.RULE) instanceof Map
                ? (Map<String, Object>) source.get(Rule.RULE)
                : source;
    }

    /** The Content Manager id of a stored rule, or {@code null} when it has none. */
    private static String publicRuleId(Map<String, Object> source) {
        if (WazuhEnrichedFindingService.ruleBody(source).get(Rule.DOCUMENT)
                        instanceof Map<?, ?> document
                && document.get(Rule.ID_FIELD) instanceof String id
                && !id.isBlank()) {
            return id;
        }
        return null;
    }

    /**
     * Generates and indexes M×N enriched findings (one per doc–rule combination), or M findings when
     * {@code queries} is empty (one per doc, without rule fields).
     *
     * <p>The synchronous build work (event-source copies and template interpolation) is offloaded to
     * the {@code GENERIC} thread pool so it does not run on the transport/listener thread that
     * completed the upstream MultiGet and would otherwise compete with request handling.
     *
     * <p>Wrapped in try/finally so {@link #enrichmentComplete()} always runs, even if a build throws
     * synchronously. Each doc is also guarded so a single bad event does not strand the in-flight
     * permit and stall {@link #findingsQueue} for the rest of the process's lifetime.
     */
    private void buildAllFindingsAndComplete(
            DetectedFinding detected,
            List<String> docIds,
            List<Map<String, Object>> eventSources,
            List<String> categories,
            List<DocLevelQuery> queries,
            Map<String, Map<String, Object>> rules,
            Runnable onComplete) {
        Finding finding = detected.finding();
        try {
            this.threadPool
                    .executor(ThreadPool.Names.GENERIC)
                    .execute(
                            () -> {
                                try {
                                    for (int i = 0; i < docIds.size(); i++) {
                                        try {
                                            this.buildDocAndIndex(
                                                    detected,
                                                    categories.get(i),
                                                    eventSources.get(i),
                                                    docIds.get(i),
                                                    queries,
                                                    rules);
                                        } catch (Exception e) {
                                            log.warn(
                                                    "Failed to build enriched finding for finding {} doc {}",
                                                    finding.getId(),
                                                    docIds.get(i),
                                                    e);
                                        }
                                    }
                                } finally {
                                    onComplete.run();
                                }
                            });
        } catch (Exception e) {
            // Submission was rejected (e.g. thread pool queue full). Signal completion for this
            // finding here so the batch's in-flight permit is not leaked; otherwise enrichment
            // stalls once maxInFlight is reached.
            log.warn(
                    "Failed to submit enrichment build for finding {}, releasing in-flight slot",
                    finding.getId(),
                    e);
            onComplete.run();
        }
    }

    // ── Step 3: assemble the enriched document ───────────────────────────────

    /**
     * Builds and indexes the enriched documents for a single triggering event. The per-doc base (full
     * event-source copy, the {@code event.*} object and the detector, monitor and finding under
     * {@code wazuh.*}) is built once and reused across all N rules; only the {@code wazuh.rule}
     * object varies per rule. When {@code queries} is empty the base doc is indexed once without rule
     * fields.
     *
     * <p>{@code @timestamp} stays the time of the event. When the detector generated the finding is
     * {@code wazuh.finding.detected_at}.
     *
     * <p>Each document is keyed by {@link #dedupId} over the triggering event and the rule that
     * matched it, which is what makes a reprocessed event rewrite its findings instead of appending
     * copies.
     *
     * <p>Reusing the base map is safe because {@link #indexEnrichedFinding} serializes the document
     * to bytes synchronously, so the map can be mutated for the next rule afterwards.
     */
    @SuppressWarnings("unchecked")
    private void buildDocAndIndex(
            DetectedFinding detected,
            String category,
            Map<String, Object> eventSource,
            String docId,
            List<DocLevelQuery> queries,
            Map<String, Map<String, Object>> rules) {
        Finding finding = detected.finding();

        // Per-doc base, built once and reused across all rules.
        Map<String, Object> doc = new HashMap<>(eventSource);

        // Top-level finding metadata — use the original event's timestamp
        doc.put("@timestamp", eventSource.get("@timestamp"));

        // event.* — merge existing event fields, then overlay doc_id and index
        Map<String, Object> eventObj = new HashMap<>();
        Object existingEvent = eventSource.get("event");
        if (existingEvent instanceof Map) {
            eventObj.putAll((Map<String, Object>) existingEvent);
        }
        eventObj.put("doc_id", docId);
        eventObj.put("index", finding.getIndex());
        doc.put("event", eventObj);

        // wazuh.* — keep what the event carries, then say what detected it, and when
        Map<String, Object> wazuhBase = new HashMap<>();
        if (eventSource.get("wazuh") instanceof Map) {
            wazuhBase.putAll((Map<String, Object>) eventSource.get("wazuh"));
        }
        if (this.mapsTraceability(category)) {
            wazuhBase.put(
                    "detector", Map.of("id", detected.detectorId(), "name", detected.detectorName()));
            wazuhBase.put("monitor", Map.of("id", finding.getMonitorId()));
            wazuhBase.put(
                    "finding",
                    Map.of("id", finding.getId(), "detected_at", finding.getTimestamp().toString()));
        }
        doc.put("wazuh", wazuhBase);

        if (queries.isEmpty()) {
            this.indexEnrichedFinding(category, doc, dedupId(finding.getIndex(), docId, null));
            return;
        }

        for (DocLevelQuery query : queries) {
            try {
                Map<String, Object> ruleMetadata = rules.getOrDefault(query.getId(), Map.of());
                String publicId = WazuhEnrichedFindingService.publicRuleId(ruleMetadata);
                String ruleId = publicId == null ? query.getId() : publicId;

                // wazuh.rule — added to a fresh copy of the base wazuh map per rule.
                Map<String, Object> wazuhObj = new HashMap<>(wazuhBase);
                wazuhObj.put("rule", this.buildRuleObject(ruleId, query, ruleMetadata, eventSource));
                doc.put("wazuh", wazuhObj);

                this.indexEnrichedFinding(category, doc, dedupId(finding.getIndex(), docId, ruleId));
            } catch (Exception e) {
                log.warn(
                        "Failed to build enriched finding for finding {} doc {} rule {}",
                        finding.getId(),
                        docId,
                        query.getId(),
                        e);
            }
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> buildRuleObject(
            String ruleId,
            DocLevelQuery query,
            Map<String, Object> ruleMetadata,
            Map<String, Object> eventSource) {
        Map<String, Object> nested = WazuhEnrichedFindingService.ruleBody(ruleMetadata);
        Map<String, Object> rule = new HashMap<>();
        rule.put("id", ruleId);

        // Interpolate title and tags against the triggering event. The monitor query has both as they
        // were when the detector was last built, which is not after every change of the rule.
        String title =
                nested.get(Rule.METADATA) instanceof Map<?, ?> metadata
                                && metadata.get(RuleMetadata.TITLE) instanceof String current
                        ? current
                        : query.getName();
        rule.put("title", TemplateInterpolator.interpolate(title, eventSource));
        rule.put(
                "tags",
                TemplateInterpolator.interpolateList(
                        WazuhEnrichedFindingService.ruleTags(nested, query), eventSource));

        // sigma_id is the rule's own upstream Sigma identifier: an optional field of the rule body
        // that is preserved on import and never changes. It is unrelated to the id of the rule. Rules
        // that
        // declare no upstream identifier have none, so the field is omitted rather than filled with
        // an unrelated id — consistent with level, status, compliance and mitre below.
        Object sigmaId = nested.get("sigma_id");
        if (sigmaId != null && !sigmaId.toString().isEmpty()) {
            rule.put("sigma_id", sigmaId.toString());
        }

        Object level = nested.get("level");
        if (level != null) {
            rule.put("level", level.toString());
        }

        Object status = nested.get("status");
        if (status != null) {
            rule.put("status", status.toString());
        }

        // Interpolate compliance and mitre maps against the triggering event
        Object compliance = nested.get("compliance");
        if (compliance instanceof Map) {
            Map<String, List<String>> interpolated =
                    TemplateInterpolator.interpolateMapOfLists((Map<String, ?>) compliance, eventSource);
            if (interpolated != null && !interpolated.isEmpty()) {
                rule.put("compliance", interpolated);
            }
        }

        Object mitre = nested.get("mitre");
        if (mitre instanceof Map) {
            Map<String, Object> interpolated =
                    TemplateInterpolator.interpolateNestedMitreMap((Map<String, ?>) mitre, eventSource);
            if (interpolated != null && !interpolated.isEmpty()) {
                rule.put("mitre", interpolated);
            }
        }

        return rule;
    }

    /**
     * Whether the findings of a category can say what detected them. The findings mapping is strict,
     * and after an upgrade a data stream gets the new fields only once the Setup plugin of an elected
     * cluster manager of this version adds them. A finding that carried them before, which happens on
     * the upgraded nodes of a rolling upgrade, would be refused and lost.
     */
    private boolean mapsTraceability(String category) {
        String stream = DetectorMonitorConfig.getWazuhFindingsIndex(category);
        IndexAbstraction findings =
                this.clusterService.state().metadata().getIndicesLookup().get(stream);
        IndexMetadata index = findings == null ? null : findings.getWriteIndex();
        if (index == null) {
            // Created by the first finding, from the current template.
            return true;
        }
        FindingsMapping known = this.findingsMappings.get(stream);
        if (known == null
                || !known.index().equals(index.getIndexUUID())
                || known.version() != index.getMappingVersion()) {
            // Reading the mapping parses all of it, so it is read once per version.
            known =
                    new FindingsMapping(
                            index.getIndexUUID(),
                            index.getMappingVersion(),
                            WazuhEnrichedFindingService.mapsTraceability(index.mapping()));
            this.findingsMappings.put(stream, known);
        }
        return known.traceability();
    }

    /**
     * Whether a findings mapping is recent enough; one without a version is not the Setup plugin's.
     */
    private static boolean mapsTraceability(MappingMetadata mapping) {
        return mapping == null
                || !(mapping.sourceAsMap().get("_meta") instanceof Map<?, ?> meta)
                || !(meta.get("schema_version") instanceof Number version)
                || version.intValue() >= TRACEABILITY_SCHEMA_VERSION;
    }

    /**
     * The tags of a rule as a detector gives them to its monitor query: its level, its integration
     * and then its own tags. Those of the query are used when the stored rule is not available.
     */
    private static List<String> ruleTags(Map<String, Object> rule, DocLevelQuery query) {
        if (!(rule.get(Rule.LEVEL) instanceof String level)
                || !(rule.get(Rule.CATEGORY) instanceof String category)
                || !(rule.get(Rule.TAGS) instanceof List<?> stored)) {
            return query.getTags();
        }
        List<String> tags = new ArrayList<>(List.of(level, category));
        for (Object tag : stored) {
            tags.add(String.valueOf(tag instanceof Map<?, ?> value ? value.get("value") : tag));
        }
        return tags;
    }

    // ── Step 4: buffer and bulk-index to wazuh-findings-v5-{category}-* ──────

    /**
     * Builds the deterministic document id of an enriched finding from the match it describes: the
     * concrete index and document id of the triggering event, plus the id of the rule that matched
     * it. Reprocessing the same event against the same rule therefore targets the same document, and
     * the {@code create} op_type a data stream requires turns the replay into a rejected write
     * instead of an indistinguishable copy.
     *
     * <p>Each part is length-prefixed before hashing, so no combination of index, document id and
     * rule id can produce the key of a different combination, whatever characters the parts contain —
     * a plain separator would need a character none of the three can hold. The digest is truncated to
     * 128 bits and base64url-encoded: collision risk stays negligible while the {@code _id} stays
     * short, which matters because every id lives in the terms dictionary of its backing index.
     *
     * <p>{@code ruleId} is the value the enriched document carries as {@code wazuh.rule.id}: the
     * Content Manager id of the rule, which promoting or updating the rule does not change. So an
     * event processed again after a promotion is still deduplicated, and a dashboard or a suite check
     * grouping on {@code (event.doc_id, wazuh.rule.id)} gets the same answer the write path did.
     *
     * @param eventIndex concrete index holding the triggering event
     * @param eventDocId document id of the triggering event
     * @param ruleId id of the matching rule, or {@code null} for a finding carrying no rule fields
     */
    static String dedupId(String eventIndex, String eventDocId, String ruleId) {
        StringBuilder key = new StringBuilder();
        for (String part : Arrays.asList(eventIndex, eventDocId, ruleId == null ? "" : ruleId)) {
            key.append(part.length()).append(':').append(part);
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            // Every Java platform is required to provide SHA-256; unreachable in practice.
            throw new IllegalStateException("SHA-256 is not available", e);
        }
        byte[] full = digest.digest(key.toString().getBytes(StandardCharsets.UTF_8));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(full, 16));
    }

    private void indexEnrichedFinding(String category, Map<String, Object> document, String dedupId) {
        String alias = DetectorMonitorConfig.getWazuhFindingsIndex(category);
        IndexRequest request =
                new IndexRequest(alias)
                        .id(dedupId)
                        .source(document, XContentType.JSON)
                        .opType(DocWriteRequest.OpType.CREATE)
                        .timeout(this.indexTimeout);

        this.pendingRequests.add(request);
        log.debug("Added enriched finding to pending requests: {}", document);
        if (this.pendingCount.incrementAndGet() % this.bulkBatchSize == 0) {
            this.drainAndFlush();
        }
    }

    /**
     * Called by the periodic schedule to resend the writes waiting for a retry, flush leftover index
     * requests, queue again the findings waiting to read their events, lift a pause of the reads, and
     * process queued findings. Retries go first: a bulk can fail inline (a cluster block is rejected
     * before the request leaves the node), and its writes would otherwise be resent in the same tick,
     * without waiting a flush interval. The same holds for reads, which can fail inline when {@link
     * #processQueue} sends them.
     */
    private void periodicFlush() {
        this.reportRejections();
        this.flushRetries();
        this.drainAndFlush();
        this.requeueReads();
        this.readsPaused = false;
        this.processQueue();
    }

    /**
     * Moves the findings waiting on {@link #readRetryQueue} back to {@link #findingsQueue}. Only
     * those queued before this call move, so a read that fails again waits for the next flush. They
     * are queued even past {@link #maxPending}: they were admitted once, and {@link
     * #maxPendingRetries} already bounds them.
     */
    private void requeueReads() {
        int remaining = this.readRetryQueueSize.get();
        PendingRead read;
        while (remaining-- > 0 && (read = this.readRetryQueue.poll()) != null) {
            this.readRetryQueueSize.decrementAndGet();
            this.findingsQueueSize.incrementAndGet();
            this.findingsQueue.add(read);
        }
    }

    /**
     * Logs the findings refused since the previous report, if any. Every periodic flush calls it, so
     * each refusal is reported within one flush interval, one line per interval however many findings
     * it refused, and a node that refuses nothing logs nothing.
     */
    private void reportRejections() {
        long refused = this.unreportedRejections.getAndSet(0);
        if (refused == 0) {
            return;
        }
        log.error(
                "Enrichment queue capacity reached ({} pending). Findings refused since the last report: {}, the latest of monitor {}. They are not written to the findings index. Total findings lost so far: {}",
                this.maxPending,
                refused,
                this.lastRejectedMonitorId,
                this.rejectedCount.get());
    }

    /**
     * Drains all pending index requests from the queue and fires a single bulk request. Safe to call
     * concurrently: {@link ConcurrentLinkedQueue#poll()} guarantees each item is delivered to exactly
     * one caller.
     */
    private void drainAndFlush() {
        List<PendingWrite> batch = new ArrayList<>();
        IndexRequest req;
        while ((req = this.pendingRequests.poll()) != null) {
            batch.add(new PendingWrite(req, 0));
        }
        this.sendBulk(batch);
    }

    /**
     * Resends the writes waiting on {@link #retryQueue}, in bulks of at most {@link #bulkBatchSize}
     * items so a large backlog does not turn into one oversized request. Only writes queued before
     * this call are sent: a write that fails again lands back on the queue for the next flush.
     */
    private void flushRetries() {
        int remaining = this.retryQueueSize.get();
        while (remaining > 0) {
            List<PendingWrite> batch = new ArrayList<>();
            PendingWrite write;
            while (batch.size() < this.bulkBatchSize
                    && batch.size() < remaining
                    && (write = this.retryQueue.poll()) != null) {
                this.retryQueueSize.decrementAndGet();
                batch.add(write);
            }
            if (batch.isEmpty()) {
                return;
            }
            remaining -= batch.size();
            log.debug("Resending {} enriched findings after a transient failure", batch.size());
            this.sendBulk(batch);
        }
    }

    private void sendBulk(List<PendingWrite> batch) {
        if (batch.isEmpty()) {
            return;
        }
        BulkRequest bulk = new BulkRequest().timeout(this.indexTimeout);
        for (PendingWrite write : batch) {
            bulk.add(write.request());
        }
        try (ThreadContext.StoredContext ignored = this.threadPool.getThreadContext().stashContext()) {
            log.debug("Flushing {} pending enriched findings", bulk.numberOfActions());
            this.client.bulk(
                    bulk,
                    ActionListener.wrap(
                            response -> this.handleBulkResponse(batch, response),
                            e -> this.handleBulkFailure(batch, e)));
        }
    }

    /**
     * Splits a bulk response into replays the deterministic {@code _id} rejected, transient failures
     * to resend, and failures to give up on. A duplicate {@code create} comes back as 409: that is
     * deduplication working, not an error, so it is counted and logged at debug. Transient failures
     * go back on {@link #retryQueue}; the rest are dropped and logged at error, listing only the
     * offending items instead of the whole batch.
     *
     * @param batch the writes the bulk was built from, in request order
     */
    private void handleBulkResponse(List<PendingWrite> batch, BulkResponse response) {
        if (!response.hasFailures()) {
            log.debug("Bulk indexing of enriched findings completed successfully");
            return;
        }
        int deduped = 0;
        List<String> failures = new ArrayList<>();
        for (BulkItemResponse item : response.getItems()) {
            if (!item.isFailed()) {
                continue;
            }
            BulkItemResponse.Failure failure = item.getFailure();
            if (failure.getStatus() == RestStatus.CONFLICT) {
                deduped++;
            } else if (!isRetryable(failure.getStatus(), failure.getCause())
                    || !this.retry(batch.get(item.getItemId()))) {
                failures.add(item.getId() + ": " + item.getFailureMessage());
            }
        }
        if (deduped > 0) {
            this.dedupedCount.addAndGet(deduped);
            log.debug("Discarded {} replayed enriched findings already indexed", deduped);
        }
        if (!failures.isEmpty()) {
            this.droppedCount.addAndGet(failures.size());
            log.error(
                    "Bulk indexing of enriched findings dropped {} findings: {}", failures.size(), failures);
        }
    }

    /**
     * Handles a bulk that failed as a whole, before any item was attempted: every write in it shares
     * the same cause, so they are all resent or all dropped.
     */
    private void handleBulkFailure(List<PendingWrite> batch, Exception e) {
        Throwable cause = ExceptionsHelper.unwrapCause(e);
        if (isRetryable(ExceptionsHelper.status(cause), cause)) {
            int dropped = 0;
            for (PendingWrite write : batch) {
                if (!this.retry(write)) {
                    dropped++;
                }
            }
            if (dropped == 0) {
                log.warn("Bulk indexing of enriched findings failed, will retry: {}", cause.toString());
                return;
            }
            this.droppedCount.addAndGet(dropped);
            log.error(
                    "Bulk indexing of enriched findings failed, dropped {} of {} findings",
                    dropped,
                    batch.size(),
                    e);
            return;
        }
        this.droppedCount.addAndGet(batch.size());
        log.error("Bulk indexing of enriched findings failed, dropped {} findings", batch.size(), e);
    }

    /**
     * Puts a write back on {@link #retryQueue} for the next periodic flush.
     *
     * @return {@code false} if the write is out of attempts or the queue is full, in which case the
     *     caller drops it
     */
    private boolean retry(PendingWrite write) {
        if (write.attempts() >= this.maxRetries) {
            return false;
        }
        if (this.retryQueueSize.incrementAndGet() > this.maxPendingRetries) {
            this.retryQueueSize.decrementAndGet();
            return false;
        }
        this.retryQueue.add(new PendingWrite(write.request(), write.attempts() + 1));
        this.retriedCount.incrementAndGet();
        return true;
    }

    /**
     * Whether a failed write may succeed if sent again unchanged. Load shedding (429), unavailable or
     * timed-out shards (503, 504), and blocks the cluster lifts on its own (the flood-stage disk
     * block is a 429, a cluster without a cluster-manager a 503) all clear up; a mapping error, a 403
     * write block, or a missing index do not. Lost connections to the node holding the shard report a
     * 500, so they are recognized by type.
     */
    static boolean isRetryable(RestStatus status, Throwable cause) {
        switch (status) {
            case TOO_MANY_REQUESTS:
            case SERVICE_UNAVAILABLE:
            case BAD_GATEWAY:
            case GATEWAY_TIMEOUT:
                return true;
            default:
                return ExceptionsHelper.unwrap(
                                cause, NodeClosedException.class, ConnectTransportException.class)
                        != null;
        }
    }

    /**
     * Number of replayed enriched findings discarded because their deterministic {@code _id} was
     * already indexed, accumulated over the lifetime of this node's service instance.
     */
    public long getDedupedCount() {
        return this.dedupedCount.get();
    }

    /** Number of writes put back on the retry queue after a transient failure. */
    public long getRetriedCount() {
        return this.retriedCount.get();
    }

    /** Number of enriched findings given up on, accumulated over this service instance's lifetime. */
    public long getDroppedCount() {
        return this.droppedCount.get();
    }

    /**
     * Number of findings refused because the enrichment queue was full, accumulated over this service
     * instance's lifetime.
     */
    public long getRejectedCount() {
        return this.rejectedCount.get();
    }

    /** Number of findings put back on the read retry queue, once per attempt. */
    public long getRetriedReadCount() {
        return this.retriedReadCount.get();
    }

    /**
     * Number of triggering events given up on because their read failed, accumulated over this
     * service instance's lifetime.
     */
    public long getUnreadCount() {
        return this.unreadCount.get();
    }

    /**
     * Number of triggering events given up on because they do not exist, accumulated over this
     * service instance's lifetime.
     */
    public long getMissingCount() {
        return this.missingCount.get();
    }

    /** An index request together with the number of times it has already been resent. */
    private record PendingWrite(IndexRequest request, int attempts) {}

    /**
     * A finding waiting for its triggering events to be read, with the ids of the events still to
     * read (all of them at first, only the ones not read after a failed attempt) and the number of
     * times they have already been read again.
     */
    private record PendingRead(DetectedFinding detected, List<String> docIds, int attempts) {
        Finding finding() {
            return this.detected.finding();
        }
    }

    /** A finding with the detector whose monitor generated it, which the finding does not carry. */
    record DetectedFinding(Finding finding, String detectorId, String detectorName) {}

    /** What the mapping of a write index, at one version, was found to hold. */
    private record FindingsMapping(String index, long version, boolean traceability) {}

    /** The stored rule, empty when there is none, and when it was read. */
    private record CachedRule(Map<String, Object> source, long readAt) {}
}
