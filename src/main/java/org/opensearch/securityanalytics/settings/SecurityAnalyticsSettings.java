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
package org.opensearch.securityanalytics.settings;

import org.opensearch.common.settings.Setting;
import org.opensearch.common.unit.TimeValue;

import java.util.concurrent.TimeUnit;

public class SecurityAnalyticsSettings {
    public static final String CORRELATION_INDEX = "index.correlation";
    public static final int minSystemIndexReplicas = 0;
    public static final int maxSystemIndexReplicas = 20;

    public static Setting<TimeValue> INDEX_TIMEOUT =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.index_timeout",
                    TimeValue.timeValueSeconds(60),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Long DEFAULT_MAX_ACTIONABLE_ALERT_COUNT = 50L;

    public static final Setting<Boolean> ALERT_HISTORY_ENABLED =
            Setting.boolSetting(
                    "plugins.security_analytics.alert_history_enabled",
                    false,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Boolean> FINDING_HISTORY_ENABLED =
            Setting.boolSetting(
                    "plugins.security_analytics.alert_finding_enabled",
                    false,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> ALERT_HISTORY_ROLLOVER_PERIOD =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.alert_history_rollover_period",
                    TimeValue.timeValueHours(12),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> FINDING_HISTORY_ROLLOVER_PERIOD =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.alert_finding_rollover_period",
                    TimeValue.timeValueHours(12),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> CORRELATION_HISTORY_ROLLOVER_PERIOD =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.correlation_history_rollover_period",
                    TimeValue.timeValueHours(12),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> ALERT_HISTORY_INDEX_MAX_AGE =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.alert_history_max_age",
                    new TimeValue(30, TimeUnit.DAYS),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> FINDING_HISTORY_INDEX_MAX_AGE =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.finding_history_max_age",
                    new TimeValue(30, TimeUnit.DAYS),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> CORRELATION_HISTORY_INDEX_MAX_AGE =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.correlation_history_max_age",
                    new TimeValue(30, TimeUnit.DAYS),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Long> ALERT_HISTORY_MAX_DOCS =
            Setting.longSetting(
                    "plugins.security_analytics.alert_history_max_docs",
                    1000L,
                    0L,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Long> FINDING_HISTORY_MAX_DOCS =
            Setting.longSetting(
                    "plugins.security_analytics.alert_finding_max_docs",
                    1000L,
                    0L,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic,
                    Setting.Property.Deprecated);

    public static final Setting<Long> CORRELATION_HISTORY_MAX_DOCS =
            Setting.longSetting(
                    "plugins.security_analytics.correlation_history_max_docs",
                    1000L,
                    0L,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> ALERT_HISTORY_RETENTION_PERIOD =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.alert_history_retention_period",
                    new TimeValue(60, TimeUnit.DAYS),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> FINDING_HISTORY_RETENTION_PERIOD =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.finding_history_retention_period",
                    new TimeValue(60, TimeUnit.DAYS),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<TimeValue> CORRELATION_HISTORY_RETENTION_PERIOD =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.correlation_history_retention_period",
                    new TimeValue(60, TimeUnit.DAYS),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Boolean> FILTER_BY_BACKEND_ROLES =
            Setting.boolSetting(
                    "plugins.security_analytics.filter_by_backend_roles",
                    false,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Boolean> ENABLE_WORKFLOW_USAGE =
            Setting.boolSetting(
                    "plugins.security_analytics.enable_workflow_usage",
                    true,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Boolean> IS_CORRELATION_INDEX_SETTING =
            Setting.boolSetting(CORRELATION_INDEX, false, Setting.Property.IndexScope);

    public static final Setting<TimeValue> CORRELATION_TIME_WINDOW =
            Setting.positiveTimeSetting(
                    "plugins.security_analytics.correlation_time_window",
                    new TimeValue(5, TimeUnit.MINUTES),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /** Setting which enables auto correlations */
    public static final Setting<Boolean> ENABLE_AUTO_CORRELATIONS =
            Setting.boolSetting(
                    "plugins.security_analytics.auto_correlations_enabled",
                    false,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<String> DEFAULT_MAPPING_SCHEMA =
            Setting.simpleString(
                    "plugins.security_analytics.mappings.default_schema",
                    "ecs",
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Boolean> ENABLE_DETECTORS_WITH_DEDICATED_QUERY_INDICES =
            Setting.boolSetting(
                    "plugins.security_analytics.enable_detectors_with_dedicated_query_indices",
                    true,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final Setting<Boolean> ENRICHED_FINDINGS_ENABLED =
            Setting.boolSetting(
                    "plugins.security_analytics.enriched_findings_index_enabled",
                    true,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of rule-metadata entries cached in memory by {@code
     * WazuhEnrichedFindingService}. Bounds heap growth: each entry holds a full rule document
     * (including compliance and MITRE maps). Least-recently-used entries are evicted past this size
     * and re-fetched on demand.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_RULE_CACHE_MAX_SIZE =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_rule_cache_max_size",
                    10000,
                    0,
                    Setting.Property.NodeScope);

    public static final int DEFAULT_MAX_RULES_PER_DETECTOR = 50;
    private static final int MINIMUM_MAX_RULES_PER_DETECTOR = 0;

    /**
     * Maximum number of rules allowed per input of a user-created detector. Requests that would
     * exceed this limit are rejected with a 400 error. Standard detectors created by the Content
     * Manager plugin are not limited.
     */
    public static final Setting<Integer> MAX_RULES_PER_DETECTOR =
            Setting.intSetting(
                    "plugins.security_analytics.max_rules_per_detector",
                    DEFAULT_MAX_RULES_PER_DETECTOR,
                    MINIMUM_MAX_RULES_PER_DETECTOR,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    public static final int DEFAULT_MAX_DETECTORS = 10;
    private static final int MINIMUM_MAX_DETECTORS = 0;

    /**
     * Maximum number of user-created threat detectors allowed. Standard detectors created by the
     * Content Manager plugin are not counted towards this limit.
     */
    public static final Setting<Integer> MAX_DETECTORS =
            Setting.intSetting(
                    "plugins.security_analytics.max_detectors",
                    DEFAULT_MAX_DETECTORS,
                    MINIMUM_MAX_DETECTORS,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * TTL for the in-memory monitor-id to detector cache consulted by {@code
     * TransportCorrelateFindingAction}. Eliminates the per-finding nested-query lookup against the
     * detectors index when many findings of one fan-out share the same monitor id. Set to zero to
     * disable the cache entirely.
     */
    public static final Setting<TimeValue> CORRELATION_DETECTOR_CACHE_TTL =
            Setting.timeSetting(
                    "plugins.security_analytics.correlation.detector_cache_ttl",
                    TimeValue.timeValueMinutes(5),
                    TimeValue.timeValueSeconds(0),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of correlation pipelines allowed to run concurrently in {@code
     * TransportCorrelateFindingAction}. Bounds peak demand on the search thread pool when doc-level
     * alerting fan-outs publish many findings at once; excess findings queue until a slot frees up.
     */
    public static final Setting<Integer> CORRELATION_MAX_IN_FLIGHT_FINDINGS =
            Setting.intSetting(
                    "plugins.security_analytics.correlation.max_in_flight_findings",
                    50,
                    1,
                    1000,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of findings allowed to wait in the correlation backlog (the pending queue) in
     * {@code TransportCorrelateFindingAction}.
     */
    public static final Setting<Integer> CORRELATION_MAX_PENDING_FINDINGS =
            Setting.intSetting(
                    "plugins.security_analytics.correlation.max_pending_findings",
                    10000,
                    1,
                    1000000,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * TTL for the in-memory caches of slow-changing correlation metadata (log type list and
     * correlation rules by detector type). Each cached lookup eliminates a per-finding {@code size:
     * 10000} search against the corresponding system index. Set to zero to disable both caches.
     */
    public static final Setting<TimeValue> CORRELATION_METADATA_CACHE_TTL =
            Setting.timeSetting(
                    "plugins.security_analytics.correlation.metadata_cache_ttl",
                    TimeValue.timeValueMinutes(5),
                    TimeValue.timeValueSeconds(0),
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Whether to apply ingestion backpressure by write-blocking the events indices when the
     * correlation backlog fills. When the backlog reaches {@link
     * #EVENTS_BACKPRESSURE_HIGH_WATERMARK_PERCENT} of {@link #CORRELATION_MAX_PENDING_FINDINGS}, the
     * events indices are made read-only so no new events (and therefore no new findings) are
     * ingested, letting the backlog drain; once the backlog of every node is back at {@link
     * #EVENTS_BACKPRESSURE_LOW_WATERMARK_PERCENT}, the block is lifted.
     *
     * <p>Off by default. The backlog is bounded whether the block is on or off: a finding that
     * arrives with the backlog full is still enriched and stored, and skips correlation. The block
     * does not bound the backlog; it refuses event writes so that fewer findings arrive.
     */
    public static final Setting<Boolean> EVENTS_BACKPRESSURE_ENABLED =
            Setting.boolSetting(
                    "plugins.security_analytics.correlation.events_backpressure.enabled",
                    false,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Correlation-backlog level, as a percentage of {@link #CORRELATION_MAX_PENDING_FINDINGS}, at or
     * above which the events indices are write-blocked. Default 100 (block when the backlog is full).
     */
    public static final Setting<Integer> EVENTS_BACKPRESSURE_HIGH_WATERMARK_PERCENT =
            Setting.intSetting(
                    "plugins.security_analytics.correlation.events_backpressure.high_watermark_percent",
                    100,
                    1,
                    100,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Correlation-backlog level, as a percentage of {@link #CORRELATION_MAX_PENDING_FINDINGS}, at or
     * below which a node no longer needs the events-index write block. The block is lifted (reopened)
     * once no node needs it.
     */
    public static final Setting<Integer> EVENTS_BACKPRESSURE_LOW_WATERMARK_PERCENT =
            Setting.intSetting(
                    "plugins.security_analytics.correlation.events_backpressure.low_watermark_percent",
                    60,
                    0,
                    99,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Marks an events index that the events backpressure write-blocked. The marker is set and removed
     * in the same settings update as the write block, and only marked indices are unblocked, so a
     * write block set by anything else stays in place.
     */
    public static final Setting<Boolean> EVENTS_BACKPRESSURE_BLOCK =
            Setting.boolSetting(
                    "index.security_analytics.events_backpressure_block",
                    false,
                    Setting.Property.IndexScope,
                    Setting.Property.Dynamic);

    /**
     * Number of enriched findings accumulated before a bulk index request is fired by {@code
     * WazuhEnrichedFindingService}.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_BULK_SIZE =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_bulk_size",
                    100,
                    10,
                    1000,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of concurrent async enrichment chains in {@code WazuhEnrichedFindingService}.
     * Bounds peak demand on the transport layer when many findings are published at once.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_MAX_IN_FLIGHT =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_max_in_flight",
                    5,
                    1,
                    10,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Interval in seconds at which leftover pending index requests are flushed by {@code
     * WazuhEnrichedFindingService} regardless of batch size.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_FLUSH_INTERVAL =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_flush_interval",
                    5,
                    1,
                    60,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of findings drained from the queue per in-flight permit in {@code
     * WazuhEnrichedFindingService}. The batch's triggering events are fetched in a single combined
     * source-doc MultiGet instead of one MultiGet per finding, eliminating most round-trips to the
     * event index under load.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_ENRICH_BATCH_SIZE =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_enrich_batch_size",
                    100,
                    1,
                    1000,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of times {@code WazuhEnrichedFindingService} resends an enriched finding whose
     * write failed for a transient reason (rejection, unavailable shard, retryable cluster block),
     * and reads again a triggering event that was not found or whose read failed for such a reason.
     * Retries are sent on the periodic flush, so a finding is given up on after at least this many
     * flush intervals. A value of 0 disables retries.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_MAX_RETRIES =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_max_retries",
                    5,
                    0,
                    20,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of enriched findings allowed to wait for a write retry in {@code
     * WazuhEnrichedFindingService}, and of findings allowed to wait to read their triggering events
     * again. Each bound applies on its own. Bounds heap growth during a long outage: past this size,
     * failed writes and reads are dropped and counted instead of queued. A write rejected while the
     * write retry queue is at least half full also pauses the writes and the reads until a write
     * resent by a periodic flush is accepted.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_MAX_PENDING_RETRIES =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_max_pending_retries",
                    10000,
                    0,
                    1000000,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of findings allowed to wait for enrichment in {@code
     * WazuhEnrichedFindingService}. A detector run publishes all its findings at once and every one
     * of them is enriched, so the queue absorbs whole runs; this bound only protects the heap when
     * findings keep arriving faster than they are enriched. Past it, findings are refused and
     * counted: each one is a finding missing from {@code wazuh-findings-v5-*}.
     */
    public static final Setting<Integer> ENRICHED_FINDINGS_MAX_PENDING =
            Setting.intSetting(
                    "plugins.security_analytics.enriched_findings_max_pending",
                    100000,
                    1,
                    1000000,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);

    /**
     * Maximum number of findings that can be updated in a single request to {@code
     * RestUpdateFindingsAction}. A value of 0 disables the case management bulk update endpoint.
     */
    public static final Setting<Integer> MAX_CASE_MANAGEMENT_BULK_SIZE =
            Setting.intSetting(
                    "plugins.security_analytics.max_case_management_bulk_size",
                    10,
                    0,
                    100,
                    Setting.Property.NodeScope,
                    Setting.Property.Dynamic);
}
