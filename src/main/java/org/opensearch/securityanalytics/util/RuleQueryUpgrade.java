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
package org.opensearch.securityanalytics.util;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.admin.cluster.node.info.NodeInfo;
import org.opensearch.action.admin.cluster.node.info.NodesInfoRequest;
import org.opensearch.action.admin.cluster.node.info.NodesInfoResponse;
import org.opensearch.action.admin.cluster.node.info.PluginsAndModules;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.IndicesOptions;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.cluster.ClusterChangedEvent;
import org.opensearch.cluster.ClusterStateListener;
import org.opensearch.cluster.block.ClusterBlockLevel;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.LoggingDeprecationHandler;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.commons.InjectSecurity;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.plugins.PluginInfo;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.action.IndexDetectorAction;
import org.opensearch.securityanalytics.action.IndexDetectorRequest;
import org.opensearch.securityanalytics.config.monitors.DetectorMonitorConfig;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.model.DetectorRule;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.rules.backend.OSQueryBackend;
import org.opensearch.securityanalytics.rules.backend.QueryBackend;
import org.opensearch.securityanalytics.rules.objects.SigmaRule;
import org.opensearch.threadpool.Scheduler;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Brings the user's rules and detectors up to date with the rule compiler and the query index
 * analysis of this version, so that an upgrade needs no user action.
 *
 * <p>A rule is compiled once, when it is indexed, and its queries are stored with it; a detector
 * copies them into its monitor and percolates them against a query index whose analysis is fixed
 * when the index is created. A version that changes how rules compile, or how a query index
 * analyzes values, therefore changes nothing until each rule is indexed again and each detector is
 * rebuilt. Rules matching whatever their case is such a change on both counts: the default form of
 * a string field is now lowercased, and {@code |re} and the {@code cased} modifier match a
 * case-preserving sub-field.
 *
 * <p>The same rebuild moves a detector to the rule ids of this version. Up to 5.0.x the query of a
 * custom rule carried the id of its rule document, which findings showed as {@code wazuh.rule.id};
 * it now carries the Content Manager id. Every detector of those versions has a query index without
 * the current analysis, so every one of them is rebuilt.
 *
 * <p>Only user content is handled here: the rules of the custom rule index (the draft, test and
 * custom spaces) and the detectors outside the standard space. The standard content comes from the
 * content manager, which indexes its rules again and rebuilds its detectors when it loads them.
 *
 * <p>This runs on the elected cluster manager, in the background, until everything is up to date:
 *
 * <ol>
 *   <li>every user rule is compiled again from its stored text, the way it was compiled when
 *       indexed, and the queries that changed are stored;
 *   <li>every user detector that uses a changed rule, or whose query index predates the
 *       case-insensitive analysis, is rebuilt. The rebuild recompiles the monitor from the stored
 *       queries and, for a stale query index, moves the detector to a new one ({@code
 *       TransportIndexDetectorAction}).
 * </ol>
 *
 * <p>Both steps are idempotent: once the rules and the detectors are current, a run reads them and
 * writes nothing. It waits until every node runs this plugin version, because a monitor rebuilt
 * with the current query index mappings cannot be read by an older node, and it tries again, less
 * often each time, while a detector cannot be rebuilt. Each detector is rebuilt as its owner, so
 * that the rebuild passes the same checks as an update by that user.
 */
public class RuleQueryUpgrade implements ClusterStateListener {
    private static final Logger log = LogManager.getLogger(RuleQueryUpgrade.class);

    /** The plugin whose version every node must run before the upgrade starts. */
    static final String PLUGIN_NAME = "wazuh-indexer-security-analytics";

    /** How long after the cluster manager is elected the upgrade starts, so startup work settles. */
    private static final TimeValue START_DELAY = TimeValue.timeValueSeconds(30);

    /**
     * How long to wait before trying again while some nodes run another version, and after the first
     * failed run.
     */
    static final TimeValue RETRY_DELAY = TimeValue.timeValueMinutes(5);

    /** The longest wait between failed runs. */
    static final TimeValue MAX_RETRY_DELAY = TimeValue.timeValueHours(1);

    /** Timeout of each request the upgrade makes. */
    private static final TimeValue REQUEST_TIMEOUT = TimeValue.timeValueMinutes(2);

    /** More rules than any rule index holds, so that one search reads them all. */
    private static final int MAX_DOCUMENTS = 10000;

    private final Client client;
    private final ClusterService clusterService;
    private final ThreadPool threadPool;
    private final LogTypeService logTypeService;
    private final NamedXContentRegistry xContentRegistry;

    /** Guards the scheduling state below. */
    private final Object lock = new Object();

    /** The next run, or null when none is scheduled. */
    private Scheduler.ScheduledCancellable next;

    /** Whether a run is in progress. */
    private boolean running;

    /** Whether a run brought everything up to date, so that this node has nothing left to do. */
    private boolean upToDate;

    /** The failed runs so far, to wait longer before each new one. */
    private int failedRuns;

    /**
     * The user rules whose queries changed, kept until every user detector that uses them is rebuilt:
     * once stored, a rule compiles to its stored queries and no longer shows as changed. Only the run
     * in progress reads and writes it.
     */
    private final Set<String> changedRules = new HashSet<>();

    /** What a run achieved. */
    enum Outcome {
        /** The user rules and detectors are up to date. */
        UP_TO_DATE,
        /** Some nodes run another version: nothing was changed. */
        WAITING_FOR_NODES,
        /** A step failed, or some detectors could not be rebuilt. */
        FAILED,
        /** This node is no longer the cluster manager: the new one runs it. */
        NOT_CLUSTER_MANAGER
    }

    public RuleQueryUpgrade(
            Client client,
            ClusterService clusterService,
            ThreadPool threadPool,
            LogTypeService logTypeService,
            NamedXContentRegistry xContentRegistry) {
        this.client = client;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
        this.logTypeService = logTypeService;
        this.xContentRegistry = xContentRegistry;
    }

    @Override
    public void clusterChanged(ClusterChangedEvent event) {
        if (!event.localNodeClusterManager()
                || event.state().blocks().hasGlobalBlockWithLevel(ClusterBlockLevel.METADATA_WRITE)) {
            return;
        }
        synchronized (this.lock) {
            // Armed again whenever this node is elected and has work left: a run that finds another
            // node elected stops without scheduling the next one.
            if (!this.upToDate && !this.running && this.next == null) {
                this.schedule(START_DELAY);
            }
        }
    }

    /** Schedules the next run. Called with {@link #lock} held. */
    private void schedule(TimeValue delay) {
        this.next = this.threadPool.schedule(this::runAttempt, delay, ThreadPool.Names.GENERIC);
    }

    private void runAttempt() {
        synchronized (this.lock) {
            this.next = null;
            this.running = true;
        }
        Outcome outcome = Outcome.FAILED;
        try {
            if (!this.clusterService.state().nodes().isLocalNodeElectedClusterManager()) {
                outcome = Outcome.NOT_CLUSTER_MANAGER;
            } else {
                try (ThreadContext.StoredContext ignored =
                        this.client.threadPool().getThreadContext().stashContext()) {
                    outcome = this.run();
                }
            }
        } catch (Exception e) {
            log.warn("Could not bring user rules and detectors up to date: {}", e.getMessage());
        } finally {
            synchronized (this.lock) {
                this.running = false;
                this.afterRun(outcome);
            }
        }
    }

    /** Schedules what follows a run. Called with {@link #lock} held. */
    private void afterRun(Outcome outcome) {
        switch (outcome) {
            case UP_TO_DATE:
                this.upToDate = true;
                break;
            case WAITING_FOR_NODES:
                this.schedule(RETRY_DELAY);
                break;
            case FAILED:
                this.failedRuns++;
                TimeValue delay = RuleQueryUpgrade.retryDelay(this.failedRuns);
                log.info("Trying again to bring user rules and detectors up to date in {}", delay);
                this.schedule(delay);
                break;
            case NOT_CLUSTER_MANAGER:
                // Scheduled again by clusterChanged if this node is elected again.
                break;
        }
    }

    /**
     * How long to wait after a number of failed runs: twice as long after each one, up to {@link
     * #MAX_RETRY_DELAY}, so that a detector that cannot be rebuilt is not reported too often.
     *
     * @param failedRuns the failed runs so far, at least 1.
     * @return the delay before the next run.
     */
    static TimeValue retryDelay(int failedRuns) {
        long minutes = RETRY_DELAY.minutes() << Math.min(Math.max(failedRuns - 1, 0), 10);
        return TimeValue.timeValueMinutes(Math.min(minutes, MAX_RETRY_DELAY.minutes()));
    }

    /**
     * Runs both steps.
     *
     * @return what the run achieved.
     */
    Outcome run() throws Exception {
        if (!this.allNodesRunThisVersion()) {
            log.info(
                    "Waiting for every node to run this version before updating user rules and detectors");
            return Outcome.WAITING_FOR_NODES;
        }
        Recompiled recompiled = this.recompileUserRules();
        this.changedRules.addAll(recompiled.ruleIds());
        Rebuilt rebuilt = this.rebuildDetectors(this.changedRules);
        if (rebuilt.failed() > 0) {
            log.warn(
                    "Brought {} user rules and {} user detectors up to date with this version; "
                            + "{} user detectors could not be rebuilt",
                    recompiled.documents(),
                    rebuilt.succeeded(),
                    rebuilt.failed());
            return Outcome.FAILED;
        }
        this.changedRules.clear();
        if (recompiled.documents() > 0 || rebuilt.succeeded() > 0) {
            log.info(
                    "Brought {} user rules and {} user detectors up to date with this version",
                    recompiled.documents(),
                    rebuilt.succeeded());
        } else {
            log.debug("User rules and detectors are up to date");
        }
        return Outcome.UP_TO_DATE;
    }

    /** Whether every node of the cluster runs the same version of this plugin as this node. */
    private boolean allNodesRunThisVersion() {
        NodesInfoResponse response =
                this.client
                        .admin()
                        .cluster()
                        .nodesInfo(
                                new NodesInfoRequest()
                                        .clear()
                                        .addMetric(NodesInfoRequest.Metric.PLUGINS.metricName()))
                        .actionGet(REQUEST_TIMEOUT);
        if (response.hasFailures()) {
            return false;
        }
        String localNode = this.clusterService.localNode().getId();
        String local = null;
        List<String> versions = new ArrayList<>();
        for (NodeInfo node : response.getNodes()) {
            String version = RuleQueryUpgrade.pluginVersion(node.getInfo(PluginsAndModules.class));
            versions.add(version);
            if (node.getNode().getId().equals(localNode)) {
                local = version;
            }
        }
        return RuleQueryUpgrade.sameVersionEverywhere(local, versions);
    }

    /** The version of this plugin among a node's plugins, or null when the node does not run it. */
    private static String pluginVersion(PluginsAndModules plugins) {
        if (plugins == null) {
            return null;
        }
        return plugins.getPluginInfos().stream()
                .filter(plugin -> PLUGIN_NAME.equals(plugin.getName()))
                .map(PluginInfo::getVersion)
                .findFirst()
                .orElse(null);
    }

    /**
     * Whether every node that runs this plugin runs the version of this node.
     *
     * <p>A node without the plugin, such as a client or a coordinating-only node, runs no detector
     * and reads no monitor of one, so it does not hold the upgrade back.
     *
     * @param local the version this node runs.
     * @param versions the version each node runs, null for a node without the plugin.
     * @return true when the upgrade can start.
     */
    static boolean sameVersionEverywhere(String local, Collection<String> versions) {
        return local != null && versions.stream().filter(Objects::nonNull).allMatch(local::equals);
    }

    /**
     * Compiles every rule of the custom rule index again, with its log type's field mappings as when
     * it was indexed, and stores the queries that changed.
     *
     * @return how many rule documents changed, and the ids of their rules.
     */
    @SuppressWarnings("unchecked")
    Recompiled recompileUserRules() throws Exception {
        String index = Rule.CUSTOM_RULES_INDEX;
        if (this.clusterService.state().metadata().index(index) == null) {
            return new Recompiled(0, Set.of());
        }
        SearchResponse response =
                this.client
                        .search(
                                new SearchRequest(index)
                                        .indicesOptions(IndicesOptions.lenientExpandOpenHidden())
                                        .source(
                                                new SearchSourceBuilder()
                                                        .query(QueryBuilders.matchAllQuery())
                                                        .size(MAX_DOCUMENTS)))
                        .actionGet(REQUEST_TIMEOUT);
        Map<String, Map<String, String>> fieldMappingsByCategory = new HashMap<>();
        BulkRequest bulk = new BulkRequest().setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE);
        Set<String> changed = new HashSet<>();
        for (SearchHit hit : response.getHits().getHits()) {
            Map<String, Object> rule = (Map<String, Object>) hit.getSourceAsMap().get("rule");
            if (rule == null || !(rule.get("rule") instanceof String)) {
                continue;
            }
            String category = String.valueOf(rule.get("category"));
            Map<String, String> fieldMappings = fieldMappingsByCategory.get(category);
            if (fieldMappings == null) {
                fieldMappings = this.fieldMappings(category);
                fieldMappingsByCategory.put(category, fieldMappings);
            }
            Compiled compiled = RuleQueryUpgrade.compile((String) rule.get("rule"), fieldMappings);
            if (compiled == null) {
                log.warn(
                        "Rule [{}] in [{}] no longer compiles and keeps its stored queries",
                        hit.getId(),
                        index);
                continue;
            }
            if (compiled.matches(rule)) {
                continue;
            }
            changed.addAll(RuleQueryUpgrade.ruleIds(hit.getId(), rule));
            bulk.add(new UpdateRequest(index, hit.getId()).doc(Map.of("rule", compiled.asDocument())));
        }
        if (bulk.numberOfActions() > 0) {
            BulkResponse bulkResponse = this.client.bulk(bulk).actionGet(REQUEST_TIMEOUT);
            if (bulkResponse.hasFailures()) {
                throw new IllegalStateException(
                        "Could not store the recompiled queries in ["
                                + index
                                + "]: "
                                + bulkResponse.buildFailureMessage());
            }
        }
        return new Recompiled(bulk.numberOfActions(), changed);
    }

    /**
     * The rule documents whose queries changed: how many, and the ids of their rules, which are their
     * document ids and the content manager ids detectors list them by. A rule has one document in
     * each of the draft, test and custom spaces, all with the same content manager id.
     */
    record Recompiled(int documents, Set<String> ruleIds) {}

    /**
     * The ids a user rule is known by: the id of its document, and the id of the content manager
     * document it was indexed from, which is the one the custom rules of a detector list.
     *
     * @param documentId the id of the rule document.
     * @param rule the rule of the document.
     * @return the ids, without duplicates.
     */
    static Set<String> ruleIds(String documentId, Map<String, Object> rule) {
        Set<String> ids = new HashSet<>();
        ids.add(documentId);
        if (rule.get(Rule.DOCUMENT) instanceof Map<?, ?> document
                && document.get("id") instanceof String contentManagerId) {
            ids.add(contentManagerId);
        }
        return ids;
    }

    private Map<String, String> fieldMappings(String category) {
        PlainActionFuture<Map<String, String>> future = new PlainActionFuture<>();
        this.logTypeService.getRuleFieldMappings(category, future);
        return future.actionGet(REQUEST_TIMEOUT);
    }

    /**
     * The queries and field names of a user rule compiled with the current compiler, or null when the
     * rule no longer compiles.
     */
    static Compiled compile(String ruleText, Map<String, String> fieldMappings) {
        try {
            SigmaRule parsed = SigmaRule.fromYaml(ruleText, true);
            if (parsed.getErrors() != null && !parsed.getErrors().getErrors().isEmpty()) {
                return null;
            }
            QueryBackend backend = new OSQueryBackend(fieldMappings, true);
            List<String> queries =
                    backend.convertRule(parsed).stream().map(Object::toString).collect(Collectors.toList());
            return new Compiled(queries, new ArrayList<>(backend.getQueryFields().keySet()));
        } catch (Exception e) {
            return null;
        }
    }

    /** The compiled queries and field names of a rule, as the rule document stores them. */
    record Compiled(List<String> queries, List<String> queryFieldNames) {

        /** Whether a stored rule document holds these queries and field names already. */
        boolean matches(Map<String, Object> rule) {
            return this.queries.equals(Compiled.values(rule.get("queries")))
                    && new HashSet<>(this.queryFieldNames)
                            .equals(new HashSet<>(Compiled.values(rule.get(Rule.QUERY_FIELD_NAMES))));
        }

        /** The fields of the rule document that hold the compiled queries. */
        Map<String, Object> asDocument() {
            return Map.of(
                    "queries",
                    Compiled.asValues(this.queries),
                    Rule.QUERY_FIELD_NAMES,
                    Compiled.asValues(this.queryFieldNames));
        }

        @SuppressWarnings("unchecked")
        private static List<String> values(Object stored) {
            if (!(stored instanceof List)) {
                return List.of();
            }
            return ((List<Object>) stored)
                    .stream()
                            .map(
                                    value ->
                                            value instanceof Map ? ((Map<String, Object>) value).get("value") : value)
                            .map(String::valueOf)
                            .collect(Collectors.toList());
        }

        private static List<Map<String, String>> asValues(List<String> values) {
            return values.stream().map(value -> Map.of("value", value)).collect(Collectors.toList());
        }
    }

    /** How many detectors a run rebuilt, and how many it could not. */
    record Rebuilt(int succeeded, int failed) {}

    /**
     * Rebuilds, one at a time, every user detector that uses one of the changed rules or whose query
     * index predates the case-insensitive analysis.
     *
     * @return how many detectors were rebuilt, and how many could not be.
     */
    Rebuilt rebuildDetectors(Set<String> changedRules) throws Exception {
        if (this.clusterService.state().metadata().index(Detector.DETECTORS_INDEX) == null) {
            return new Rebuilt(0, 0);
        }
        SearchResponse response =
                this.client
                        .search(
                                new SearchRequest(Detector.DETECTORS_INDEX)
                                        .indicesOptions(IndicesOptions.lenientExpandOpenHidden())
                                        .source(
                                                new SearchSourceBuilder()
                                                        .query(QueryBuilders.matchAllQuery())
                                                        .seqNoAndPrimaryTerm(true)
                                                        .version(true)
                                                        .size(MAX_DOCUMENTS)))
                        .actionGet(REQUEST_TIMEOUT);
        int rebuilt = 0;
        int failed = 0;
        for (SearchHit hit : response.getHits().getHits()) {
            Detector detector;
            try (XContentParser parser =
                    XContentType.JSON
                            .xContent()
                            .createParser(
                                    this.xContentRegistry,
                                    LoggingDeprecationHandler.INSTANCE,
                                    hit.getSourceAsString())) {
                detector = Detector.docParse(parser, hit.getId(), hit.getVersion());
            } catch (Exception e) {
                log.warn(
                        "Could not read detector [{}] to bring it up to date: {}", hit.getId(), e.getMessage());
                // Not tried again: it would not read any better.
                continue;
            }
            if (!RuleQueryUpgrade.needsRebuild(
                    detector, changedRules, this.clusterService.state().metadata())) {
                continue;
            }
            // As its owner: with filter_by_backend_roles, an update without a user is refused. The
            // detector keeps its owner either way, since an update stores the owner it had.
            try (InjectSecurity owner =
                    new InjectSecurity(
                            detector.getId(),
                            this.clusterService.getSettings(),
                            this.client.threadPool().getThreadContext())) {
                owner.injectUserInfo(detector.getUser());
                this.client
                        .execute(
                                IndexDetectorAction.INSTANCE,
                                new IndexDetectorRequest(
                                        detector.getId(),
                                        WriteRequest.RefreshPolicy.IMMEDIATE,
                                        RestRequest.Method.PUT,
                                        detector))
                        .actionGet(REQUEST_TIMEOUT);
                rebuilt++;
            } catch (Exception e) {
                // One detector must not hold back the others; it is tried again on the next run.
                log.warn("Could not rebuild detector [{}]: {}", detector.getId(), e.getMessage());
                failed++;
            }
        }
        return new Rebuilt(rebuilt, failed);
    }

    /**
     * Whether a user detector uses one of the changed rules, or percolates against a query index
     * created before rules matched whatever their case. A standard detector is left to the content
     * manager, which rebuilds it when it loads the standard content.
     */
    static boolean needsRebuild(Detector detector, Set<String> changedRules, Metadata metadata) {
        if (detector.isStandardDetector()) {
            return false;
        }
        for (DetectorInput input : detector.getInputs()) {
            for (DetectorRule rule : input.getCustomRules()) {
                if (changedRules.contains(rule.getId())) {
                    return true;
                }
            }
        }
        return DetectorMonitorConfig.predatesCaseInsensitiveMatching(metadata, detector.getRuleIndex());
    }
}
