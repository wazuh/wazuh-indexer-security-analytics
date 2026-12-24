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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.ActionRunnable;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.model.FieldMappingDoc;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.rules.backend.OSQueryBackend;
import org.opensearch.securityanalytics.rules.backend.QueryBackend;
import org.opensearch.securityanalytics.rules.exceptions.CompositeSigmaErrors;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.securityanalytics.rules.objects.SigmaRule;
import org.opensearch.securityanalytics.util.RuleDetectorSync;
import org.opensearch.securityanalytics.util.RuleIndices;
import org.opensearch.securityanalytics.util.SecurityAnalyticsException;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import com.wazuh.securityanalytics.action.WIndexRuleAction;
import com.wazuh.securityanalytics.action.WIndexRuleRequest;
import com.wazuh.securityanalytics.action.WIndexRuleResponse;

import static org.opensearch.securityanalytics.model.Detector.NO_VERSION;
import static org.opensearch.securityanalytics.model.Rule.PRE_PACKAGED_RULES_INDEX;

/**
 * Transport action handler for indexing Wazuh rules.
 *
 * <p>This class handles the transport-level execution of rule indexing requests, converting
 * external WIndexRuleRequest objects into internal IndexRuleRequest objects and delegating to the
 * standard rule indexing action.
 *
 * <p>Rules are indexed with an IMMEDIATE refresh policy to ensure they are available for search
 * immediately after indexing.
 *
 * @see WIndexRuleAction
 * @see WIndexRuleRequest
 * @see WIndexRuleResponse
 */
public class WTransportIndexRuleAction
        extends HandledTransportAction<WIndexRuleRequest, WIndexRuleResponse>
        implements SecureTransportAction {
    private static final Logger log = LogManager.getLogger(WTransportIndexRuleAction.class);

    private final Client client;
    private final ClusterService clusterService;
    private final LogTypeService logTypeService;
    private final RuleIndices ruleIndices;
    private final ThreadPool threadPool;
    private final NamedXContentRegistry xContentRegistry;

    /**
     * Constructs a new WTransportIndexRuleAction.
     *
     * @param transportService the transport service for inter-node communication
     * @param client the OpenSearch client for executing internal actions
     * @param actionFilters filters to apply to the action execution
     * @param clusterService source of the query limits a rule's queries must fit in
     * @param logTypeService service for managing log type configurations
     * @param ruleIndices utility for managing rule indices
     * @param xContentRegistry registry used to parse detector documents when rebuilding them
     */
    @Inject
    public WTransportIndexRuleAction(
            TransportService transportService,
            Client client,
            ActionFilters actionFilters,
            ClusterService clusterService,
            LogTypeService logTypeService,
            RuleIndices ruleIndices,
            NamedXContentRegistry xContentRegistry) {
        super(WIndexRuleAction.NAME, transportService, actionFilters, WIndexRuleRequest::new);
        this.client = client;
        this.clusterService = clusterService;
        this.threadPool = ruleIndices.getThreadPool();
        this.logTypeService = logTypeService;
        this.ruleIndices = ruleIndices;
        this.xContentRegistry = xContentRegistry;
    }

    /**
     * Executes the rule indexing action.
     *
     * <p>This method performs the following steps: 1. Creates an IndexRuleRequest with the rule data
     * from the incoming request 2. Sets IMMEDIATE refresh policy to ensure the rule is searchable
     * immediately 3. Executes the indexing action through the client 4. Returns the result via the
     * provided listener
     *
     * @param task the task associated with this action execution
     * @param request the rule indexing request containing the rule content and metadata
     * @param listener the listener to notify upon completion or failure
     */
    @Override
    protected void doExecute(
            Task task, WIndexRuleRequest request, ActionListener<WIndexRuleResponse> listener) {
        AsyncIndexRule asyncAction = new AsyncIndexRule(request, listener);
        asyncAction.start();
    }

    class AsyncIndexRule {
        private final WIndexRuleRequest request;
        private final ActionListener<WIndexRuleResponse> listener;
        private final AtomicReference<Object> response;
        private final AtomicBoolean counter = new AtomicBoolean();

        AsyncIndexRule(WIndexRuleRequest request, ActionListener<WIndexRuleResponse> listener) {
            this.request = request;
            this.listener = listener;
            this.response = new AtomicReference<>();
        }

        void start() {
            WTransportIndexRuleAction.this.threadPool.getThreadContext().stashContext();
            // First, ensure the pre-packaged rules index exists with proper mappings
            this.ensureRuleIndexInitialized(
                    ActionListener.wrap(
                            v -> {
                                this.processRule();
                            },
                            e -> {
                                this.onFailures(e);
                            }));
        }

        /**
         * Ensures the pre-packaged rules index exists with proper mappings. This must be done before
         * indexing any rules to avoid mapping conflicts.
         */
        private void ensureRuleIndexInitialized(ActionListener<Void> listener) {
            if (WTransportIndexRuleAction.this.ruleIndices.ruleIndexExists(true)) {
                // Index already exists, proceed
                listener.onResponse(null);
                return;
            }

            // Create the index with proper mappings
            try {
                WTransportIndexRuleAction.this.ruleIndices.initRuleIndex(
                        new ActionListener<>() {
                            @Override
                            public void onResponse(CreateIndexResponse response) {
                                if (response.isAcknowledged()) {
                                    log.info("Pre-packaged rules index created with proper mappings");
                                    listener.onResponse(null);
                                } else {
                                    listener.onFailure(
                                            new RuntimeException("Failed to create pre-packaged rules index"));
                                }
                            }

                            @Override
                            public void onFailure(Exception e) {
                                // Index might already exist (race condition), check again
                                if (WTransportIndexRuleAction.this.ruleIndices.ruleIndexExists(true)) {
                                    listener.onResponse(null);
                                } else {
                                    listener.onFailure(e);
                                }
                            }
                        },
                        true);
            } catch (IOException e) {
                listener.onFailure(e);
            }
        }

        /**
         * Process the rule after ensuring the index exists. Parses the rule once and converts it in a
         * single pass to extract fields and queries.
         */
        private void processRule() {
            String category = this.request.getLogType();
            String ruleStr = this.request.getRule();

            try {
                SigmaRule parsedRule = SigmaRule.fromYaml(ruleStr, true);
                if (parsedRule.getErrors() != null && !parsedRule.getErrors().getErrors().isEmpty()) {
                    this.onFailures(parsedRule.getErrors());
                    return;
                }

                // Single-pass conversion to get both queries and field names. A conversion failure
                // is reported to the caller rather than indexing a rule with no queries, which
                // would show up as enabled while detecting nothing.
                QueryBackend backend = new OSQueryBackend(Collections.emptyMap(), false);
                List<Object> queries = backend.convertRule(parsedRule);
                Set<String> queryFieldNames = backend.getQueryFields().keySet();
                // A query a detector cannot store or parse would leave the rule out of every
                // detector that uses it, with only an error in the log: refused here, as
                // rule/validate does.
                WTransportValidateRuleAction.requireAllUsable(
                        queries,
                        queryFieldNames,
                        WTransportValidateRuleAction.queryLimits(
                                WTransportIndexRuleAction.this.clusterService));

                // Build identity mappings (field -> field) from discovered fields
                Map<String, String> fieldMappings = new HashMap<>();
                for (String field : queryFieldNames) {
                    fieldMappings.put(field, field);
                }

                if (fieldMappings.isEmpty()) {
                    log.debug(
                            "Rule has no field-based conditions (keyword-only). Indexing with empty field mappings for log type: {}",
                            category);
                }

                String sapId =
                        this.request.getDocumentId() != null
                                ? this.request.getDocumentId()
                                : UUID.randomUUID().toString();
                Rule rule =
                        new Rule(
                                sapId,
                                NO_VERSION,
                                parsedRule,
                                category,
                                queries,
                                new ArrayList<>(queryFieldNames),
                                ruleStr);
                rule.setDocumentId(this.request.getDocumentId());
                rule.setSpace(this.request.getSpace());

                this.indexRule(rule, fieldMappings);

            } catch (SigmaError e) {
                // The rule's content is at fault, for example a condition that names an undefined
                // detection: a bad request, like the errors SigmaRule.fromYaml collects.
                CompositeSigmaErrors errors = new CompositeSigmaErrors();
                errors.addError(e);
                this.onFailures(errors);
            } catch (SecurityAnalyticsException e) {
                this.onFailures(e);
            } catch (IOException e) {
                this.onFailures(
                        new SigmaError(
                                "Could not process rule for log type: " + category + ". Error: " + e.getMessage()));
            }
        }

        /**
         * Indexes a Rule into the pre-packaged rules index. First reads the previously stored rule (if
         * any) to capture its {@code enabled} state, so that a change to that state can trigger a
         * rebuild of the detectors referencing the rule (see {@link #cascadeThenComplete}).
         */
        void indexRule(Rule rule, Map<String, String> ruleFieldMappings) throws IOException {
            WTransportIndexRuleAction.this.client.get(
                    new GetRequest(PRE_PACKAGED_RULES_INDEX, rule.getId()),
                    ActionListener.wrap(
                            getResponse -> {
                                try {
                                    AsyncIndexRule.this.doIndexRule(
                                            rule,
                                            ruleFieldMappings,
                                            AsyncIndexRule.this.previousEnabled(getResponse, rule));
                                } catch (IOException e) {
                                    AsyncIndexRule.this.onFailures(e);
                                }
                            },
                            e -> {
                                // Fail-open: if the previous state can't be read, index anyway.
                                // wasEnabled=true still triggers a rebuild when the new state is disabled.
                                try {
                                    AsyncIndexRule.this.doIndexRule(rule, ruleFieldMappings, true);
                                } catch (IOException ex) {
                                    AsyncIndexRule.this.onFailures(ex);
                                }
                            }));
        }

        /** Indexes the rule document and, on success, updates field mappings then cascades. */
        private void doIndexRule(Rule rule, Map<String, String> ruleFieldMappings, boolean wasEnabled)
                throws IOException {
            IndexRequest indexRequest =
                    new IndexRequest(PRE_PACKAGED_RULES_INDEX)
                            .id(rule.getId())
                            .source(
                                    rule.toXContent(
                                            XContentFactory.jsonBuilder(),
                                            new ToXContent.MapParams(Map.of("with_type", "true"))))
                            .setRefreshPolicy(WriteRequest.RefreshPolicy.IMMEDIATE)
                            .timeout(TimeValue.timeValueSeconds(10));
            WTransportIndexRuleAction.this.client.index(
                    indexRequest,
                    new ActionListener<>() {
                        @Override
                        public void onResponse(IndexResponse indexResponse) {
                            // Update field mappings in the log type config index
                            // This associates the fields with the integration/category
                            AsyncIndexRule.this.updateFieldMappings(
                                    rule,
                                    ruleFieldMappings,
                                    ActionListener.wrap(
                                            v -> {
                                                log.info("Successfully updated field mappings for rule: {}", rule.getId());
                                                AsyncIndexRule.this.cascadeThenComplete(rule, wasEnabled, indexResponse);
                                            },
                                            e -> {
                                                log.error("Failed to update field mappings for rule: {}", rule.getId(), e);
                                                // Still consider the rule indexed successfully
                                                AsyncIndexRule.this.cascadeThenComplete(rule, wasEnabled, indexResponse);
                                            }));
                        }

                        @Override
                        public void onFailure(Exception e) {
                            AsyncIndexRule.this.listener.onFailure(e);
                        }
                    });
        }

        /**
         * Rebuilds the detectors referencing this rule when its {@code enabled} state changed, then
         * completes. When the state is unchanged it is a no-op, which avoids rebuild storms during bulk
         * CTI syncs. A caller that asks to skip the rebuild rebuilds the detectors itself, once for all
         * the rules it changed. Best-effort: rebuild failures do not fail the rule write.
         */
        private void cascadeThenComplete(Rule rule, boolean wasEnabled, IndexResponse indexResponse) {
            if (this.request.isSkipDetectorRebuild()) {
                this.onOperation(indexResponse, rule);
                return;
            }
            boolean nowEnabled = TransportIndexDetectorAction.isRuleEnabled(rule.getRule());
            if (wasEnabled == nowEnabled) {
                this.onOperation(indexResponse, rule);
                return;
            }
            log.info(
                    "enabled state of pre-packaged rule [{}] changed ({} -> {}); rebuilding referencing detectors",
                    rule.getId(),
                    wasEnabled,
                    nowEnabled);
            RuleDetectorSync.rebuildDetectorsForRule(
                    WTransportIndexRuleAction.this.client,
                    WTransportIndexRuleAction.this.xContentRegistry,
                    "pre_packaged_rules",
                    rule.getId(),
                    WriteRequest.RefreshPolicy.IMMEDIATE,
                    ActionListener.wrap(
                            v -> AsyncIndexRule.this.onOperation(indexResponse, rule),
                            e -> AsyncIndexRule.this.onOperation(indexResponse, rule)));
        }

        /**
         * Reads the {@code enabled} state of the previously stored version of this rule. A missing
         * document means the rule is new (no detectors reference it yet), so the current state is
         * returned to signal "no change". Fail-open on any parse problem.
         */
        private boolean previousEnabled(GetResponse getResponse, Rule rule) {
            if (getResponse == null || !getResponse.isExists()) {
                return TransportIndexDetectorAction.isRuleEnabled(rule.getRule());
            }
            try {
                Object ruleObj = getResponse.getSourceAsMap().get("rule");
                if (ruleObj instanceof Map) {
                    Object blob = ((Map<?, ?>) ruleObj).get("rule");
                    if (blob instanceof String) {
                        return TransportIndexDetectorAction.isRuleEnabled((String) blob);
                    }
                }
            } catch (Exception e) {
                log.warn("Could not read previous enabled state for rule [{}]", rule.getId(), e);
            }
            return true;
        }

        /**
         * Updates field mappings in the log type config index. This creates FieldMappingDoc entries
         * that associate rule fields with the integration/category. These mappings are used by
         * detectors to find the correct fields.
         */
        private void updateFieldMappings(
                Rule rule, Map<String, String> ruleFieldMappings, ActionListener<Void> listener) {
            List<FieldMappingDoc> fieldMappingDocs = new ArrayList<>();
            String defaultSchema = WTransportIndexRuleAction.this.logTypeService.getDefaultSchemaField();

            rule.getQueryFieldNames()
                    .forEach(
                            field -> {
                                String fieldName = field.getValue();
                                Map<String, String> schemaFields = new HashMap<>();

                                // Use the mapped field name (which is the same in identity mapping)
                                // Fallback: use field name as-is for identity mapping
                                schemaFields.put(
                                        defaultSchema, ruleFieldMappings.getOrDefault(fieldName, fieldName));

                                FieldMappingDoc mappingDoc =
                                        new FieldMappingDoc(fieldName, schemaFields, Set.of(rule.getCategory()));
                                fieldMappingDocs.add(mappingDoc);
                            });

            WTransportIndexRuleAction.this.logTypeService.indexFieldMappingsForWazuh(
                    fieldMappingDocs, listener);
        }

        /** Handler for successful rule indexing operations. */
        private void onOperation(IndexResponse response, Rule rule) {
            this.response.set(response);
            if (this.counter.compareAndSet(false, true)) {
                this.finishHim(rule, null);
            }
        }

        /** Handler for failed operations. */
        private void onFailures(Exception t) {
            if (this.counter.compareAndSet(false, true)) {
                this.finishHim(null, t);
            }
        }

        /** Completes the async action by sending the response or error to the listener. */
        private void finishHim(Rule rule, Exception t) {
            WTransportIndexRuleAction.this
                    .threadPool
                    .executor(ThreadPool.Names.GENERIC)
                    .execute(
                            ActionRunnable.supply(
                                    this.listener,
                                    () -> {
                                        if (t != null) {
                                            throw SecurityAnalyticsException.wrap(t);
                                        } else {
                                            return new WIndexRuleResponse(
                                                    rule.getId(), rule.getVersion(), RestStatus.CREATED);
                                        }
                                    }));
        }
    }
}
