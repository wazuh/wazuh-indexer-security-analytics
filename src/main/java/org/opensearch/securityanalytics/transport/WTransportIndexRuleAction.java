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
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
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
 * <p>A rule is written with the refresh policy of the request. A caller that sends many rules at
 * once asks for no refresh and refreshes the index itself after the last one: the refreshes of a
 * shard run one at a time, so one per rule takes minutes on slow storage.
 *
 * <p>A rule that compiles to the document already stored is not written again, and answers {@code
 * OK} instead of {@code CREATED}. The compiled queries are part of the comparison, so a rule whose
 * text did not change is still written after an upgrade that changes the rule compiler.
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
     * @param logTypeService service for managing log type configurations
     * @param ruleIndices utility for managing rule indices
     * @param xContentRegistry registry used to parse detector documents when rebuilding them
     */
    @Inject
    public WTransportIndexRuleAction(
            TransportService transportService,
            Client client,
            ActionFilters actionFilters,
            LogTypeService logTypeService,
            RuleIndices ruleIndices,
            NamedXContentRegistry xContentRegistry) {
        super(WIndexRuleAction.NAME, transportService, actionFilters, WIndexRuleRequest::new);
        this.client = client;
        this.threadPool = ruleIndices.getThreadPool();
        this.logTypeService = logTypeService;
        this.ruleIndices = ruleIndices;
        this.xContentRegistry = xContentRegistry;
    }

    /**
     * Executes the rule indexing action.
     *
     * <p>This method performs the following steps: 1. Creates an IndexRuleRequest with the rule data
     * from the incoming request 2. Applies the refresh policy of the request 3. Executes the indexing
     * action through the client 4. Returns the result via the provided listener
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

    /** Whether the stored document is the one this source would write. */
    static boolean isStored(GetResponse stored, BytesReference source) {
        return stored != null
                && stored.isExists()
                && stored
                        .getSourceAsMap()
                        .equals(XContentHelper.convertToMap(source, false, XContentType.JSON).v2());
    }

    class AsyncIndexRule {
        private final WIndexRuleRequest request;
        private final ActionListener<WIndexRuleResponse> listener;
        private volatile RestStatus status = RestStatus.CREATED;
        private final AtomicBoolean counter = new AtomicBoolean();

        AsyncIndexRule(WIndexRuleRequest request, ActionListener<WIndexRuleResponse> listener) {
            this.request = request;
            this.listener = listener;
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
            } catch (IOException e) {
                this.onFailures(
                        new SigmaError(
                                "Could not process rule for log type: " + category + ". Error: " + e.getMessage()));
            }
        }

        /**
         * Indexes a Rule into the pre-packaged rules index. Its field mappings go first, so that a
         * stored rule always has them: a rule that is already stored is not written again, and would
         * never get the ones a failed write left out. Then reads the previously stored rule (if any),
         * to tell whether there is something to write and to capture its {@code enabled} state, so that
         * a change to that state can trigger a rebuild of the detectors referencing the rule (see
         * {@link #cascadeThenComplete}).
         */
        void indexRule(Rule rule, Map<String, String> ruleFieldMappings) {
            this.updateFieldMappings(
                    rule,
                    ruleFieldMappings,
                    ActionListener.wrap(
                            v -> AsyncIndexRule.this.indexIfChanged(rule),
                            e -> {
                                log.error("Failed to update field mappings for rule: {}", rule.getId(), e);
                                AsyncIndexRule.this.onFailures(e);
                            }));
        }

        /** Writes the rule unless the stored one is the same. */
        private void indexIfChanged(Rule rule) {
            WTransportIndexRuleAction.this.client.get(
                    new GetRequest(PRE_PACKAGED_RULES_INDEX, rule.getId()),
                    ActionListener.wrap(
                            getResponse -> {
                                BytesReference source = AsyncIndexRule.this.source(rule);
                                if (WTransportIndexRuleAction.isStored(getResponse, source)) {
                                    AsyncIndexRule.this.completeUnchanged(rule);
                                    return;
                                }
                                AsyncIndexRule.this.doIndexRule(
                                        rule, source, AsyncIndexRule.this.previousEnabled(getResponse, rule));
                            },
                            e -> {
                                // Fail-open: if the previous state can't be read, index anyway.
                                // wasEnabled=true still triggers a rebuild when the new state is disabled.
                                try {
                                    AsyncIndexRule.this.doIndexRule(rule, AsyncIndexRule.this.source(rule), true);
                                } catch (IOException ex) {
                                    AsyncIndexRule.this.onFailures(ex);
                                }
                            }));
        }

        /** The rule as its document stores it. */
        private BytesReference source(Rule rule) throws IOException {
            return BytesReference.bytes(
                    rule.toXContent(
                            XContentFactory.jsonBuilder(),
                            new ToXContent.MapParams(Map.of("with_type", "true"))));
        }

        /**
         * Answers for a rule that was stored already. A caller that asked for a refresh still gets one:
         * the stored rule may come from a caller that did not, and not be searchable yet.
         */
        private void completeUnchanged(Rule rule) {
            this.status = RestStatus.OK;
            if (this.request.getRefreshPolicy() == WriteRequest.RefreshPolicy.IMMEDIATE) {
                this.refreshRules(() -> this.onOperation(rule));
            } else {
                this.onOperation(rule);
            }
        }

        /** Makes the stored rules searchable, then goes on whether it worked or not. */
        private void refreshRules(Runnable next) {
            WTransportIndexRuleAction.this
                    .client
                    .admin()
                    .indices()
                    .prepareRefresh(PRE_PACKAGED_RULES_INDEX)
                    .execute(
                            ActionListener.wrap(
                                    r -> next.run(),
                                    e -> {
                                        log.warn(
                                                "Could not refresh [{}]: {}", PRE_PACKAGED_RULES_INDEX, e.getMessage());
                                        next.run();
                                    }));
        }

        /** Indexes the rule document and, on success, cascades. */
        private void doIndexRule(Rule rule, BytesReference source, boolean wasEnabled) {
            IndexRequest indexRequest =
                    new IndexRequest(PRE_PACKAGED_RULES_INDEX)
                            .id(rule.getId())
                            .source(source, XContentType.JSON)
                            .setRefreshPolicy(this.request.getRefreshPolicy())
                            .timeout(TimeValue.timeValueSeconds(10));
            WTransportIndexRuleAction.this.client.index(
                    indexRequest,
                    ActionListener.wrap(
                            response -> AsyncIndexRule.this.cascadeThenComplete(rule, wasEnabled),
                            AsyncIndexRule.this::onFailures));
        }

        /**
         * Rebuilds the detectors referencing this rule when its {@code enabled} state changed, then
         * completes. When the state is unchanged it is a no-op, which avoids rebuild storms during bulk
         * CTI syncs. Best-effort: rebuild failures do not fail the rule write.
         */
        private void cascadeThenComplete(Rule rule, boolean wasEnabled) {
            boolean nowEnabled = TransportIndexDetectorAction.isRuleEnabled(rule.getRule());
            if (wasEnabled == nowEnabled) {
                this.onOperation(rule);
                return;
            }
            log.info(
                    "enabled state of pre-packaged rule [{}] changed ({} -> {}); rebuilding referencing detectors",
                    rule.getId(),
                    wasEnabled,
                    nowEnabled);
            // The rebuild searches the rules, so it must see this one.
            if (this.request.getRefreshPolicy() == WriteRequest.RefreshPolicy.NONE) {
                this.refreshRules(() -> this.rebuildDetectors(rule));
            } else {
                this.rebuildDetectors(rule);
            }
        }

        private void rebuildDetectors(Rule rule) {
            RuleDetectorSync.rebuildDetectorsForRule(
                    WTransportIndexRuleAction.this.client,
                    WTransportIndexRuleAction.this.xContentRegistry,
                    "pre_packaged_rules",
                    rule.getId(),
                    WriteRequest.RefreshPolicy.IMMEDIATE,
                    ActionListener.wrap(
                            v -> AsyncIndexRule.this.onOperation(rule),
                            e -> AsyncIndexRule.this.onOperation(rule)));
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
        private void onOperation(Rule rule) {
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
                                            return new WIndexRuleResponse(rule.getId(), rule.getVersion(), this.status);
                                        }
                                    }));
        }
    }
}
