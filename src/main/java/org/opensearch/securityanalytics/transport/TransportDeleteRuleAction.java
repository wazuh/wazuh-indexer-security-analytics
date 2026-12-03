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

import org.apache.lucene.search.join.ScoreMode;
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchSecurityException;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.ActionRunnable;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.xcontent.LoggingDeprecationHandler;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.reindex.BulkByScrollResponse;
import org.opensearch.index.reindex.DeleteByQueryAction;
import org.opensearch.index.reindex.DeleteByQueryRequestBuilder;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.action.DeleteRuleAction;
import org.opensearch.securityanalytics.action.DeleteRuleRequest;
import org.opensearch.securityanalytics.action.DeleteRuleResponse;
import org.opensearch.securityanalytics.action.IndexDetectorAction;
import org.opensearch.securityanalytics.action.IndexDetectorRequest;
import org.opensearch.securityanalytics.action.IndexDetectorResponse;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorRule;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.util.DetectorIndices;
import org.opensearch.securityanalytics.util.SecurityAnalyticsException;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

import static org.opensearch.securityanalytics.model.Detector.NO_VERSION;

public class TransportDeleteRuleAction
        extends HandledTransportAction<DeleteRuleRequest, DeleteRuleResponse> {

    protected final String ruleIndex;

    private final Client client;

    private final DetectorIndices detectorIndices;

    private final NamedXContentRegistry xContentRegistry;

    private final ThreadPool threadPool;

    @Inject
    public TransportDeleteRuleAction(
            TransportService transportService,
            Client client,
            DetectorIndices detectorIndices,
            ActionFilters actionFilters,
            NamedXContentRegistry xContentRegistry) {
        super(DeleteRuleAction.NAME, transportService, actionFilters, DeleteRuleRequest::new);
        this.client = client;
        this.detectorIndices = detectorIndices;
        this.xContentRegistry = xContentRegistry;
        this.threadPool = client.threadPool();
        this.ruleIndex = Rule.CUSTOM_RULES_INDEX;
    }

    // Adds the new actionName String to avoid the IllegalArgumentException when creating a new
    // WTransportDeleteRuleAction
    public TransportDeleteRuleAction(
            String actionName,
            TransportService transportService,
            Client client,
            DetectorIndices detectorIndices,
            ActionFilters actionFilters,
            NamedXContentRegistry xContentRegistry,
            String ruleIndex) {
        super(actionName, transportService, actionFilters, DeleteRuleRequest::new);
        this.client = client;
        this.detectorIndices = detectorIndices;
        this.xContentRegistry = xContentRegistry;
        this.threadPool = client.threadPool();
        this.ruleIndex = ruleIndex;
    }

    /**
     * Space whose rule copies detectors resolve, see {@code TransportIndexDetectorAction} filtering
     * custom rules by {@code rule.space}.
     */
    private static final String DETECTOR_RULE_SPACE = "custom";

    /**
     * Returns whether deleting this copy of a rule must also strip it from the detectors referencing
     * it.
     *
     * <p>Content manager keeps one copy of a rule per space and detectors resolve theirs from {@code
     * custom} only, so a reference goes stale when the {@code custom} copy is deleted and not before.
     * Deleting the {@code draft} or {@code test} copy leaves detectors untouched: stripping the
     * reference there would take a rule away from a detector that still resolves it, and if it was
     * the detector's last rule the detector would silently lose its monitor.
     *
     * @param ruleSpace the space of the rule copy being deleted.
     * @return {@code true} when detector references must be removed, only for the {@code custom}
     *     copy.
     */
    static boolean shouldCleanDetectorReferences(String ruleSpace) {
        return DETECTOR_RULE_SPACE.equalsIgnoreCase(ruleSpace);
    }

    /**
     * Returns the first failure a delete-by-query reported inside a successful response.
     *
     * <p>A delete-by-query does not raise on a failure that affects only some documents, nor on a
     * cancellation: it answers normally, carries the causes in the response and counts what it did
     * delete. Against an index that blocks writes it reports {@code deleted: 0} with a cluster block
     * per document, and a cancelled task reports {@code deleted: 0} with a reason and no failures at
     * all, so a caller that only checks {@link BulkByScrollResponse#isTimedOut()} reports a deletion
     * that never happened.
     *
     * @param response the delete-by-query response.
     * @return the failure to report, or {@code null} when it reported none.
     */
    static String firstFailure(BulkByScrollResponse response) {
        if (!response.getBulkFailures().isEmpty()) {
            return response.getBulkFailures().get(0).getMessage();
        }
        if (!response.getSearchFailures().isEmpty()) {
            return response.getSearchFailures().get(0).toString();
        }
        // The third way out with nothing deleted and nothing to show for it: a cancelled task
        // answers normally, with no failures of either kind and without having timed out.
        return response.getReasonCancelled();
    }

    @Override
    protected void doExecute(
            Task task, DeleteRuleRequest request, ActionListener<DeleteRuleResponse> listener) {
        AsyncDeleteRuleAction asyncAction = new AsyncDeleteRuleAction(task, request, listener);
        asyncAction.start();
    }

    class AsyncDeleteRuleAction {
        private final DeleteRuleRequest request;

        private final ActionListener<DeleteRuleResponse> listener;
        private final AtomicReference<Object> response;
        private final AtomicBoolean counter = new AtomicBoolean();
        private final Task task;

        AsyncDeleteRuleAction(
                Task task, DeleteRuleRequest request, ActionListener<DeleteRuleResponse> listener) {
            this.task = task;
            this.request = request;
            this.listener = listener;

            this.response = new AtomicReference<>();
        }

        void start() {
            String ruleId = request.getRuleId();
            GetRequest getRequest = new GetRequest(ruleIndex, ruleId);

            client.get(
                    getRequest,
                    new ActionListener<>() {
                        @Override
                        public void onResponse(GetResponse response) {
                            if (!response.isExists()) {
                                onFailures(
                                        new OpenSearchStatusException(
                                                String.format(Locale.getDefault(), "Rule with %s is not found", ruleId),
                                                RestStatus.NOT_FOUND));
                                return;
                            }
                            try {
                                XContentParser xcp =
                                        XContentHelper.createParser(
                                                xContentRegistry,
                                                LoggingDeprecationHandler.INSTANCE,
                                                response.getSourceAsBytesRef(),
                                                XContentType.JSON);

                                Rule rule = Rule.docParse(xcp, response.getId(), response.getVersion());
                                onGetResponse(rule);
                            } catch (IOException e) {
                                onFailures(e);
                            }
                        }

                        @Override
                        public void onFailure(Exception e) {
                            onFailures(
                                    new OpenSearchStatusException(
                                            String.format(Locale.getDefault(), "Rule with %s is not found", ruleId),
                                            RestStatus.NOT_FOUND));
                        }
                    });
        }

        private void onGetResponse(Rule rule) {
            // Only the copy detectors resolve carries their references. Deleting any other copy is a
            // plain delete: the rule is still there for them in the custom space.
            if (!shouldCleanDetectorReferences(rule.getSpace())) {
                deleteRule(rule.getId());
                return;
            }
            if (detectorIndices.detectorIndexExists()) {
                // Detectors reference custom rules by the content-manager's document.id (see
                // TransportIndexDetectorAction resolving custom rules by rule.document.id). Querying by the
                // rule's OpenSearch _id would miss those detectors and leave stale references behind.
                String detectorRuleId = rule.getDocumentId();
                if (detectorRuleId == null) {
                    onFailures(
                            new OpenSearchStatusException(
                                    String.format(
                                            Locale.getDefault(), "Rule with %s is not found", request.getRuleId()),
                                    RestStatus.NOT_FOUND));
                    return;
                }
                QueryBuilder queryBuilder =
                        QueryBuilders.nestedQuery(
                                "detector.inputs.detector_input.custom_rules",
                                QueryBuilders.boolQuery()
                                        .must(
                                                QueryBuilders.matchQuery(
                                                        "detector.inputs.detector_input.custom_rules.id", detectorRuleId)),
                                ScoreMode.Avg);

                SearchRequest searchRequest =
                        new SearchRequest(Detector.DETECTORS_INDEX)
                                .source(
                                        new SearchSourceBuilder()
                                                .seqNoAndPrimaryTerm(true)
                                                .version(true)
                                                .query(queryBuilder)
                                                .size(10000))
                                .preference(Preference.PRIMARY_FIRST.type());

                client.search(
                        searchRequest,
                        new ActionListener<>() {
                            @Override
                            public void onResponse(SearchResponse response) {
                                if (response.isTimedOut()) {
                                    onFailures(
                                            new OpenSearchStatusException(
                                                    String.format(
                                                            Locale.getDefault(),
                                                            "Search request timed out. Rule with id %s cannot be deleted",
                                                            rule.getId()),
                                                    RestStatus.REQUEST_TIMEOUT));
                                    return;
                                }

                                if (response.getHits().getTotalHits().value() > 0) {
                                    if (!request.isForced()) {
                                        onFailures(
                                                new OpenSearchStatusException(
                                                        String.format(
                                                                Locale.getDefault(),
                                                                "Rule with id %s is actively used by detectors. Deletion can be forced by setting forced flag to true",
                                                                rule.getId()),
                                                        RestStatus.BAD_REQUEST));
                                        return;
                                    }

                                    List<Detector> detectors = new ArrayList<>();
                                    try {
                                        for (SearchHit hit : response.getHits()) {
                                            XContentParser xcp =
                                                    XContentType.JSON
                                                            .xContent()
                                                            .createParser(
                                                                    xContentRegistry,
                                                                    LoggingDeprecationHandler.INSTANCE,
                                                                    hit.getSourceAsString());

                                            Detector detector = Detector.docParse(xcp, hit.getId(), hit.getVersion());
                                            if (!detector.getInputs().isEmpty()) {
                                                detector
                                                        .getInputs()
                                                        .get(0)
                                                        .setCustomRules(removeRuleFromDetectors(detector, detectorRuleId));
                                            }
                                            detectors.add(detector);
                                        }
                                    } catch (IOException ex) {
                                        onFailures(ex);
                                        return;
                                    }

                                    updateDetectors(detectors);
                                } else {
                                    deleteRule(rule.getId());
                                }
                            }

                            @Override
                            public void onFailure(Exception e) {
                                onFailures(e);
                            }
                        });
            } else {
                deleteRule(rule.getId());
            }
        }

        /**
         * Removes the rule from every detector that uses it, then deletes the rule. The answer waits
         * for every detector update: answering on the first failure let the caller act on it (for
         * example, a rollback adding the rule back to its detectors) while another update was still
         * removing the rule. If any update fails, the rule is not deleted.
         */
        private void updateDetectors(List<Detector> detectors) {
            if (detectors.isEmpty()) {
                deleteRule(request.getRuleId());
                return;
            }
            DetectorUpdates updates =
                    new DetectorUpdates(
                            detectors.size(), this::onFailures, () -> deleteRule(request.getRuleId()));
            for (Detector detector : detectors) {
                IndexDetectorRequest indexRequest =
                        new IndexDetectorRequest(
                                detector.getId(), request.getRefreshPolicy(), RestRequest.Method.PUT, detector);
                AtomicBoolean finished = new AtomicBoolean();
                Consumer<Exception> finish =
                        e -> {
                            if (finished.compareAndSet(false, true)) {
                                updates.done(e);
                            }
                        };
                try {
                    client.execute(
                            IndexDetectorAction.INSTANCE,
                            indexRequest,
                            new ActionListener<>() {
                                @Override
                                public void onResponse(IndexDetectorResponse response) {
                                    finish.accept(
                                            response.getStatus() == RestStatus.OK
                                                    ? null
                                                    : new OpenSearchStatusException(
                                                            String.format(
                                                                    Locale.getDefault(),
                                                                    "Rule with id %s cannot be deleted",
                                                                    request.getRuleId()),
                                                            RestStatus.INTERNAL_SERVER_ERROR));
                                }

                                @Override
                                public void onFailure(Exception e) {
                                    finish.accept(e);
                                }
                            });
                } catch (Exception e) {
                    finish.accept(e);
                }
            }
        }

        private void deleteRule(String ruleId) {
            new DeleteByQueryRequestBuilder(client, DeleteByQueryAction.INSTANCE)
                    .source(ruleIndex)
                    .filter(QueryBuilders.matchQuery("_id", ruleId))
                    .refresh(true)
                    .execute(
                            new ActionListener<>() {
                                @Override
                                public void onResponse(BulkByScrollResponse response) {
                                    if (response.isTimedOut()) {
                                        onFailures(
                                                new OpenSearchStatusException(
                                                        String.format(
                                                                Locale.getDefault(),
                                                                "Request timed out. Rule with id %s cannot be deleted",
                                                                ruleId),
                                                        RestStatus.REQUEST_TIMEOUT));
                                        return;
                                    }

                                    // A delete-by-query carries its failures inside a successful response: against a
                                    // blocked or unavailable index it answers with deleted: 0 and the causes here,
                                    // and without this the caller is told the rule was deleted when it was not.
                                    String failure = firstFailure(response);
                                    if (failure != null) {
                                        onFailures(
                                                new OpenSearchStatusException(
                                                        String.format(
                                                                Locale.getDefault(),
                                                                "Rule with id %s cannot be deleted: %s",
                                                                ruleId,
                                                                failure),
                                                        RestStatus.INTERNAL_SERVER_ERROR));
                                        return;
                                    }

                                    onOperation(response, ruleId);
                                }

                                @Override
                                public void onFailure(Exception e) {
                                    onFailures(e);
                                }
                            });
        }

        private List<DetectorRule> removeRuleFromDetectors(Detector detector, String ruleId) {
            List<DetectorRule> newRules = new ArrayList<>();
            if (!detector.getInputs().isEmpty()) {
                List<DetectorRule> rules = detector.getInputs().get(0).getCustomRules();

                for (DetectorRule rule : rules) {
                    if (!rule.getId().equals(ruleId)) {
                        newRules.add(rule);
                    }
                }
            }
            return newRules;
        }

        private void onOperation(BulkByScrollResponse response, String ruleId) {
            this.response.set(response);
            if (counter.compareAndSet(false, true)) {
                finishHim(ruleId, null);
            }
        }

        private void onFailures(Exception t) {
            if (counter.compareAndSet(false, true)) {
                finishHim(null, t);
            }
        }

        private void finishHim(String ruleId, Exception t) {
            threadPool
                    .executor(ThreadPool.Names.GENERIC)
                    .execute(
                            ActionRunnable.supply(
                                    listener,
                                    () -> {
                                        if (t != null) {
                                            if (t instanceof OpenSearchStatusException) {
                                                throw t;
                                            }
                                            throw SecurityAnalyticsException.wrap(t);
                                        } else {
                                            return new DeleteRuleResponse(ruleId, NO_VERSION, RestStatus.NO_CONTENT);
                                        }
                                    }));
        }
    }

    /**
     * Collects the outcome of the detector updates a forced rule delete sends, and calls back once
     * every one of them has finished: {@code onFailure} with the failure to report if any failed,
     * {@code onSuccess} otherwise. A refusal (403) is reported in preference to other failures,
     * because callers such as the Content Manager roll a change back only when it is refused.
     */
    static final class DetectorUpdates {
        private final AtomicInteger pending;
        private final AtomicReference<Exception> failure = new AtomicReference<>();
        private final Consumer<Exception> onFailure;
        private final Runnable onSuccess;

        DetectorUpdates(int count, Consumer<Exception> onFailure, Runnable onSuccess) {
            this.pending = new AtomicInteger(count);
            this.onFailure = onFailure;
            this.onSuccess = onSuccess;
        }

        /** Records that one update finished, with its failure or {@code null}. */
        void done(Exception e) {
            if (e != null) {
                this.failure.accumulateAndGet(e, DetectorUpdates::preferred);
            }
            if (this.pending.decrementAndGet() == 0) {
                Exception reported = this.failure.get();
                if (reported != null) {
                    this.onFailure.accept(reported);
                    return;
                }
                try {
                    this.onSuccess.run();
                } catch (Exception cannotStart) {
                    // The last update's guard has already counted it: report this here, or nothing answers.
                    this.onFailure.accept(cannotStart);
                }
            }
        }

        private static Exception preferred(Exception current, Exception candidate) {
            if (current == null) {
                return candidate;
            }
            return isRefusal(candidate) && !isRefusal(current) ? candidate : current;
        }

        /**
         * A 403, or a security exception anywhere in the cause chain, as the Content Manager reads it.
         */
        private static boolean isRefusal(Exception e) {
            return ExceptionsHelper.status(e) == RestStatus.FORBIDDEN
                    || ExceptionsHelper.unwrap(e, OpenSearchSecurityException.class) != null;
        }
    }
}
