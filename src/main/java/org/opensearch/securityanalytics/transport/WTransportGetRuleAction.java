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

import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.LoggingDeprecationHandler;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.model.Value;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.Locale;

import com.wazuh.securityanalytics.action.WGetRuleAction;
import com.wazuh.securityanalytics.action.WGetRuleRequest;
import com.wazuh.securityanalytics.action.WGetRuleResponse;

/**
 * Transport action that reads the compiled queries Security Analytics stores for a rule.
 *
 * <p>A Standard rule is read by its Content Manager id, which is its id in the pre-packaged rules
 * index. A rule of any other space is searched for in the custom rules index by its Content Manager
 * id and its space, as {@link TransportIndexRuleAction} does to update it. The rules indices belong
 * to the plugin, so they are read as the plugin, and the caller's context is restored for the
 * answer. The response never carries Security Analytics' own id of the rule.
 *
 * @see WGetRuleAction
 */
public class WTransportGetRuleAction
        extends HandledTransportAction<WGetRuleRequest, WGetRuleResponse> {

    private final Client client;
    private final NamedXContentRegistry xContentRegistry;
    private final ThreadPool threadPool;

    /**
     * Constructs a new WTransportGetRuleAction.
     *
     * @param transportService the transport service
     * @param actionFilters the action filters
     * @param client the OpenSearch client
     * @param xContentRegistry registry used to parse the rule documents
     * @param threadPool the thread pool, used to read the rules as the plugin
     */
    @Inject
    public WTransportGetRuleAction(
            TransportService transportService,
            ActionFilters actionFilters,
            Client client,
            NamedXContentRegistry xContentRegistry,
            ThreadPool threadPool) {
        super(WGetRuleAction.NAME, transportService, actionFilters, WGetRuleRequest::new);
        this.client = client;
        this.xContentRegistry = xContentRegistry;
        this.threadPool = threadPool;
    }

    @Override
    protected void doExecute(
            Task task, WGetRuleRequest request, ActionListener<WGetRuleResponse> listener) {
        ThreadContext threadContext = this.threadPool.getThreadContext();
        ActionListener<WGetRuleResponse> restoring =
                ContextPreservingActionListener.wrapPreservingContext(listener, threadContext);
        try (ThreadContext.StoredContext ignored = threadContext.stashContext()) {
            if (request.isStandard()) {
                this.client.get(
                        new GetRequest(Rule.PRE_PACKAGED_RULES_INDEX, request.getDocumentId()),
                        ActionListener.wrap(
                                response -> {
                                    if (!response.isExists()) {
                                        restoring.onFailure(notFound(request));
                                        return;
                                    }
                                    restoring.onResponse(this.toResponse(response.getSourceAsBytesRef()));
                                },
                                e -> restoring.onFailure(missingIndexAsNotFound(e, request))));
                return;
            }
            SearchRequest search =
                    new SearchRequest(Rule.CUSTOM_RULES_INDEX)
                            .source(
                                    new SearchSourceBuilder()
                                            .query(
                                                    QueryBuilders.boolQuery()
                                                            .filter(
                                                                    QueryBuilders.termQuery(
                                                                            Rule.RULE + "." + Rule.DOCUMENT_ID_FIELD,
                                                                            request.getDocumentId()))
                                                            .filter(
                                                                    QueryBuilders.termQuery(
                                                                            Rule.RULE + "." + Rule.SPACE_FIELD, request.getSpace())))
                                            .size(1))
                            .preference(Preference.PRIMARY_FIRST.type());
            this.client.search(
                    search,
                    ActionListener.wrap(
                            response -> {
                                SearchHit[] hits = response.getHits().getHits();
                                if (hits.length == 0) {
                                    restoring.onFailure(notFound(request));
                                    return;
                                }
                                restoring.onResponse(this.toResponse(hits[0].getSourceRef()));
                            },
                            e -> restoring.onFailure(missingIndexAsNotFound(e, request))));
        }
    }

    /** Reads the compiled queries and their fields from a stored rule. */
    private WGetRuleResponse toResponse(BytesReference source) throws IOException {
        try (XContentParser xcp =
                XContentHelper.createParser(
                        this.xContentRegistry, LoggingDeprecationHandler.INSTANCE, source, XContentType.JSON)) {
            Rule rule = Rule.docParse(xcp, null, null);
            return new WGetRuleResponse(
                    rule.getQueries().stream().map(Value::getValue).toList(),
                    rule.getQueryFieldNames().stream().map(Value::getValue).toList());
        }
    }

    private static OpenSearchStatusException notFound(WGetRuleRequest request) {
        return new OpenSearchStatusException(
                String.format(
                        Locale.ROOT,
                        "Rule [%s] of the [%s] space is not stored in Security Analytics",
                        request.getDocumentId(),
                        request.getSpace()),
                RestStatus.NOT_FOUND);
    }

    /** A rules index that does not exist yet holds no rule. */
    private static Exception missingIndexAsNotFound(Exception e, WGetRuleRequest request) {
        return e instanceof IndexNotFoundException ? notFound(request) : e;
    }
}
