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
package org.opensearch.securityanalytics.resthandler;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.common.xcontent.LoggingDeprecationHandler;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.rest.BaseRestHandler;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestResponse;
import org.opensearch.rest.action.RestResponseListener;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.SecurityAnalyticsPlugin;
import org.opensearch.securityanalytics.action.SearchRuleAction;
import org.opensearch.securityanalytics.action.SearchRuleRequest;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.transport.client.node.NodeClient;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.opensearch.core.xcontent.ToXContent.EMPTY_PARAMS;

public class RestSearchRuleAction extends BaseRestHandler {

    private static final Logger log = LogManager.getLogger(RestSearchRuleAction.class);

    @Override
    public String getName() {
        return "search_rule_action";
    }

    @Override
    public List<Route> routes() {
        return List.of(
                new Route(RestRequest.Method.POST, SecurityAnalyticsPlugin.RULE_BASE_URI + "/_search"));
    }

    @Override
    protected RestChannelConsumer prepareRequest(RestRequest request, NodeClient client)
            throws IOException {
        log.debug(
                String.format(
                        Locale.getDefault(),
                        "%s %s/_search",
                        request.method(),
                        SecurityAnalyticsPlugin.RULE_BASE_URI));

        boolean isPrepackaged = request.paramAsBoolean("pre_packaged", true);
        SearchSourceBuilder searchSourceBuilder = new SearchSourceBuilder();
        searchSourceBuilder.parseXContent(request.contentOrSourceParamParser());

        QueryBuilder queryBuilder = QueryBuilders.boolQuery().must(searchSourceBuilder.query());

        searchSourceBuilder.query(queryBuilder).seqNoAndPrimaryTerm(true).version(true);
        SearchRequest searchRequest =
                new SearchRequest()
                        .source(searchSourceBuilder)
                        .indices(isPrepackaged ? Rule.PRE_PACKAGED_RULES_INDEX : Rule.CUSTOM_RULES_INDEX)
                        .preference(Preference.PRIMARY_FIRST.type());

        SearchRuleRequest searchRuleRequest = new SearchRuleRequest(isPrepackaged, searchRequest);
        return channel ->
                client.execute(SearchRuleAction.INSTANCE, searchRuleRequest, searchRuleResponse(channel));
    }

    /**
     * Writes a rule search response with the {@code _id} of each hit replaced by the id users know
     * the rule by. The {@code _id} of a custom rule document is internal: each space has its own copy
     * of the rule, told apart by {@code _source.space}, and promoting the rule can give the copy a
     * new one.
     *
     * @param response the search response.
     * @param publicIds the public id of each hit, in order; the hits past its end keep their id.
     * @param builder the builder to write the response to.
     * @return the builder.
     */
    @SuppressWarnings("unchecked")
    static XContentBuilder withPublicIds(
            SearchResponse response, List<String> publicIds, XContentBuilder builder) throws IOException {
        Map<String, Object> body =
                XContentHelper.convertToMap(
                                BytesReference.bytes(
                                        response.toXContent(XContentFactory.jsonBuilder(), EMPTY_PARAMS)),
                                true,
                                XContentType.JSON)
                        .v2();
        Map<String, Object> hits = (Map<String, Object>) body.get("hits");
        List<Map<String, Object>> hitList =
                hits == null ? List.of() : (List<Map<String, Object>>) hits.get("hits");
        for (int i = 0; i < Math.min(hitList.size(), publicIds.size()); i++) {
            hitList.get(i).put("_id", publicIds.get(i));
        }
        return builder.map(body);
    }

    private RestResponseListener<SearchResponse> searchRuleResponse(RestChannel channel) {
        return new RestResponseListener<>(channel) {
            @Override
            public RestResponse buildResponse(SearchResponse response) throws Exception {
                if (response.isTimedOut()) {
                    return new BytesRestResponse(RestStatus.REQUEST_TIMEOUT, "Search request timed out");
                }

                // The id users know each rule by, in the order of the hits.
                List<String> publicIds = new ArrayList<>();
                try {
                    for (SearchHit hit : response.getHits()) {
                        XContentParser xcp =
                                XContentType.JSON
                                        .xContent()
                                        .createParser(
                                                channel.request().getXContentRegistry(),
                                                LoggingDeprecationHandler.INSTANCE,
                                                hit.getSourceAsString());

                        Rule rule = Rule.docParse(xcp, hit.getId(), hit.getVersion());
                        XContentBuilder xcb = rule.toXContent(XContentFactory.jsonBuilder(), EMPTY_PARAMS);
                        hit.sourceRef(BytesReference.bytes(xcb));
                        publicIds.add(rule.getPublicId());
                    }
                } catch (Exception ex) {
                    log.info("The rule parsing failed. Will return response as is.");
                }
                return new BytesRestResponse(
                        RestStatus.OK, withPublicIds(response, publicIds, channel.newBuilder()));
            }
        };
    }
}
