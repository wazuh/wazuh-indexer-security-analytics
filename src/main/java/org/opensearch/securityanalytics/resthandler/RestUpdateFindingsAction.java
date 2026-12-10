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
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.MediaTypeRegistry;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.rest.BaseRestHandler;
import org.opensearch.rest.BytesRestResponse;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.securityanalytics.SecurityAnalyticsPlugin;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.transport.client.node.NodeClient;

import java.io.IOException;
import java.util.List;
import java.util.Map;

/**
 * PUT /_plugins/_security_analytics/findings/_update
 *
 * <p>Accepts a JSON object with a {@code findings} array. Each element must contain {@code _id},
 * {@code _index}, and a {@code case} object with the case-management fields to set. The {@code
 * case} object is validated against the Wazuh Common Schema (WCS) and its enum values are
 * normalized before the update is applied (see {@link CaseValidator}).
 *
 * <p>The documents can be findings or state documents ({@code wazuh-states-*}). Each update merges
 * only {@code wazuh.case}, and is retried when the document changes between its read and its write
 * (see {@link #RETRY_ON_CONFLICT}).
 */
public class RestUpdateFindingsAction extends BaseRestHandler {
    private static final Logger log = LogManager.getLogger(RestUpdateFindingsAction.class);

    private static final String FIELD_FINDINGS = "findings";
    private static final String FIELD_ID = "_id";
    private static final String FIELD_INDEX = "_index";
    private static final String FIELD_CASE = "case";
    private static final String FIELD_WAZUH = "wazuh";
    private static final String FIELD_MESSAGE = "message";
    private static final String FIELD_STATUS = "status";

    /**
     * Times each update is retried when the document changes between its read and its write. The
     * manager rewrites state documents at any time, keeping their {@code wazuh.case}, and the update
     * merges only {@code wazuh.case}, so applying it again over the newer version loses nothing.
     */
    static final int RETRY_ON_CONFLICT = 3;

    private final ClusterSettings clusterSettings;

    public RestUpdateFindingsAction(ClusterSettings clusterSettings) {
        this.clusterSettings = clusterSettings;
    }

    @Override
    public String getName() {
        return "wazuh_update_finding_case";
    }

    @Override
    public List<Route> routes() {
        return List.of(
                new Route(RestRequest.Method.PUT, SecurityAnalyticsPlugin.FINDINGS_BASE_URI + "/_update"));
    }

    @Override
    protected RestChannelConsumer prepareRequest(RestRequest request, NodeClient client) {
        Map<String, Object> parsed;
        try {
            parsed = XContentHelper.convertToMap(request.content(), false, MediaTypeRegistry.JSON).v2();
        } catch (Exception e) {
            return channel ->
                    this.sendError(channel, RestStatus.BAD_REQUEST, "Invalid JSON body: " + e.getMessage());
        }

        Object findingsObj = parsed.get(FIELD_FINDINGS);
        if (!(findingsObj instanceof List)) {
            return channel ->
                    this.sendError(
                            channel,
                            RestStatus.BAD_REQUEST,
                            "Request body must contain a \"" + FIELD_FINDINGS + "\" array");
        }

        @SuppressWarnings("unchecked")
        List<Object> items = (List<Object>) findingsObj;

        return channel -> {
            if (items.isEmpty()) {
                this.sendError(channel, RestStatus.BAD_REQUEST, "Findings array is empty");
                return;
            }

            int maxBulkItems =
                    this.clusterSettings.get(SecurityAnalyticsSettings.MAX_CASE_MANAGEMENT_BULK_SIZE);
            if (maxBulkItems == 0) {
                this.sendError(channel, RestStatus.BAD_REQUEST, "Case management is disabled");
                return;
            }
            if (items.size() > maxBulkItems) {
                this.sendError(
                        channel,
                        RestStatus.BAD_REQUEST,
                        "Cannot update more than " + maxBulkItems + " findings at once");
                return;
            }

            BulkRequest bulkRequest = new BulkRequest();

            for (int i = 0; i < items.size(); i++) {
                Object item = items.get(i);
                if (!(item instanceof Map)) {
                    this.sendError(
                            channel, RestStatus.BAD_REQUEST, "Element at index " + i + " is not a JSON object");
                    return;
                }

                @SuppressWarnings("unchecked")
                Map<String, Object> entry = (Map<String, Object>) item;
                String id = (String) entry.get(FIELD_ID);
                String index = (String) entry.get(FIELD_INDEX);
                Object caseObj = entry.get(FIELD_CASE);

                if (id == null || id.isBlank()) {
                    this.sendError(
                            channel, RestStatus.BAD_REQUEST, "Element at index " + i + " is missing " + FIELD_ID);
                    return;
                }
                if (index == null || index.isBlank()) {
                    this.sendError(
                            channel,
                            RestStatus.BAD_REQUEST,
                            "Element at index " + i + " is missing " + FIELD_INDEX);
                    return;
                }
                if (!(caseObj instanceof Map)) {
                    this.sendError(
                            channel,
                            RestStatus.BAD_REQUEST,
                            "Element at index " + i + " is missing or invalid " + FIELD_CASE + " object");
                    return;
                }

                @SuppressWarnings("unchecked")
                Map<String, Object> caseMap = (Map<String, Object>) caseObj;
                String caseError = CaseValidator.validateAndNormalize(caseMap);
                if (caseError != null) {
                    this.sendError(
                            channel, RestStatus.BAD_REQUEST, "Element at index " + i + ": " + caseError);
                    return;
                }

                Map<String, Object> updateDoc = Map.of(FIELD_WAZUH, Map.of(FIELD_CASE, caseMap));
                UpdateRequest updateRequest =
                        new UpdateRequest(index, id)
                                .doc(updateDoc, MediaTypeRegistry.JSON)
                                .retryOnConflict(RETRY_ON_CONFLICT);
                bulkRequest.add(updateRequest);
            }

            client.bulk(
                    bulkRequest,
                    new ActionListener<>() {
                        @Override
                        public void onResponse(BulkResponse bulkResponse) {
                            try (XContentBuilder builder = MediaTypeRegistry.JSON.contentBuilder()) {
                                builder.startObject();
                                builder.field("took", bulkResponse.getTook().millis());
                                builder.field("errors", bulkResponse.hasFailures());
                                builder.startArray("items");
                                for (BulkItemResponse item : bulkResponse) {
                                    builder.startObject();
                                    builder.field(FIELD_ID, item.getId());
                                    builder.field(FIELD_INDEX, item.getIndex());
                                    if (item.isFailed()) {
                                        BulkItemResponse.Failure failure = item.getFailure();
                                        RestStatus failStatus = failure != null ? failure.getStatus() : null;
                                        builder.field("status", failStatus != null ? failStatus.getStatus() : 500);
                                        builder.field("error", item.getFailureMessage());
                                    } else {
                                        builder.field("status", item.status().getStatus());
                                        builder.field("result", item.getResponse().getResult().getLowercase());
                                    }
                                    builder.endObject();
                                }
                                builder.endArray();
                                builder.endObject();

                                RestStatus status =
                                        bulkResponse.hasFailures() ? RestStatus.MULTI_STATUS : RestStatus.OK;
                                channel.sendResponse(new BytesRestResponse(status, builder));
                            } catch (Exception e) {
                                log.error("Failed to send bulk response", e);
                                RestUpdateFindingsAction.this.sendError(
                                        channel,
                                        RestStatus.INTERNAL_SERVER_ERROR,
                                        "Failed to build response: " + e.getMessage());
                            }
                        }

                        @Override
                        public void onFailure(Exception e) {
                            log.error("Bulk update failed", e);
                            RestUpdateFindingsAction.this.sendError(
                                    channel,
                                    RestStatus.INTERNAL_SERVER_ERROR,
                                    "Bulk update failed: " + e.getMessage());
                        }
                    });
        };
    }

    private void sendError(RestChannel channel, RestStatus status, String message) {
        try (XContentBuilder builder = MediaTypeRegistry.JSON.contentBuilder()) {
            builder.startObject();
            builder.field(FIELD_MESSAGE, message);
            builder.field(FIELD_STATUS, status.getStatus());
            builder.endObject();
            channel.sendResponse(new BytesRestResponse(status, builder));
        } catch (IOException e) {
            log.error("Failed to send error response", e);
        }
    }
}
