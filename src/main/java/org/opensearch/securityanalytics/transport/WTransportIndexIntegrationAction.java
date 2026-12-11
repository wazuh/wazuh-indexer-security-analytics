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
import org.opensearch.ExceptionsHelper;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.action.ActionListener;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeAction;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeRequest;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeResponse;
import org.opensearch.securityanalytics.model.CustomLogType;
import org.opensearch.securityanalytics.util.CustomLogTypeIndices;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.util.Objects;
import java.util.UUID;

import com.wazuh.securityanalytics.action.WIndexIntegrationAction;
import com.wazuh.securityanalytics.action.WIndexIntegrationRequest;
import com.wazuh.securityanalytics.action.WIndexIntegrationResponse;
import com.wazuh.securityanalytics.model.Integration;

import static org.opensearch.securityanalytics.logtype.LogTypeService.LOG_TYPE_INDEX;

/**
 * Transport action for indexing Wazuh integrations (log types) into the Security Analytics log type
 * index. This action handles the storage of integration definitions that describe how different log
 * sources are processed and analyzed.
 *
 * <p>Integrations define log type configurations including metadata such as name, description,
 * category, space, tags, and associated rule IDs. This action persists these configurations to
 * enable the Security Analytics plugin to process logs from various sources.
 *
 * <p>The action implements {@link SecureTransportAction} to ensure proper security context handling
 * during execution. Indexing is performed with immediate refresh to ensure the integration is
 * available for use promptly after creation.
 */
public class WTransportIndexIntegrationAction
        extends HandledTransportAction<WIndexIntegrationRequest, WIndexIntegrationResponse>
        implements SecureTransportAction {
    /** OpenSearch client for executing index operations. */
    private final Client client;

    /** Logger instance for the WTransportIndexIntegrationAction class. */
    private static final Logger log = LogManager.getLogger(WTransportIndexIntegrationAction.class);

    /**
     * Constructs a new WTransportIndexIntegrationAction.
     *
     * @param transportService the transport service for inter-node communication
     * @param client the OpenSearch client for executing internal actions
     * @param actionFilters filters to apply to the action execution
     */
    @Inject
    public WTransportIndexIntegrationAction(
            TransportService transportService, Client client, ActionFilters actionFilters) {
        super(
                WIndexIntegrationAction.NAME,
                transportService,
                actionFilters,
                WIndexIntegrationRequest::new);
        this.client = client;
    }

    /**
     * Executes the integration indexing action. This method persists a Wazuh integration
     * configuration to the Security Analytics log type index.
     *
     * <p>A custom integration has one log type per space. In {@code draft} its {@code _id} is the
     * integration's id; in the other spaces it is generated on creation, so an update first looks it
     * up by {@code document.id} and space.
     *
     * <p>On success, returns a {@link WIndexIntegrationResponse} containing the integration ID,
     * version, status, and the full integration object. On failure, logs the error and notifies the
     * listener with the exception.
     *
     * @param task The task associated with this action execution.
     * @param request The integration indexing request containing the Integration data.
     * @param listener The listener to notify upon completion or failure.
     */
    @Override
    protected void doExecute(
            Task task,
            WIndexIntegrationRequest request,
            ActionListener<WIndexIntegrationResponse> listener) {
        Integration integration = request.getIntegration();
        String integrationId = integration.getDocumentId();
        String space = integration.getSpace();

        if (Objects.equals(space, "standard")) {
            this.indexStandardIntegration(integration, listener);
        } else if (integrationId != null && "draft".equals(space)) {
            this.indexCustomLogType(integration, integrationId, request.getMethod(), listener);
        } else if (integrationId != null && request.getMethod() == RestRequest.Method.PUT) {
            this.resolveAndUpdate(integration, listener);
        } else {
            this.indexCustomLogType(
                    integration, UUID.randomUUID().toString(), request.getMethod(), listener);
        }
    }

    /**
     * Updates the log type of a custom integration outside {@code draft}. That log type's {@code _id}
     * is not the integration's id, so it is looked up by {@code document.id} and space first. When
     * that space has no log type for the integration, for instance because an earlier sync failed, it
     * is created.
     */
    private void resolveAndUpdate(
            Integration integration, ActionListener<WIndexIntegrationResponse> listener) {
        String integrationId = integration.getDocumentId();
        String space = integration.getSpace();
        SearchRequest searchRequest =
                new SearchRequest(LOG_TYPE_INDEX)
                        .source(
                                new SearchSourceBuilder()
                                        .query(CustomLogTypeIndices.logTypeByDocumentIdAndSpace(integrationId, space))
                                        .size(1))
                        .preference(Preference.PRIMARY_FIRST.type());

        this.client.search(
                searchRequest,
                ActionListener.wrap(
                        response -> {
                            SearchHit[] hits = response.getHits().getHits();
                            if (hits.length > 0) {
                                this.indexCustomLogType(
                                        integration, hits[0].getId(), RestRequest.Method.PUT, listener);
                            } else {
                                this.createMissingLogType(integration, listener);
                            }
                        },
                        e -> {
                            if (ExceptionsHelper.unwrapCause(e) instanceof IndexNotFoundException) {
                                this.createMissingLogType(integration, listener);
                                return;
                            }
                            log.error(
                                    "Failed to look up the log type of integration [{}] in space [{}]; it is not"
                                            + " updated: {}",
                                    integrationId,
                                    space,
                                    e.getMessage());
                            listener.onFailure(e);
                        }));
    }

    /** Creates the log type an update expected to find in the integration's space. */
    private void createMissingLogType(
            Integration integration, ActionListener<WIndexIntegrationResponse> listener) {
        log.warn(
                "Integration [{}] has no log type in space [{}] to update; creating it",
                integration.getDocumentId(),
                integration.getSpace());
        this.indexCustomLogType(
                integration, UUID.randomUUID().toString(), RestRequest.Method.POST, listener);
    }

    /**
     * Creates or updates the log type of a custom integration through the upstream custom log type
     * action.
     *
     * @param integration the integration.
     * @param logTypeId the log type's {@code _id}: the one to create, or the one to update.
     * @param method {@code POST} to create, {@code PUT} to update.
     * @param listener receives the outcome.
     */
    private void indexCustomLogType(
            Integration integration,
            String logTypeId,
            RestRequest.Method method,
            ActionListener<WIndexIntegrationResponse> listener) {
        IndexCustomLogTypeRequest internalRequest =
                new IndexCustomLogTypeRequest(
                        logTypeId,
                        WriteRequest.RefreshPolicy.IMMEDIATE,
                        method,
                        new CustomLogType(
                                logTypeId,
                                integration.getVersion(),
                                integration.getName(),
                                integration.getDescription(),
                                integration.getCategory(),
                                integration.getSpace(),
                                integration.getTags(),
                                integration.getDocumentId()));
        this.client.execute(
                IndexCustomLogTypeAction.INSTANCE,
                internalRequest,
                new ActionListener<IndexCustomLogTypeResponse>() {
                    @Override
                    public void onResponse(IndexCustomLogTypeResponse response) {
                        log.info("Successfully indexed custom integration with id: {}", response.getId());
                        listener.onResponse(
                                new WIndexIntegrationResponse(
                                        response.getId(), response.getVersion(), response.getStatus(), integration));
                    }

                    @Override
                    public void onFailure(Exception e) {
                        log.error(
                                "Failed to {} the log type of integration [{}] in space [{}]: {}",
                                method == RestRequest.Method.PUT ? "update" : "create",
                                integration.getDocumentId(),
                                integration.getSpace(),
                                e.getMessage());
                        listener.onFailure(e);
                    }
                });
    }

    /** Indexes a standard integration directly, under the integration's id. */
    private void indexStandardIntegration(
            Integration integration, ActionListener<WIndexIntegrationResponse> listener) {
        String integrationId = integration.getDocumentId();
        String sapId = integrationId != null ? integrationId : UUID.randomUUID().toString();
        try {
            IndexRequest indexRequest =
                    new IndexRequest().index(LOG_TYPE_INDEX).id(sapId).source(integration.toXContent());

            this.client.index(
                    indexRequest,
                    ActionListener.wrap(
                            indexResponse -> {
                                WIndexIntegrationResponse response =
                                        new WIndexIntegrationResponse(
                                                integration.getId(),
                                                integration.getVersion(),
                                                indexResponse.status(),
                                                integration);
                                listener.onResponse(response);
                            },
                            exception -> {
                                log.error("Error indexing Wazuh integration: ", exception);
                                listener.onFailure(exception);
                            }));
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }
}
