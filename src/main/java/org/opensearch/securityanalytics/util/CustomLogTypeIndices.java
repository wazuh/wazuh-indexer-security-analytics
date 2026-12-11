/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.util;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.admin.indices.create.CreateIndexRequest;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.health.ClusterIndexHealth;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.routing.IndexRoutingTable;
import org.opensearch.cluster.routing.Preference;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.action.ActionListener;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.transport.client.AdminClient;

import java.io.IOException;
import java.nio.charset.Charset;
import java.util.Objects;
import static org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings.maxSystemIndexReplicas;
import static org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings.minSystemIndexReplicas;

public class CustomLogTypeIndices {

    private static final Logger log = LogManager.getLogger(CustomLogTypeIndices.class);


    private final AdminClient client;

    private final ClusterService clusterService;

    public CustomLogTypeIndices(AdminClient client, ClusterService clusterService) {
        this.client = client;
        this.clusterService = clusterService;
    }

    public static String customLogTypeMappings() throws IOException {
        return new String(Objects.requireNonNull(CustomLogTypeIndices.class.getClassLoader().getResourceAsStream("mappings/log_type_config_mapping.json")).readAllBytes(), Charset.defaultCharset());
    }

    /**
     * Builds the query selecting the log type of one integration within one space. Each space holds its
     * own log type for an integration, under its own {@code _id}; {@code document.id} carries the
     * integration's id in all of them.
     */
    public static QueryBuilder logTypeByDocumentIdAndSpace(String documentId, String space) {
        return QueryBuilders.boolQuery()
                .filter(QueryBuilders.termQuery("document.id", documentId))
                .filter(QueryBuilders.termQuery("space.keyword", space));
    }

    /**
     * Builds the search that finds the log type of one integration within one space, for the actions
     * that update or delete it. It reads the primary shard first, so a log type written just before
     * is found even if a replica has not caught up, and it asks for two hits, so a caller can tell
     * that a space holds more than one log type for the integration.
     */
    public static SearchRequest logTypeLookup(String documentId, String space) {
        return new SearchRequest(LogTypeService.LOG_TYPE_INDEX)
                .source(new SearchSourceBuilder().query(logTypeByDocumentIdAndSpace(documentId, space)).size(2))
                .preference(Preference.PRIMARY_FIRST.type());
    }

    public void initCustomLogTypeIndex(ActionListener<CreateIndexResponse> actionListener) throws IOException {
        if (!customLogTypeIndexExists()) {
            // Security Analytics log types index is small. 1 primary shard is enough
            Settings indexSettings = Settings.builder()
                    .put("index.hidden", true)
                    .put(IndexMetadata.SETTING_NUMBER_OF_SHARDS, 1)
                    .put("index.auto_expand_replicas", minSystemIndexReplicas + "-" + maxSystemIndexReplicas)
                    .build();
            CreateIndexRequest indexRequest = new CreateIndexRequest(LogTypeService.LOG_TYPE_INDEX)
                    .mapping(customLogTypeMappings())
                    .settings(indexSettings);
            client.indices().create(indexRequest, actionListener);
        }
    }

    public boolean customLogTypeIndexExists() {
        ClusterState clusterState = clusterService.state();
        return clusterState.getRoutingTable().hasIndex(LogTypeService.LOG_TYPE_INDEX);
    }

    public ClusterIndexHealth customLogTypeIndexHealth() {
        ClusterIndexHealth indexHealth = null;

        if (customLogTypeIndexExists()) {
            IndexRoutingTable indexRoutingTable = clusterService.state().routingTable().index(LogTypeService.LOG_TYPE_INDEX);
            IndexMetadata indexMetadata = clusterService.state().metadata().index(LogTypeService.LOG_TYPE_INDEX);

            indexHealth = new ClusterIndexHealth(indexMetadata, indexRoutingTable);
        }
        return indexHealth;
    }
}