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
package org.opensearch.securityanalytics;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.action.ActionRequest;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.ClusterStateObserver;
import org.opensearch.cluster.block.ClusterBlockLevel;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.lifecycle.LifecycleComponent;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.IndexScopedSettings;
import org.opensearch.common.settings.Setting;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.settings.SettingsFilter;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.commons.alerting.action.AlertingActions;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.env.Environment;
import org.opensearch.env.NodeEnvironment;
import org.opensearch.index.IndexSettings;
import org.opensearch.index.codec.CodecServiceFactory;
import org.opensearch.index.engine.EngineFactory;
import org.opensearch.index.mapper.Mapper;
import org.opensearch.indices.SystemIndexDescriptor;
import org.opensearch.plugins.ActionPlugin;
import org.opensearch.plugins.ClusterPlugin;
import org.opensearch.plugins.EnginePlugin;
import org.opensearch.plugins.ExtensiblePlugin;
import org.opensearch.plugins.MapperPlugin;
import org.opensearch.plugins.Plugin;
import org.opensearch.plugins.SearchPlugin;
import org.opensearch.plugins.SystemIndexPlugin;
import org.opensearch.repositories.RepositoriesService;
import org.opensearch.rest.RestController;
import org.opensearch.rest.RestHandler;
import org.opensearch.script.ScriptService;
import org.opensearch.securityanalytics.action.AckAlertsAction;
import org.opensearch.securityanalytics.action.AckCorrelationAlertsAction;
import org.opensearch.securityanalytics.action.CorrelatedFindingAction;
import org.opensearch.securityanalytics.action.CreateIndexMappingsAction;
import org.opensearch.securityanalytics.action.DeleteCorrelationRuleAction;
import org.opensearch.securityanalytics.action.DeleteCustomLogTypeAction;
import org.opensearch.securityanalytics.action.DeleteDetectorAction;
import org.opensearch.securityanalytics.action.DeleteRuleAction;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusAction;
import org.opensearch.securityanalytics.action.GetAlertsAction;
import org.opensearch.securityanalytics.action.GetAllRuleCategoriesAction;
import org.opensearch.securityanalytics.action.GetCorrelationAlertsAction;
import org.opensearch.securityanalytics.action.GetDetectorAction;
import org.opensearch.securityanalytics.action.GetFindingsAction;
import org.opensearch.securityanalytics.action.GetIndexMappingsAction;
import org.opensearch.securityanalytics.action.GetMappingsViewAction;
import org.opensearch.securityanalytics.action.IndexCorrelationRuleAction;
import org.opensearch.securityanalytics.action.IndexCustomLogTypeAction;
import org.opensearch.securityanalytics.action.IndexDetectorAction;
import org.opensearch.securityanalytics.action.IndexRuleAction;
import org.opensearch.securityanalytics.action.ListCorrelationsAction;
import org.opensearch.securityanalytics.action.SearchCorrelationRuleAction;
import org.opensearch.securityanalytics.action.SearchCustomLogTypeAction;
import org.opensearch.securityanalytics.action.SearchDetectorAction;
import org.opensearch.securityanalytics.action.SearchRuleAction;
import org.opensearch.securityanalytics.action.UpdateIndexMappingsAction;
import org.opensearch.securityanalytics.action.ValidateRulesAction;
import org.opensearch.securityanalytics.correlation.CorrelationRulesCache;
import org.opensearch.securityanalytics.correlation.DetectorLookupCache;
import org.opensearch.securityanalytics.correlation.EventsWriteBlock;
import org.opensearch.securityanalytics.correlation.LogTypeListCache;
import org.opensearch.securityanalytics.correlation.alert.CorrelationAlertService;
import org.opensearch.securityanalytics.correlation.alert.notifications.NotificationService;
import org.opensearch.securityanalytics.correlation.index.codec.CorrelationCodecService;
import org.opensearch.securityanalytics.correlation.index.mapper.CorrelationVectorFieldMapper;
import org.opensearch.securityanalytics.correlation.index.query.CorrelationQueryBuilder;
import org.opensearch.securityanalytics.enrichment.WazuhEnrichedFindingService;
import org.opensearch.securityanalytics.indexmanagment.DetectorIndexManagementService;
import org.opensearch.securityanalytics.logtype.BuiltinLogTypeLoader;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.mapper.IndexTemplateManager;
import org.opensearch.securityanalytics.mapper.MapperService;
import org.opensearch.securityanalytics.model.CustomLogType;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.model.ThreatIntelFeedData;
import org.opensearch.securityanalytics.resthandler.*;
import org.opensearch.securityanalytics.rules.objects.WCSFieldValidator;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.securityanalytics.transport.TransportAckCorrelationAlertsAction;
import org.opensearch.securityanalytics.transport.TransportAcknowledgeAlertsAction;
import org.opensearch.securityanalytics.transport.TransportCorrelateFindingAction;
import org.opensearch.securityanalytics.transport.TransportCreateIndexMappingsAction;
import org.opensearch.securityanalytics.transport.TransportDeleteCorrelationRuleAction;
import org.opensearch.securityanalytics.transport.TransportDeleteCustomLogTypeAction;
import org.opensearch.securityanalytics.transport.TransportDeleteDetectorAction;
import org.opensearch.securityanalytics.transport.TransportDeleteRuleAction;
import org.opensearch.securityanalytics.transport.TransportEventsBackpressureStatusAction;
import org.opensearch.securityanalytics.transport.TransportGetAlertsAction;
import org.opensearch.securityanalytics.transport.TransportGetAllRuleCategoriesAction;
import org.opensearch.securityanalytics.transport.TransportGetCorrelationAlertsAction;
import org.opensearch.securityanalytics.transport.TransportGetDetectorAction;
import org.opensearch.securityanalytics.transport.TransportGetFindingsAction;
import org.opensearch.securityanalytics.transport.TransportGetIndexMappingsAction;
import org.opensearch.securityanalytics.transport.TransportGetMappingsViewAction;
import org.opensearch.securityanalytics.transport.TransportIndexCorrelationRuleAction;
import org.opensearch.securityanalytics.transport.TransportIndexCustomLogTypeAction;
import org.opensearch.securityanalytics.transport.TransportIndexDetectorAction;
import org.opensearch.securityanalytics.transport.TransportIndexRuleAction;
import org.opensearch.securityanalytics.transport.TransportListCorrelationAction;
import org.opensearch.securityanalytics.transport.TransportSearchCorrelationAction;
import org.opensearch.securityanalytics.transport.TransportSearchCorrelationRuleAction;
import org.opensearch.securityanalytics.transport.TransportSearchCustomLogTypeAction;
import org.opensearch.securityanalytics.transport.TransportSearchDetectorAction;
import org.opensearch.securityanalytics.transport.TransportSearchRuleAction;
import org.opensearch.securityanalytics.transport.TransportUpdateIndexMappingsAction;
import org.opensearch.securityanalytics.transport.TransportValidateRulesAction;
import org.opensearch.securityanalytics.transport.WTransportAddRuleToDetectorsAction;
import org.opensearch.securityanalytics.transport.WTransportDeleteCustomRuleAction;
import org.opensearch.securityanalytics.transport.WTransportDeleteDetectorAction;
import org.opensearch.securityanalytics.transport.WTransportDeleteIntegrationAction;
import org.opensearch.securityanalytics.transport.WTransportDeleteRuleAction;
import org.opensearch.securityanalytics.transport.WTransportDeleteSpaceResourcesAction;
import org.opensearch.securityanalytics.transport.WTransportEvaluateRulesAction;
import org.opensearch.securityanalytics.transport.WTransportIndexCustomRuleAction;
import org.opensearch.securityanalytics.transport.WTransportIndexDetectorAction;
import org.opensearch.securityanalytics.transport.WTransportIndexIntegrationAction;
import org.opensearch.securityanalytics.transport.WTransportIndexRuleAction;
import org.opensearch.securityanalytics.transport.WTransportRefreshDetectorsAction;
import org.opensearch.securityanalytics.transport.WTransportSetDetectorEnabledAction;
import org.opensearch.securityanalytics.transport.WTransportGetRuleAction;
import org.opensearch.securityanalytics.transport.WTransportValidateRuleAction;
import org.opensearch.securityanalytics.util.CorrelationIndices;
import org.opensearch.securityanalytics.util.CorrelationRuleIndices;
import org.opensearch.securityanalytics.util.CustomLogTypeIndices;
import org.opensearch.securityanalytics.util.DetectorIndices;
import org.opensearch.securityanalytics.util.RuleIndices;
import org.opensearch.securityanalytics.util.RuleQueryUpgrade;
import org.opensearch.securityanalytics.util.RuleTopicIndices;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.node.NodeClient;
import org.opensearch.watcher.ResourceWatcherService;

import java.io.IOException;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

import com.wazuh.securityanalytics.action.WAddRuleToDetectorsAction;
import com.wazuh.securityanalytics.action.WDeleteCustomRuleAction;
import com.wazuh.securityanalytics.action.WDeleteDetectorAction;
import com.wazuh.securityanalytics.action.WDeleteIntegrationAction;
import com.wazuh.securityanalytics.action.WDeleteRuleAction;
import com.wazuh.securityanalytics.action.WDeleteSpaceResourcesAction;
import com.wazuh.securityanalytics.action.WEvaluateRulesAction;
import com.wazuh.securityanalytics.action.WIndexCustomRuleAction;
import com.wazuh.securityanalytics.action.WIndexDetectorAction;
import com.wazuh.securityanalytics.action.WIndexIntegrationAction;
import com.wazuh.securityanalytics.action.WIndexRuleAction;
import com.wazuh.securityanalytics.action.WRefreshDetectorsAction;
import com.wazuh.securityanalytics.action.WSetDetectorEnabledAction;
import com.wazuh.securityanalytics.action.WGetRuleAction;
import com.wazuh.securityanalytics.action.WValidateRuleAction;

import static org.opensearch.securityanalytics.util.CorrelationIndices.CORRELATION_ALERT_INDEX;

public class SecurityAnalyticsPlugin extends Plugin
        implements ActionPlugin,
                MapperPlugin,
                SearchPlugin,
                EnginePlugin,
                ClusterPlugin,
                SystemIndexPlugin,
                ExtensiblePlugin {

    private static final Logger log = LogManager.getLogger(SecurityAnalyticsPlugin.class);

    public static final String PLUGINS_BASE_URI = "/_plugins/_security_analytics";
    public static final String MAPPER_BASE_URI = PLUGINS_BASE_URI + "/mappings";
    public static final String MAPPINGS_VIEW_BASE_URI = MAPPER_BASE_URI + "/view";
    public static final String FINDINGS_BASE_URI = PLUGINS_BASE_URI + "/findings";
    public static final String ALERTS_BASE_URI = PLUGINS_BASE_URI + "/alerts";
    public static final String DETECTOR_BASE_URI = PLUGINS_BASE_URI + "/detectors";
    public static final String RULE_BASE_URI = PLUGINS_BASE_URI + "/rules";
    public static final String FINDINGS_CORRELATE_URI = FINDINGS_BASE_URI + "/correlate";
    public static final String LIST_CORRELATIONS_URI = PLUGINS_BASE_URI + "/correlations";
    public static final String CORRELATION_RULES_BASE_URI = PLUGINS_BASE_URI + "/correlation/rules";
    public static final String LIST_IOCS_URI = PLUGINS_BASE_URI + "/threat_intel/iocs";
    public static final String CUSTOM_LOG_TYPE_URI = PLUGINS_BASE_URI + "/logtype";

    public static final String CORRELATIONS_ALERTS_BASE_URI = PLUGINS_BASE_URI + "/correlationAlerts";

    public static final Map<String, Object> TIF_JOB_INDEX_SETTING =
            Map.of(
                    IndexMetadata.SETTING_NUMBER_OF_SHARDS,
                    1,
                    IndexMetadata.SETTING_AUTO_EXPAND_REPLICAS,
                    "0-all",
                    IndexMetadata.SETTING_INDEX_HIDDEN,
                    true);

    private CorrelationRuleIndices correlationRuleIndices;

    private DetectorIndices detectorIndices;

    private RuleTopicIndices ruleTopicIndices;

    private CorrelationIndices correlationIndices;

    private CustomLogTypeIndices customLogTypeIndices;

    private MapperService mapperService;

    private RuleIndices ruleIndices;

    private DetectorIndexManagementService detectorIndexManagementService;

    private IndexTemplateManager indexTemplateManager;

    private BuiltinLogTypeLoader builtinLogTypeLoader;

    private LogTypeService logTypeService;

    private Client client;

    private ThreadPool threadPool;

    private ClusterService clusterService;

    private WazuhEnrichedFindingService enrichedFindingService;

    @Override
    public Collection<SystemIndexDescriptor> getSystemIndexDescriptors(Settings settings) {
        List<SystemIndexDescriptor> descriptors =
                List.of(
                        new SystemIndexDescriptor(
                                CORRELATION_ALERT_INDEX, "System index used for Correlation Alerts"));
        return descriptors;
    }

    @Override
    public Collection<Object> createComponents(
            Client client,
            ClusterService clusterService,
            ThreadPool threadPool,
            ResourceWatcherService resourceWatcherService,
            ScriptService scriptService,
            NamedXContentRegistry xContentRegistry,
            Environment environment,
            NodeEnvironment nodeEnvironment,
            NamedWriteableRegistry namedWriteableRegistry,
            IndexNameExpressionResolver indexNameExpressionResolver,
            Supplier<RepositoriesService> repositoriesServiceSupplier) {
        this.client = client;
        this.threadPool = threadPool;
        this.clusterService = clusterService;
        this.builtinLogTypeLoader = new BuiltinLogTypeLoader();
        this.logTypeService =
                new LogTypeService(client, clusterService, xContentRegistry, this.builtinLogTypeLoader);
        this.detectorIndices = new DetectorIndices(client.admin(), clusterService, threadPool);
        this.ruleTopicIndices = new RuleTopicIndices(client, clusterService, this.logTypeService);
        this.correlationIndices = new CorrelationIndices(client, clusterService);
        this.customLogTypeIndices = new CustomLogTypeIndices(client.admin(), clusterService);
        this.indexTemplateManager =
                new IndexTemplateManager(
                        client, clusterService, indexNameExpressionResolver, xContentRegistry);
        this.mapperService =
                new MapperService(
                        client,
                        clusterService,
                        indexNameExpressionResolver,
                        this.indexTemplateManager,
                        this.logTypeService);
        this.ruleIndices = new RuleIndices(this.logTypeService, client, clusterService, threadPool);
        this.correlationRuleIndices = new CorrelationRuleIndices(client, clusterService);
        CorrelationAlertService correlationAlertService =
                new CorrelationAlertService(client, xContentRegistry);
        NotificationService notificationService =
                new NotificationService((NodeClient) client, scriptService);
        WazuhEnrichedFindingService enrichedFindingService =
                new WazuhEnrichedFindingService(
                        client,
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_ENABLED.get(environment.settings()),
                        SecurityAnalyticsSettings.INDEX_TIMEOUT.get(environment.settings()),
                        threadPool,
                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_RULE_CACHE_MAX_SIZE.get(
                                environment.settings()),
                        clusterService);
        this.enrichedFindingService = enrichedFindingService;
        DetectorLookupCache detectorLookupCache =
                new DetectorLookupCache(
                        SecurityAnalyticsSettings.CORRELATION_DETECTOR_CACHE_TTL.get(environment.settings()));
        LogTypeListCache logTypeListCache =
                new LogTypeListCache(
                        SecurityAnalyticsSettings.CORRELATION_METADATA_CACHE_TTL.get(environment.settings()));
        CorrelationRulesCache correlationRulesCache =
                new CorrelationRulesCache(
                        SecurityAnalyticsSettings.CORRELATION_METADATA_CACHE_TTL.get(environment.settings()));
        EventsWriteBlock eventsWriteBlock =
                new EventsWriteBlock(
                        environment.settings(),
                        client,
                        clusterService,
                        threadPool,
                        indexNameExpressionResolver);

        // Bring the user's rules and detectors up to date with this version's rule compiler and
        // query index analysis, without user action after an upgrade.
        clusterService.addListener(
                new RuleQueryUpgrade(
                        client, clusterService, threadPool, this.logTypeService, xContentRegistry));

        // Keep the WCS field validator in line with the events index template
        clusterService.addListener(
                event -> {
                    if (event.metadataChanged()) {
                        WCSFieldValidator.initFromMetadata(event.state().metadata());
                    }
                });

        return List.of(
                this.detectorIndices,
                this.correlationIndices,
                this.correlationRuleIndices,
                this.ruleTopicIndices,
                this.customLogTypeIndices,
                this.ruleIndices,
                this.mapperService,
                this.indexTemplateManager,
                this.builtinLogTypeLoader,
                correlationAlertService,
                notificationService,
                enrichedFindingService,
                detectorLookupCache,
                logTypeListCache,
                correlationRulesCache,
                eventsWriteBlock);
    }

    /**
     * Closes the enrichment service when the node stops. The node closes plugins, not the components
     * they create, so without this the findings the service still holds would be discarded without a
     * trace.
     */
    @Override
    public void close() throws IOException {
        if (this.enrichedFindingService != null) {
            this.enrichedFindingService.close();
        }
        super.close();
    }

    @Override
    public Collection<Class<? extends LifecycleComponent>> getGuiceServiceClasses() {
        return List.of(DetectorIndexManagementService.class, BuiltinLogTypeLoader.class);
    }

    @Override
    public List<RestHandler> getRestHandlers(
            Settings settings,
            RestController restController,
            ClusterSettings clusterSettings,
            IndexScopedSettings indexScopedSettings,
            SettingsFilter settingsFilter,
            IndexNameExpressionResolver indexNameExpressionResolver,
            Supplier<DiscoveryNodes> nodesInCluster) {
        return List.of(
                new RestAcknowledgeAlertsAction(),
                new RestUpdateIndexMappingsAction(),
                new RestCreateIndexMappingsAction(),
                new RestGetIndexMappingsAction(),
                new RestIndexDetectorAction(),
                new RestGetDetectorAction(),
                new RestSearchDetectorAction(),
                new RestDeleteDetectorAction(),
                new RestGetFindingsAction(),
                new RestGetMappingsViewAction(),
                new RestGetAlertsAction(),
                // new RestIndexRuleAction(),
                new RestSearchRuleAction(),
                // new RestDeleteRuleAction(),
                new RestValidateRulesAction(),
                new RestGetAllRuleCategoriesAction(),
                new RestSearchCorrelationAction(),
                new RestIndexCorrelationRuleAction(),
                new RestDeleteCorrelationRuleAction(),
                new RestListCorrelationAction(),
                new RestSearchCorrelationRuleAction(),
                // new RestIndexCustomLogTypeAction(),
                new RestSearchCustomLogTypeAction(),
                // new RestDeleteCustomLogTypeAction(),
                new RestGetCorrelationsAlertsAction(),
                new RestAcknowledgeCorrelationAlertsAction(),
                new RestUpdateFindingsAction(clusterSettings));
    }

    @Override
    public List<NamedXContentRegistry.Entry> getNamedXContent() {
        return List.of(
                Detector.XCONTENT_REGISTRY,
                DetectorInput.XCONTENT_REGISTRY,
                Rule.XCONTENT_REGISTRY,
                CustomLogType.XCONTENT_REGISTRY,
                ThreatIntelFeedData.XCONTENT_REGISTRY);
    }

    @Override
    public Map<String, Mapper.TypeParser> getMappers() {
        return Collections.singletonMap(
                CorrelationVectorFieldMapper.CONTENT_TYPE, new CorrelationVectorFieldMapper.TypeParser());
    }

    @Override
    public Optional<EngineFactory> getEngineFactory(IndexSettings indexSettings) {
        return Optional.empty();
    }

    @Override
    public Optional<CodecServiceFactory> getCustomCodecServiceFactory(IndexSettings indexSettings) {
        if (indexSettings.getValue(SecurityAnalyticsSettings.IS_CORRELATION_INDEX_SETTING)) {
            return Optional.of(config -> new CorrelationCodecService(config, indexSettings));
        }
        return Optional.empty();
    }

    @Override
    public List<QuerySpec<?>> getQueries() {
        return Collections.singletonList(
                new QuerySpec<>(
                        CorrelationQueryBuilder.NAME,
                        CorrelationQueryBuilder::new,
                        CorrelationQueryBuilder::fromXContent));
    }

    @Override
    public List<Setting<?>> getSettings() {
        return List.of(
                SecurityAnalyticsSettings.INDEX_TIMEOUT,
                SecurityAnalyticsSettings.FILTER_BY_BACKEND_ROLES,
                SecurityAnalyticsSettings.ALERT_HISTORY_ENABLED,
                SecurityAnalyticsSettings.ALERT_HISTORY_ROLLOVER_PERIOD,
                SecurityAnalyticsSettings.ALERT_HISTORY_INDEX_MAX_AGE,
                SecurityAnalyticsSettings.ALERT_HISTORY_MAX_DOCS,
                SecurityAnalyticsSettings.ALERT_HISTORY_RETENTION_PERIOD,
                SecurityAnalyticsSettings.FINDING_HISTORY_ENABLED,
                SecurityAnalyticsSettings.FINDING_HISTORY_MAX_DOCS,
                SecurityAnalyticsSettings.FINDING_HISTORY_INDEX_MAX_AGE,
                SecurityAnalyticsSettings.FINDING_HISTORY_ROLLOVER_PERIOD,
                SecurityAnalyticsSettings.FINDING_HISTORY_RETENTION_PERIOD,
                SecurityAnalyticsSettings.CORRELATION_HISTORY_MAX_DOCS,
                SecurityAnalyticsSettings.CORRELATION_HISTORY_INDEX_MAX_AGE,
                SecurityAnalyticsSettings.CORRELATION_HISTORY_ROLLOVER_PERIOD,
                SecurityAnalyticsSettings.CORRELATION_HISTORY_RETENTION_PERIOD,
                SecurityAnalyticsSettings.IS_CORRELATION_INDEX_SETTING,
                SecurityAnalyticsSettings.CORRELATION_TIME_WINDOW,
                SecurityAnalyticsSettings.ENABLE_AUTO_CORRELATIONS,
                SecurityAnalyticsSettings.DEFAULT_MAPPING_SCHEMA,
                SecurityAnalyticsSettings.ENABLE_WORKFLOW_USAGE,
                SecurityAnalyticsSettings.ENABLE_DETECTORS_WITH_DEDICATED_QUERY_INDICES,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_ENABLED,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_RULE_CACHE_MAX_SIZE,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_BULK_SIZE,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_IN_FLIGHT,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_FLUSH_INTERVAL,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_ENRICH_BATCH_SIZE,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_RETRIES,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_PENDING_RETRIES,
                SecurityAnalyticsSettings.ENRICHED_FINDINGS_MAX_PENDING,
                SecurityAnalyticsSettings.CORRELATION_DETECTOR_CACHE_TTL,
                SecurityAnalyticsSettings.CORRELATION_MAX_IN_FLIGHT_FINDINGS,
                SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS,
                SecurityAnalyticsSettings.CORRELATION_METADATA_CACHE_TTL,
                SecurityAnalyticsSettings.MAX_RULES_PER_DETECTOR,
                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED,
                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_HIGH_WATERMARK_PERCENT,
                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_LOW_WATERMARK_PERCENT,
                SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_BLOCK,
                SecurityAnalyticsSettings.MAX_DETECTORS,
                SecurityAnalyticsSettings.MAX_CASE_MANAGEMENT_BULK_SIZE);
    }

    @Override
    public List<ActionHandler<? extends ActionRequest, ? extends ActionResponse>> getActions() {
        return List.of(
                new ActionPlugin.ActionHandler<>(
                        WDeleteDetectorAction.INSTANCE, WTransportDeleteDetectorAction.class),
                new ActionHandler<>(WDeleteRuleAction.INSTANCE, WTransportDeleteRuleAction.class),
                new ActionHandler<>(
                        WDeleteIntegrationAction.INSTANCE, WTransportDeleteIntegrationAction.class),
                new ActionHandler<>(WIndexRuleAction.INSTANCE, WTransportIndexRuleAction.class),
                new ActionHandler<>(
                        WIndexIntegrationAction.INSTANCE, WTransportIndexIntegrationAction.class),
                new ActionHandler<>(WEvaluateRulesAction.INSTANCE, WTransportEvaluateRulesAction.class),
                new ActionHandler<>(WValidateRuleAction.INSTANCE, WTransportValidateRuleAction.class),
                new ActionHandler<>(WGetRuleAction.INSTANCE, WTransportGetRuleAction.class),
                new ActionHandler<>(
                        WRefreshDetectorsAction.INSTANCE, WTransportRefreshDetectorsAction.class),
                new ActionHandler<>(WIndexCustomRuleAction.INSTANCE, WTransportIndexCustomRuleAction.class),
                new ActionHandler<>(
                        WDeleteCustomRuleAction.INSTANCE, WTransportDeleteCustomRuleAction.class),
                new ActionHandler<>(
                        WDeleteSpaceResourcesAction.INSTANCE, WTransportDeleteSpaceResourcesAction.class),
                new ActionPlugin.ActionHandler<>(
                        AckAlertsAction.INSTANCE, TransportAcknowledgeAlertsAction.class),
                new ActionPlugin.ActionHandler<>(
                        UpdateIndexMappingsAction.INSTANCE, TransportUpdateIndexMappingsAction.class),
                new ActionPlugin.ActionHandler<>(
                        CreateIndexMappingsAction.INSTANCE, TransportCreateIndexMappingsAction.class),
                new ActionPlugin.ActionHandler<>(
                        GetIndexMappingsAction.INSTANCE, TransportGetIndexMappingsAction.class),
                new ActionPlugin.ActionHandler<>(
                        IndexDetectorAction.INSTANCE, TransportIndexDetectorAction.class),
                new ActionPlugin.ActionHandler<>(
                        DeleteDetectorAction.INSTANCE, TransportDeleteDetectorAction.class),
                new ActionPlugin.ActionHandler<>(
                        GetMappingsViewAction.INSTANCE, TransportGetMappingsViewAction.class),
                new ActionPlugin.ActionHandler<>(
                        GetDetectorAction.INSTANCE, TransportGetDetectorAction.class),
                new ActionPlugin.ActionHandler<>(
                        SearchDetectorAction.INSTANCE, TransportSearchDetectorAction.class),
                new ActionPlugin.ActionHandler<>(
                        GetFindingsAction.INSTANCE, TransportGetFindingsAction.class),
                new ActionPlugin.ActionHandler<>(GetAlertsAction.INSTANCE, TransportGetAlertsAction.class),
                new ActionPlugin.ActionHandler<>(IndexRuleAction.INSTANCE, TransportIndexRuleAction.class),
                new ActionPlugin.ActionHandler<>(
                        SearchRuleAction.INSTANCE, TransportSearchRuleAction.class),
                new ActionPlugin.ActionHandler<>(
                        DeleteRuleAction.INSTANCE, TransportDeleteRuleAction.class),
                new ActionPlugin.ActionHandler<>(
                        ValidateRulesAction.INSTANCE, TransportValidateRulesAction.class),
                new ActionPlugin.ActionHandler<>(
                        GetAllRuleCategoriesAction.INSTANCE, TransportGetAllRuleCategoriesAction.class),
                new ActionPlugin.ActionHandler<>(
                        CorrelatedFindingAction.INSTANCE, TransportSearchCorrelationAction.class),
                new ActionPlugin.ActionHandler<>(
                        IndexCorrelationRuleAction.INSTANCE, TransportIndexCorrelationRuleAction.class),
                new ActionPlugin.ActionHandler<>(
                        DeleteCorrelationRuleAction.INSTANCE, TransportDeleteCorrelationRuleAction.class),
                new ActionPlugin.ActionHandler<>(
                        AlertingActions.SUBSCRIBE_FINDINGS_ACTION_TYPE, TransportCorrelateFindingAction.class),
                new ActionHandler<>(
                        EventsBackpressureStatusAction.INSTANCE, TransportEventsBackpressureStatusAction.class),
                new ActionPlugin.ActionHandler<>(
                        ListCorrelationsAction.INSTANCE, TransportListCorrelationAction.class),
                new ActionPlugin.ActionHandler<>(
                        SearchCorrelationRuleAction.INSTANCE, TransportSearchCorrelationRuleAction.class),
                new ActionHandler<>(
                        IndexCustomLogTypeAction.INSTANCE, TransportIndexCustomLogTypeAction.class),
                new ActionHandler<>(
                        SearchCustomLogTypeAction.INSTANCE, TransportSearchCustomLogTypeAction.class),
                new ActionHandler<>(
                        DeleteCustomLogTypeAction.INSTANCE, TransportDeleteCustomLogTypeAction.class),
                new ActionPlugin.ActionHandler<>(
                        GetCorrelationAlertsAction.INSTANCE, TransportGetCorrelationAlertsAction.class),
                new ActionPlugin.ActionHandler<>(
                        AckCorrelationAlertsAction.INSTANCE, TransportAckCorrelationAlertsAction.class),
                new ActionPlugin.ActionHandler<>(
                        WIndexDetectorAction.INSTANCE, WTransportIndexDetectorAction.class),
                new ActionPlugin.ActionHandler<>(
                        WSetDetectorEnabledAction.INSTANCE, WTransportSetDetectorEnabledAction.class),
                new ActionPlugin.ActionHandler<>(
                        WAddRuleToDetectorsAction.INSTANCE, WTransportAddRuleToDetectorsAction.class));
    }

    @Override
    public void onNodeStarted(DiscoveryNode localNode) {
        // Trigger initialization of log types, once the cluster can actually serve it.
        this.initializeLogTypesWhenClusterIsReady();
    }

    /**
     * onNodeStarted fires as soon as the local node is up, which on a multi-node cluster can be well
     * before a cluster-manager has been elected and before the cluster state has been recovered. The
     * LogType config index cannot be created in that window: the request would sit on the
     * cluster-manager node action queue until its timeout expired and then fail with
     * ClusterManagerNotDiscoveredException, and nothing would retry it. So wait for a cluster state
     * that can accept the work, then initialize.
     */
    private void initializeLogTypesWhenClusterIsReady() {
        if (isClusterReadyForLogTypeInit(this.clusterService.state())) {
            this.initializeLogTypes();
            return;
        }

        log.info("Waiting for a cluster-manager and a recovered cluster state to initialize log types");
        // A null timeout means wait indefinitely: if this node never joins a cluster there is nothing
        // useful to do, and failing on a timer would only add noise to the log.
        ClusterStateObserver observer =
                new ClusterStateObserver(
                        this.clusterService, null, log, this.threadPool.getThreadContext());
        // waitForNextChange only fires immediately when the sampled state differs from the one observed
        // at construction, which is why the current state is checked above before getting here.
        observer.waitForNextChange(
                new ClusterStateObserver.Listener() {
                    @Override
                    public void onNewClusterState(ClusterState state) {
                        SecurityAnalyticsPlugin.this.initializeLogTypes();
                    }

                    @Override
                    public void onClusterServiceClose() {
                        log.debug("Node is shutting down, skipping LogType config index initialization");
                    }

                    @Override
                    public void onTimeout(TimeValue timeout) {
                        // Unreachable: the observer was created without a timeout.
                        log.warn("Timed out waiting for the cluster to become ready to initialize log types");
                    }
                },
                SecurityAnalyticsPlugin::isClusterReadyForLogTypeInit);
    }

    /**
     * True when the cluster state can accept the index creation that log type initialization
     * performs: a cluster-manager is known and the state has been recovered far enough to allow
     * metadata writes.
     */
    private static boolean isClusterReadyForLogTypeInit(ClusterState state) {
        return state.nodes().getClusterManagerNode() != null
                && !state.blocks().hasGlobalBlockWithLevel(ClusterBlockLevel.METADATA_WRITE);
    }

    private void initializeLogTypes() {
        this.logTypeService.ensureConfigIndexIsInitialized(
                new ActionListener<>() {
                    @Override
                    public void onResponse(Void unused) {
                        log.info("LogType config index successfully created and builtin log types loaded");
                    }

                    @Override
                    public void onFailure(Exception e) {
                        log.warn("Failed to initialize LogType config index and builtin log types", e);
                    }
                });
    }
}
