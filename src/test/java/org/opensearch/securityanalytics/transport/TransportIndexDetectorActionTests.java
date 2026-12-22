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

import org.apache.commons.lang3.tuple.Pair;
import org.apache.lucene.search.TotalHits;
import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.Version;
import org.opensearch.action.admin.cluster.health.ClusterHealthRequest;
import org.opensearch.action.admin.cluster.health.ClusterHealthResponse;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.admin.indices.delete.DeleteIndexRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.index.IndexResponse;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.ActiveShardCount;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.action.support.clustermanager.AcknowledgedResponse;
import org.opensearch.action.support.replication.ClusterStateCreationUtils;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.health.ClusterHealthStatus;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.IndexNameExpressionResolver;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.routing.ShardRoutingState;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Setting;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.OpenSearchExecutors;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.commons.alerting.action.IndexMonitorResponse;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.IndexNotFoundException;
import org.opensearch.rest.RestRequest;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.action.IndexDetectorRequest;
import org.opensearch.securityanalytics.action.IndexDetectorResponse;
import org.opensearch.securityanalytics.config.monitors.DetectorMonitorConfig;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.mapper.MapperService;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.model.DetectorRule;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.model.RuleMetadata;
import org.opensearch.securityanalytics.model.Value;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.securityanalytics.util.DetectorIndices;
import org.opensearch.securityanalytics.util.ExceptionChecker;
import org.opensearch.securityanalytics.util.RuleIndices;
import org.opensearch.securityanalytics.util.RuleTopicIndices;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.RemoteTransportException;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.ClusterAdminClient;
import org.opensearch.transport.client.IndicesAdminClient;
import org.junit.Assert;

import java.io.IOException;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import static org.opensearch.securityanalytics.TestHelpers.randomDetectorWithInputs;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

public class TransportIndexDetectorActionTests extends OpenSearchTestCase {

    private static class CapturingListener implements ActionListener<IndexDetectorResponse> {
        private Exception failure;

        @Override
        public void onResponse(IndexDetectorResponse indexDetectorResponse) {
            // no-op
        }

        @Override
        public void onFailure(Exception e) {
            this.failure = e;
        }
    }

    private TransportIndexDetectorAction createAction(Client client) {
        return this.createAction(mock(DetectorIndices.class), mock(LogTypeService.class), client);
    }

    private TransportIndexDetectorAction createAction(
            DetectorIndices detectorIndices, LogTypeService logTypeService, Client client) {
        // This node has not applied the detectors index yet, so a read of it waits for a shard.
        return this.createAction(detectorIndices, logTypeService, client, ClusterState.EMPTY_STATE);
    }

    private TransportIndexDetectorAction createAction(
            DetectorIndices detectorIndices,
            LogTypeService logTypeService,
            Client client,
            ClusterState clusterState) {
        return this.createAction(detectorIndices, logTypeService, client, clusterState, Settings.EMPTY);
    }

    private TransportIndexDetectorAction createAction(
            RuleTopicIndices ruleTopicIndices, RuleIndices ruleIndices, Client client) {
        return this.createAction(
                mock(DetectorIndices.class),
                mock(LogTypeService.class),
                ruleTopicIndices,
                ruleIndices,
                client,
                ClusterState.EMPTY_STATE,
                Settings.EMPTY);
    }

    private TransportIndexDetectorAction createAction(
            DetectorIndices detectorIndices,
            LogTypeService logTypeService,
            Client client,
            ClusterState clusterState,
            Settings nodeSettings) {
        return this.createAction(
                detectorIndices,
                logTypeService,
                mock(RuleTopicIndices.class),
                mock(RuleIndices.class),
                client,
                clusterState,
                nodeSettings);
    }

    private TransportIndexDetectorAction createAction(
            DetectorIndices detectorIndices,
            LogTypeService logTypeService,
            RuleTopicIndices ruleTopicIndices,
            RuleIndices ruleIndices,
            Client client,
            ClusterState clusterState,
            Settings nodeSettings) {
        TransportService transportService = mock(TransportService.class);
        ClusterService clusterService = mock(ClusterService.class);
        ThreadPool threadPool = mock(ThreadPool.class);

        // AsyncIndexDetectorsAction.start() stashes the thread context, and finishHim() hands the
        // outcome to the generic pool; run it inline so the listener is settled before the test
        // asserts on it.
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        when(threadPool.executor(any(String.class)))
                .thenReturn(OpenSearchExecutors.newDirectExecutorService());

        Set<Setting<?>> settings =
                new HashSet<>(
                        Arrays.asList(
                                SecurityAnalyticsSettings.FILTER_BY_BACKEND_ROLES,
                                SecurityAnalyticsSettings.ENABLE_WORKFLOW_USAGE,
                                SecurityAnalyticsSettings.ENABLE_DETECTORS_WITH_DEDICATED_QUERY_INDICES,
                                SecurityAnalyticsSettings.MAX_DETECTORS,
                                SecurityAnalyticsSettings.MAX_RULES_PER_DETECTOR));
        when(clusterService.getClusterSettings())
                .thenReturn(new ClusterSettings(Settings.EMPTY, settings));
        when(clusterService.state()).thenReturn(clusterState);
        when(detectorIndices.getThreadPool()).thenReturn(threadPool);

        return new TransportIndexDetectorAction(
                transportService,
                client,
                new ActionFilters(Collections.emptySet()),
                mock(NamedXContentRegistry.class),
                detectorIndices,
                ruleTopicIndices,
                ruleIndices,
                mock(MapperService.class),
                clusterService,
                nodeSettings,
                mock(NamedWriteableRegistry.class),
                logTypeService,
                mock(IndexNameExpressionResolver.class),
                mock(ExceptionChecker.class));
    }

    private static IndexDetectorRequest requestWithIndices(String... indices) {
        DetectorInput input =
                new DetectorInput(
                        "test", List.of(indices), Collections.emptyList(), Collections.emptyList());
        Detector detector = randomDetectorWithInputs(List.of(input));
        return new IndexDetectorRequest(
                "", WriteRequest.RefreshPolicy.IMMEDIATE, RestRequest.Method.POST, detector);
    }

    /**
     * Stubs the cluster health call behind {@code client.admin().cluster()} and hands back the
     * ClusterAdminClient so a test can assert on the request that was issued.
     */
    @SuppressWarnings("unchecked")
    private static ClusterAdminClient stubClusterHealth(Client client, Exception failure) {
        AdminClient adminClient = mock(AdminClient.class);
        ClusterAdminClient clusterAdminClient = mock(ClusterAdminClient.class);
        when(client.admin()).thenReturn(adminClient);
        when(adminClient.cluster()).thenReturn(clusterAdminClient);

        ClusterHealthResponse healthResponse = mock(ClusterHealthResponse.class);
        when(healthResponse.getStatus()).thenReturn(ClusterHealthStatus.GREEN);
        doAnswer(
                        invocation -> {
                            ActionListener<ClusterHealthResponse> healthListener = invocation.getArgument(1);
                            if (failure == null) {
                                healthListener.onResponse(healthResponse);
                            } else {
                                healthListener.onFailure(failure);
                            }
                            return null;
                        })
                .when(clusterAdminClient)
                .health(any(ClusterHealthRequest.class), any(ActionListener.class));
        return clusterAdminClient;
    }

    /**
     * Wires a detector config index that is always reported missing and always loses the create race.
     */
    @SuppressWarnings("unchecked")
    private static DetectorIndices detectorIndicesLosingCreateRace() throws Exception {
        DetectorIndices detectorIndices = mock(DetectorIndices.class);
        when(detectorIndices.detectorIndexExists()).thenReturn(false);
        // Shaped like the real thing: the cluster manager's ResourceAlreadyExistsException reaches
        // the requesting node wrapped in a RemoteTransportException.
        doAnswer(
                        invocation -> {
                            invocation
                                    .<ActionListener<CreateIndexResponse>>getArgument(0)
                                    .onFailure(
                                            new RemoteTransportException(
                                                    "[node-1][127.0.0.1:9300][indices:admin/create]",
                                                    new ResourceAlreadyExistsException(Detector.DETECTORS_INDEX)));
                            return null;
                        })
                .when(detectorIndices)
                .initDetectorIndex(any(ActionListener.class));
        return detectorIndices;
    }

    /** A LogTypeService that reports every log type as known. */
    @SuppressWarnings("unchecked")
    private static LogTypeService logTypeServiceAcceptingEveryType() {
        LogTypeService logTypeService = mock(LogTypeService.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Boolean>>getArgument(1).onResponse(true);
                            return null;
                        })
                .when(logTypeService)
                .doesLogTypeExist(any(String.class), any(ActionListener.class));
        return logTypeService;
    }

    /** A client whose source-existence search always succeeds. */
    @SuppressWarnings("unchecked")
    private static Client clientWithSuccessfulSourceCheck() {
        Client client = mock(Client.class);
        SearchResponse searchResponse = mock(SearchResponse.class);
        when(searchResponse.getTook()).thenReturn(TimeValue.timeValueMillis(1));
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(searchResponse);
                            return null;
                        })
                .when(client)
                .search(any(SearchRequest.class), any(ActionListener.class));
        return client;
    }

    private static void invokeCheckIndicesAndExecute(
            TransportIndexDetectorAction action,
            IndexDetectorRequest request,
            ActionListener<IndexDetectorResponse> listener)
            throws Exception {
        Method method =
                TransportIndexDetectorAction.class.getDeclaredMethod(
                        "checkIndicesAndExecute",
                        org.opensearch.tasks.Task.class,
                        IndexDetectorRequest.class,
                        ActionListener.class,
                        org.opensearch.commons.authuser.User.class);
        method.setAccessible(true);
        method.invoke(action, null, request, listener, null);
    }

    public void testValidateRuleCount_withinLimit_returnsNull() {
        List<DetectorRule> rules = List.of(new DetectorRule("rule-1"), new DetectorRule("rule-2"));
        DetectorInput input =
                new DetectorInput("test", List.of("index-1"), Collections.emptyList(), rules);
        Detector detector = randomDetectorWithInputs(List.of(input));

        assertNull(
                TransportIndexDetectorAction.validateRuleCount(
                        detector, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR));
    }

    public void testValidateRuleCount_atLimit_returnsNull() {
        List<DetectorRule> rules =
                IntStream.rangeClosed(1, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR)
                        .mapToObj(i -> new DetectorRule("rule-" + i))
                        .collect(Collectors.toList());
        DetectorInput input =
                new DetectorInput("test", List.of("index-1"), Collections.emptyList(), rules);
        Detector detector = randomDetectorWithInputs(List.of(input));

        assertNull(
                TransportIndexDetectorAction.validateRuleCount(
                        detector, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR));
    }

    public void testValidateRuleCount_exceedsLimit_returnsError() {
        int overLimit = SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR + 1;
        List<DetectorRule> rules =
                IntStream.rangeClosed(1, overLimit)
                        .mapToObj(i -> new DetectorRule("rule-" + i))
                        .collect(Collectors.toList());
        DetectorInput input =
                new DetectorInput("test", List.of("index-1"), Collections.emptyList(), rules);
        Detector detector = randomDetectorWithInputs(List.of(input));

        String error =
                TransportIndexDetectorAction.validateRuleCount(
                        detector, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR);
        assertNotNull(error);
        assertTrue(
                error.contains(
                        "more than " + SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR + " rules"));
        assertTrue(error.contains(String.valueOf(overLimit)));
    }

    public void testValidateRuleCount_customRulesExceedsLimit_returnsError() {
        List<DetectorRule> customRules =
                IntStream.rangeClosed(1, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR + 1)
                        .mapToObj(i -> new DetectorRule("custom-rule-" + i))
                        .collect(Collectors.toList());
        DetectorInput input =
                new DetectorInput("test", List.of("index-1"), customRules, Collections.emptyList());
        Detector detector = randomDetectorWithInputs(List.of(input));

        String error =
                TransportIndexDetectorAction.validateRuleCount(
                        detector, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR);
        assertNotNull(error);
        assertTrue(
                error.contains(
                        "more than " + SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR + " rules"));
    }

    public void testValidateRuleCount_countsBothLists() {
        int limit = SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR;
        List<DetectorRule> prePackaged =
                IntStream.rangeClosed(1, limit)
                        .mapToObj(i -> new DetectorRule("std-rule-" + i))
                        .collect(Collectors.toList());
        DetectorInput atLimit =
                new DetectorInput(
                        "test",
                        List.of("index-1"),
                        List.of(new DetectorRule("custom-rule-1")),
                        prePackaged.subList(0, limit - 1));
        DetectorInput overLimit =
                new DetectorInput(
                        "test", List.of("index-1"), List.of(new DetectorRule("custom-rule-1")), prePackaged);

        assertNull(
                TransportIndexDetectorAction.validateRuleCount(
                        randomDetectorWithInputs(List.of(atLimit)), limit));
        String error =
                TransportIndexDetectorAction.validateRuleCount(
                        randomDetectorWithInputs(List.of(overLimit)), limit);
        assertNotNull(error);
        assertTrue(error, error.contains("but found " + (limit + 1)));
    }

    /** A detector over the limit, from {@code source}, sent by an internal caller or not. */
    private static IndexDetectorRequest overLimitRequest(String source, boolean internalCaller) {
        List<DetectorRule> rules =
                IntStream.rangeClosed(1, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR + 1)
                        .mapToObj(i -> new DetectorRule("rule-" + i))
                        .collect(Collectors.toList());
        DetectorInput input =
                new DetectorInput(
                        "test", List.of("wazuh-events-v5-system-activity"), Collections.emptyList(), rules);
        Detector detector = randomDetectorWithInputs(List.of(input));
        detector.setSource(source);
        return new IndexDetectorRequest(
                "", WriteRequest.RefreshPolicy.IMMEDIATE, RestRequest.Method.PUT, detector, internalCaller);
    }

    public void testValidateRuleCount_standardDetectorFromContentManager_isNotLimited() {
        assertNull(
                TransportIndexDetectorAction.validateRuleCount(
                        overLimitRequest(Detector.STANDARD_SOURCE, true),
                        SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR));
    }

    public void testValidateRuleCount_standardDetectorToggledByUser_isNotLimited() {
        // A user enabling or disabling a standard detector stores the existing standard detector.
        assertNull(
                TransportIndexDetectorAction.validateRuleCount(
                        overLimitRequest(Detector.STANDARD_SOURCE, false),
                        SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR));
    }

    public void testValidateRuleCount_userDetector_isLimited() {
        assertNotNull(
                TransportIndexDetectorAction.validateRuleCount(
                        overLimitRequest(Detector.DEFAULT_SOURCE, false),
                        SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR));
    }

    public void testValidateRuleCount_customDetectorFromInternalCaller_isLimited() {
        assertNotNull(
                TransportIndexDetectorAction.validateRuleCount(
                        overLimitRequest(Detector.DEFAULT_SOURCE, true),
                        SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR));
    }

    public void testCheckIndicesAndExecute_userDetectorOverTheLimit_isRejected() throws Exception {
        Client client = mock(Client.class);
        CapturingListener listener = new CapturingListener();

        invokeCheckIndicesAndExecute(
                createAction(client), overLimitRequest(Detector.DEFAULT_SOURCE, false), listener);

        assertNotNull(listener.failure);
        String message = listener.failure.getMessage();
        assertTrue(
                message,
                message.contains(
                        "Detector cannot have more than "
                                + SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR
                                + " rules"));
        verify(client, never()).search(any(SearchRequest.class), any(ActionListener.class));
    }

    @SuppressWarnings("unchecked")
    public void testCheckIndicesAndExecute_standardDetectorOverTheLimit_goesOn() throws Exception {
        Client client = mock(Client.class);
        CapturingListener listener = new CapturingListener();

        invokeCheckIndicesAndExecute(
                createAction(client), overLimitRequest(Detector.STANDARD_SOURCE, true), listener);

        if (listener.failure != null) {
            assertFalse(
                    listener.failure.getMessage(),
                    String.valueOf(listener.failure.getMessage()).contains("Detector cannot have more than"));
        }
        verify(client).search(any(SearchRequest.class), any(ActionListener.class));
    }

    /** A detector with no rules and the given monitors. */
    private static Detector detectorWithoutRules(boolean enabled, List<String> monitorIds) {
        DetectorInput input =
                new DetectorInput(
                        "test",
                        List.of("wazuh-events-v5-applications"),
                        Collections.emptyList(),
                        Collections.emptyList());
        Detector detector = randomDetectorWithInputs(List.of(input));
        detector.setEnabled(enabled);
        detector.setMonitorIds(monitorIds);
        return detector;
    }

    public void testMayStoreWithoutMonitors_storedWithoutMonitors_isAllowedRunningOrStopped() {
        assertTrue(
                TransportIndexDetectorAction.mayStoreWithoutMonitors(
                        detectorWithoutRules(true, List.of())));
        assertTrue(
                TransportIndexDetectorAction.mayStoreWithoutMonitors(
                        detectorWithoutRules(false, List.of())));
    }

    public void testMayStoreWithoutMonitors_storedWithMonitors_isRefused() {
        assertFalse(
                TransportIndexDetectorAction.mayStoreWithoutMonitors(
                        detectorWithoutRules(false, List.of("monitor-1"))));
    }

    /** A POST, or a PUT on an id that no detector uses. */
    public void testMayStoreWithoutMonitors_noStoredDetector_isRefused() {
        assertFalse(TransportIndexDetectorAction.mayStoreWithoutMonitors(null));
    }

    /** With no workflow to revert, a failed write must still answer the request. */
    @SuppressWarnings("unchecked")
    public void testIndexDetector_writeFailsWithoutWorkflow_answersTheRequest() throws Exception {
        Client client = mock(Client.class);
        OpenSearchStatusException writeFailure =
                new OpenSearchStatusException("index is blocked", RestStatus.FORBIDDEN);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<IndexResponse>>getArgument(1).onFailure(writeFailure);
                            return null;
                        })
                .when(client)
                .index(any(IndexRequest.class), any(ActionListener.class));
        Detector detector = detectorWithoutRules(false, List.of());
        detector.setWorkflowIds(List.of());
        CapturingListener listener = new CapturingListener();

        createAction(client)
                .new AsyncIndexDetectorsAction(
                        null,
                        mock(Task.class),
                        new IndexDetectorRequest(
                                "detector-1",
                                WriteRequest.RefreshPolicy.IMMEDIATE,
                                RestRequest.Method.PUT,
                                detector),
                        listener)
                .indexDetector();

        assertNotNull("the request was never answered", listener.failure);
        assertTrue(
                String.valueOf(listener.failure.getMessage()),
                String.valueOf(listener.failure.getMessage()).contains("index is blocked"));
    }

    public void testValidateRuleCount_emptyRules_returnsNull() {
        DetectorInput input =
                new DetectorInput(
                        "test", List.of("index-1"), Collections.emptyList(), Collections.emptyList());
        Detector detector = randomDetectorWithInputs(List.of(input));

        assertNull(
                TransportIndexDetectorAction.validateRuleCount(
                        detector, SecurityAnalyticsSettings.DEFAULT_MAX_RULES_PER_DETECTOR));
    }

    public void testValidateSingleRuleSpace_onlyPrePackaged_returnsNull() {
        List<DetectorRule> prePackaged =
                List.of(new DetectorRule("rule-1"), new DetectorRule("rule-2"));
        DetectorInput input =
                new DetectorInput("test", List.of("index-1"), Collections.emptyList(), prePackaged);
        Detector detector = randomDetectorWithInputs(List.of(input));

        assertNull(TransportIndexDetectorAction.validateSingleRuleSpace(detector));
    }

    public void testValidateSingleRuleSpace_onlyCustom_returnsNull() {
        List<DetectorRule> custom = List.of(new DetectorRule("rule-1"), new DetectorRule("rule-2"));
        DetectorInput input =
                new DetectorInput("test", List.of("index-1"), custom, Collections.emptyList());
        Detector detector = randomDetectorWithInputs(List.of(input));

        assertNull(TransportIndexDetectorAction.validateSingleRuleSpace(detector));
    }

    /** A detector from {@code source} holding one pre-packaged and one custom rule. */
    private static Detector mixedDetector(String source) {
        List<DetectorRule> prePackaged = List.of(new DetectorRule("std-rule-1"));
        List<DetectorRule> custom = List.of(new DetectorRule("custom-rule-1"));
        DetectorInput input = new DetectorInput("test", List.of("index-1"), custom, prePackaged);
        Detector detector = randomDetectorWithInputs(List.of(input));
        detector.setSource(source);
        return detector;
    }

    public void testValidateSingleRuleSpace_standardDetectorWithBothTypes_returnsError() {
        String error =
                TransportIndexDetectorAction.validateSingleRuleSpace(
                        mixedDetector(Detector.STANDARD_SOURCE));
        assertNotNull(error);
        assertTrue(error.contains("both prepackaged and custom rules"));
    }

    public void testValidateSingleRuleSpace_userDetectorWithBothTypes_returnsNull() {
        assertNull(
                TransportIndexDetectorAction.validateSingleRuleSpace(
                        mixedDetector(Detector.DEFAULT_SOURCE)));
    }

    public void testValidateSingleRuleSpace_emptyRules_returnsNull() {
        DetectorInput input =
                new DetectorInput(
                        "test", List.of("index-1"), Collections.emptyList(), Collections.emptyList());
        Detector detector = randomDetectorWithInputs(List.of(input));

        assertNull(TransportIndexDetectorAction.validateSingleRuleSpace(detector));
    }

    public void testValidateSingleRuleSpace_nullRuleLists_returnsNull() {
        DetectorInput input = new DetectorInput("test", List.of("index-1"), null, null);
        Detector detector = randomDetectorWithInputs(List.of(input));

        assertNull(TransportIndexDetectorAction.validateSingleRuleSpace(detector));
    }

    public void testIsRuleEnabled_disabledJson_returnsFalse() {
        String raw = "{\"title\":\"r\",\"enabled\":false,\"detection\":{\"condition\":\"selection\"}}";
        assertFalse(TransportIndexDetectorAction.isRuleEnabled(raw));
    }

    public void testIsRuleEnabled_enabledJson_returnsTrue() {
        String raw = "{\"title\":\"r\",\"enabled\":true,\"detection\":{\"condition\":\"selection\"}}";
        assertTrue(TransportIndexDetectorAction.isRuleEnabled(raw));
    }

    public void testIsRuleEnabled_missingField_returnsTrue() {
        String raw = "{\"title\":\"r\",\"detection\":{\"condition\":\"selection\"}}";
        assertTrue(TransportIndexDetectorAction.isRuleEnabled(raw));
    }

    public void testIsRuleEnabled_blankOrNull_returnsTrue() {
        assertTrue(TransportIndexDetectorAction.isRuleEnabled(null));
        assertTrue(TransportIndexDetectorAction.isRuleEnabled(""));
        assertTrue(TransportIndexDetectorAction.isRuleEnabled("   "));
    }

    public void testIsRuleEnabled_nonJsonYamlBlob_returnsTrue() {
        // Pre-packaged rules loaded from disk are Sigma YAML, not JSON, and carry no enabled field.
        String yaml = "title: r\ndetection:\n  condition: selection\n";
        assertTrue(TransportIndexDetectorAction.isRuleEnabled(yaml));
    }

    public void testIsRuleEnabled_stringBoolean_returnsFalse() {
        String raw = "{\"title\":\"r\",\"enabled\":\"false\"}";
        assertFalse(TransportIndexDetectorAction.isRuleEnabled(raw));
    }

    private static Rule ruleWithBlob(String id, String blob) {
        return new Rule(
                id,
                1L,
                "cat",
                "logsource",
                Collections.<Value>emptyList(),
                Collections.<Value>emptyList(),
                "low",
                Collections.<Value>emptyList(),
                "stable",
                Instant.now(),
                Collections.<Value>emptyList(),
                Collections.<Value>emptyList(),
                blob,
                Collections.<Value>emptyList(),
                Collections.emptyMap(),
                Collections.emptyMap(),
                RuleMetadata.empty());
    }

    /** A stored rule of integration {@code category} in {@code space}. */
    private static Rule ruleFrom(String id, String category, String space) {
        Rule rule =
                new Rule(
                        id,
                        1L,
                        category,
                        "logsource",
                        Collections.<Value>emptyList(),
                        Collections.<Value>emptyList(),
                        "low",
                        Collections.<Value>emptyList(),
                        "stable",
                        Instant.now(),
                        Collections.<Value>emptyList(),
                        Collections.<Value>emptyList(),
                        "{}",
                        Collections.<Value>emptyList(),
                        Collections.emptyMap(),
                        Collections.emptyMap(),
                        RuleMetadata.empty());
        rule.setSpace(space);
        return rule;
    }

    public void testWithRuleOrigins_recordsIntegrationAndSpaceOfEachFoundRule() {
        Rule standard = ruleFrom("std-1", "windows", "standard");
        Rule custom = ruleFrom("sap-id-1", "windows-custom", "custom");

        List<DetectorRule> prePackaged =
                TransportIndexDetectorAction.withRuleOrigins(
                        List.of(new DetectorRule("std-1")), Map.of("std-1", standard), "standard");
        List<DetectorRule> customRules =
                TransportIndexDetectorAction.withRuleOrigins(
                        List.of(new DetectorRule("cm-id-1")), Map.of("cm-id-1", custom), "custom");

        assertEquals("windows", prePackaged.get(0).getIntegration());
        assertEquals("standard", prePackaged.get(0).getSpace());
        assertEquals("cm-id-1", customRules.get(0).getId());
        assertEquals("windows-custom", customRules.get(0).getIntegration());
        assertEquals("custom", customRules.get(0).getSpace());
    }

    public void testWithRuleOrigins_ruleWithoutSpace_getsTheListDefault() {
        Rule standard = ruleFrom("std-1", "windows", null);

        List<DetectorRule> out =
                TransportIndexDetectorAction.withRuleOrigins(
                        List.of(new DetectorRule("std-1")), Map.of("std-1", standard), "standard");

        assertEquals("standard", out.get(0).getSpace());
    }

    public void testWithRuleOrigins_ruleNotFound_dropsTheOriginTheClientSent() {
        List<DetectorRule> out =
                TransportIndexDetectorAction.withRuleOrigins(
                        List.of(
                                new DetectorRule("missing", "forged", "standard"),
                                new DetectorRule("std-1", "forged", "custom")),
                        Map.of("std-1", ruleFrom("std-1", "windows", "standard")),
                        "standard");

        assertEquals(
                List.of("missing", "std-1"),
                out.stream().map(DetectorRule::getId).collect(Collectors.toList()));
        assertNull(out.get(0).getIntegration());
        assertNull(out.get(0).getSpace());
        assertEquals("windows", out.get(1).getIntegration());
        assertEquals("standard", out.get(1).getSpace());
    }

    public void testFilterEnabledRules_dropsDisabled_keepsEnabledAndUnmarked() {
        List<Pair<String, Rule>> in =
                List.of(
                        Pair.of("a", ruleWithBlob("a", "{\"enabled\":true}")),
                        Pair.of("b", ruleWithBlob("b", "{\"enabled\":false}")),
                        Pair.of("c", ruleWithBlob("c", "{\"title\":\"no-enabled-field\"}")));

        List<Pair<String, Rule>> out = TransportIndexDetectorAction.filterEnabledRules(in);

        List<String> ids = out.stream().map(Pair::getKey).collect(Collectors.toList());
        assertEquals(List.of("a", "c"), ids);
    }

    public void testFilterEnabledRules_allEnabled_returnsAll() {
        List<Pair<String, Rule>> in =
                List.of(
                        Pair.of("a", ruleWithBlob("a", "{\"enabled\":true}")),
                        Pair.of("b", ruleWithBlob("b", "{\"title\":\"x\"}")));

        assertEquals(2, TransportIndexDetectorAction.filterEnabledRules(in).size());
    }

    public void testFilterEnabledRules_empty_returnsEmpty() {
        assertTrue(TransportIndexDetectorAction.filterEnabledRules(Collections.emptyList()).isEmpty());
    }

    public void testCheckIndicesAndExecute_rejectsNonWazuhEventsV5DataSources() throws Exception {
        Client client = mock(Client.class);
        TransportIndexDetectorAction action = createAction(client);
        CapturingListener listener = new CapturingListener();

        invokeCheckIndicesAndExecute(
                action, requestWithIndices("wazuh-events-v5-ok", "other-index"), listener);

        assertNotNull(listener.failure);
        assertTrue(listener.failure instanceof OpenSearchStatusException);
        OpenSearchStatusException ex = (OpenSearchStatusException) listener.failure;
        assertEquals(RestStatus.BAD_REQUEST, ex.status());
        assertTrue(
                ex.getMessage()
                        .contains("Threat detectors can only be created for `wazuh-events-v5` data sources."));
        verify(client, never()).search(any(SearchRequest.class), any(ActionListener.class));
    }

    @SuppressWarnings("unchecked")
    public void testCheckIndicesAndExecute_validPrefixPerformsSourceExistenceCheck()
            throws Exception {
        Client client = mock(Client.class);
        doAnswer(
                        invocation -> {
                            ActionListener<SearchResponse> listener = invocation.getArgument(1);
                            listener.onFailure(new IndexNotFoundException("wazuh-events-v5-missing"));
                            return null;
                        })
                .when(client)
                .search(any(SearchRequest.class), any(ActionListener.class));

        TransportIndexDetectorAction action = createAction(client);
        CapturingListener listener = new CapturingListener();

        invokeCheckIndicesAndExecute(action, requestWithIndices("wazuh-events-v5-missing"), listener);

        verify(client).search(any(SearchRequest.class), any(ActionListener.class));
        assertNotNull(listener.failure);
        assertTrue(listener.failure instanceof OpenSearchException);
        OpenSearchException ex = (OpenSearchException) listener.failure;
        assertEquals(RestStatus.NOT_FOUND, ex.status());
        assertTrue(ex.getMessage().contains("Indices not found wazuh-events-v5-missing"));
    }

    /**
     * detectorIndexExists() reads the local cluster state, so a batch of detector creates issued
     * together can all decide the config index is missing and all try to create it. Every loser of
     * that race used to be failed outright with the ResourceAlreadyExistsException, which silently
     * cost the deployment a detector even though the index it was waiting for is right there. The
     * request must carry on indexing instead.
     */
    @SuppressWarnings("unchecked")
    public void testStart_detectorsConfigIndexCreatedConcurrently_stillIndexesTheDetector()
            throws Exception {
        Client client = clientWithSuccessfulSourceCheck();
        ClusterAdminClient clusterAdminClient = stubClusterHealth(client, null);

        TransportIndexDetectorAction action =
                createAction(detectorIndicesLosingCreateRace(), logTypeServiceAcceptingEveryType(), client);
        IndexDetectorRequest request = requestWithIndices("wazuh-events-v5-test");
        CapturingListener listener = new CapturingListener();

        invokeCheckIndicesAndExecute(action, request, listener);

        // createDetector() stamps the monitor indices onto the detector before it does anything else,
        // so seeing them is proof the request got past the create-index race rather than being
        // failed on it.
        String ruleTopic = request.getDetector().getDetectorType();
        assertEquals(
                DetectorMonitorConfig.getAlertsIndex(ruleTopic), request.getDetector().getAlertsIndex());
        assertEquals(
                DetectorMonitorConfig.getFindingsIndex(ruleTopic),
                request.getDetector().getFindingsIndex());
        assertNull("the create-index race must not surface as a detector failure", listener.failure);

        // Losing the race only tells us the index exists at the cluster manager. This node's cluster
        // state does not show an active primary for it yet, so the request has to wait for an active
        // shard before it reads the index, or it dies on "no shard available".
        ArgumentCaptor<ClusterHealthRequest> healthRequest =
                ArgumentCaptor.forClass(ClusterHealthRequest.class);
        verify(clusterAdminClient).health(healthRequest.capture(), any(ActionListener.class));
        assertArrayEquals(new String[] {Detector.DETECTORS_INDEX}, healthRequest.getValue().indices());
        assertEquals(ActiveShardCount.ONE, healthRequest.getValue().waitForActiveShards());
    }

    /**
     * The shard wait is not allowed to swallow its own failure: if no shard ever becomes active the
     * request must fail rather than fall through to a read that cannot succeed.
     */
    @SuppressWarnings("unchecked")
    public void testStart_shardWaitFails_failsTheRequest() throws Exception {
        Client client = clientWithSuccessfulSourceCheck();
        stubClusterHealth(client, new OpenSearchException("cluster health timed out"));

        TransportIndexDetectorAction action =
                createAction(detectorIndicesLosingCreateRace(), logTypeServiceAcceptingEveryType(), client);
        CapturingListener listener = new CapturingListener();

        invokeCheckIndicesAndExecute(action, requestWithIndices("wazuh-events-v5-test"), listener);

        assertNotNull(listener.failure);
        assertTrue(listener.failure.getMessage().contains("cluster health timed out"));
    }

    /**
     * The create-index answer arrives on another thread once start() has returned, so nothing around
     * start() catches what its listener throws. When the request that lost the create race finds the
     * primary already active, it indexes the detector inside that listener, and a failure there must
     * still reach the request's listener instead of leaving the request without an answer.
     */
    @SuppressWarnings("unchecked")
    public void testStart_lostCreateRaceWithActivePrimary_failureReachesTheListener()
            throws Exception {
        DetectorIndices detectorIndices = mock(DetectorIndices.class);
        when(detectorIndices.detectorIndexExists()).thenReturn(false);
        Client client = mock(Client.class);
        doThrow(new IllegalStateException("detector read rejected"))
                .when(client)
                .get(any(GetRequest.class), any(ActionListener.class));
        ClusterState state =
                ClusterStateCreationUtils.state(Detector.DETECTORS_INDEX, true, ShardRoutingState.STARTED);
        TransportIndexDetectorAction action =
                createAction(detectorIndices, logTypeServiceAcceptingEveryType(), client, state);
        CapturingListener listener = new CapturingListener();

        action.new AsyncIndexDetectorsAction(null, mock(Task.class), updateRequest(), listener).start();

        ArgumentCaptor<ActionListener<CreateIndexResponse>> createIndexListener =
                ArgumentCaptor.forClass(ActionListener.class);
        verify(detectorIndices).initDetectorIndex(createIndexListener.capture());
        createIndexListener
                .getValue()
                .onFailure(
                        new RemoteTransportException(
                                "[node-1][127.0.0.1:9300][indices:admin/create]",
                                new ResourceAlreadyExistsException(Detector.DETECTORS_INDEX)));

        assertNotNull(listener.failure);
        assertTrue(listener.failure.getMessage().contains("detector read rejected"));
    }

    /** An update of a detector with a fixed id, the shape of the requests the CTI sync sends. */
    private static IndexDetectorRequest updateRequest() {
        Detector detector =
                randomDetectorWithInputs(
                        List.of(
                                new DetectorInput(
                                        "test",
                                        List.of("wazuh-events-v5-test"),
                                        Collections.emptyList(),
                                        Collections.emptyList())));
        return new IndexDetectorRequest(
                "detector-under-test",
                WriteRequest.RefreshPolicy.IMMEDIATE,
                RestRequest.Method.PUT,
                detector);
    }

    /**
     * Every branch of start() reaches prepareDetectorIndexing() as soon as the detectors index is in
     * the cluster state. On the first sync of a cluster, requests issued together get there while the
     * new index's primary is still recovering, or before this node has applied the create. The read
     * of the detector must wait for an active shard, or it fails with "no shard available".
     */
    @SuppressWarnings("unchecked")
    public void testPrepareDetectorIndexing_primaryNotActive_waitsBeforeReadingTheDetector() {
        List<ClusterState> statesWithoutActivePrimary =
                List.of(
                        ClusterState.EMPTY_STATE,
                        ClusterStateCreationUtils.state(
                                Detector.DETECTORS_INDEX, true, ShardRoutingState.UNASSIGNED),
                        ClusterStateCreationUtils.state(
                                Detector.DETECTORS_INDEX, true, ShardRoutingState.INITIALIZING));
        for (ClusterState state : statesWithoutActivePrimary) {
            Client client = mock(Client.class);
            ClusterAdminClient clusterAdminClient = stubClusterHealth(client, null);
            TransportIndexDetectorAction action =
                    createAction(mock(DetectorIndices.class), mock(LogTypeService.class), client, state);

            action
                    .new AsyncIndexDetectorsAction(
                            null, mock(Task.class), updateRequest(), new CapturingListener())
                    .prepareDetectorIndexing();

            InOrder order = inOrder(clusterAdminClient, client);
            ArgumentCaptor<ClusterHealthRequest> healthRequest =
                    ArgumentCaptor.forClass(ClusterHealthRequest.class);
            order.verify(clusterAdminClient).health(healthRequest.capture(), any(ActionListener.class));
            order.verify(client).get(any(GetRequest.class), any(ActionListener.class));
            assertArrayEquals(
                    new String[] {Detector.DETECTORS_INDEX}, healthRequest.getValue().indices());
            assertEquals(ActiveShardCount.ONE, healthRequest.getValue().waitForActiveShards());
        }
    }

    /**
     * Once the primary is active, which is every request after the first moments of the index, this
     * node's cluster state says so and the detector is read without a cluster health round trip.
     */
    @SuppressWarnings("unchecked")
    public void testPrepareDetectorIndexing_primaryActive_readsWithoutWaiting() {
        for (ShardRoutingState replica :
                List.of(ShardRoutingState.UNASSIGNED, ShardRoutingState.INITIALIZING)) {
            ClusterState state =
                    ClusterStateCreationUtils.state(
                            Detector.DETECTORS_INDEX, true, ShardRoutingState.STARTED, replica);
            Client client = mock(Client.class);
            TransportIndexDetectorAction action =
                    createAction(mock(DetectorIndices.class), mock(LogTypeService.class), client, state);

            action
                    .new AsyncIndexDetectorsAction(
                            null, mock(Task.class), updateRequest(), new CapturingListener())
                    .prepareDetectorIndexing();

            ArgumentCaptor<GetRequest> getRequest = ArgumentCaptor.forClass(GetRequest.class);
            verify(client).get(getRequest.capture(), any(ActionListener.class));
            assertEquals(Detector.DETECTORS_INDEX, getRequest.getValue().index());
            assertEquals("detector-under-test", getRequest.getValue().id());
            verify(client, never()).admin();
        }
    }

    /** A client whose every search comes back timed out, carrying no hits. */
    @SuppressWarnings("unchecked")
    private static Client clientWithTimedOutSearch(SearchResponse searchResponse) {
        Client client = mock(Client.class);
        when(searchResponse.isTimedOut()).thenReturn(true);
        when(searchResponse.getHits()).thenReturn(SearchHits.empty());
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(searchResponse);
                            return null;
                        })
                .when(client)
                .search(any(SearchRequest.class), any(ActionListener.class));
        return client;
    }

    /**
     * A timed-out rule search fails the request. Its partial hits must not go on to build the monitor
     * queries, or the detector would be created with fewer rules than were asked for while the user
     * is told the request failed.
     */
    @SuppressWarnings("unchecked")
    public void testImportRules_searchTimedOut_failsWithoutReadingHits() {
        SearchResponse searchResponse = mock(SearchResponse.class);
        TransportIndexDetectorAction action = createAction(clientWithTimedOutSearch(searchResponse));
        IndexDetectorRequest request = requestWithIndices("wazuh-events-v5-test");
        CapturingListener listener = new CapturingListener();
        ActionListener<List<IndexMonitorResponse>> monitorListener = mock(ActionListener.class);

        action.new AsyncIndexDetectorsAction(null, mock(Task.class), request, listener)
                .importRules(request, monitorListener);

        assertTimedOut(listener.failure);
        verify(searchResponse, never()).getHits();
        verify(monitorListener, never()).onResponse(any());
    }

    /**
     * Same as {@link #testImportRules_searchTimedOut_failsWithoutReadingHits()}, for custom rules.
     */
    @SuppressWarnings("unchecked")
    public void testImportCustomRules_searchTimedOut_failsWithoutReadingHits() {
        SearchResponse searchResponse = mock(SearchResponse.class);
        TransportIndexDetectorAction action = createAction(clientWithTimedOutSearch(searchResponse));
        IndexDetectorRequest request = requestWithIndices("wazuh-events-v5-test");
        Detector detector = request.getDetector();
        CapturingListener listener = new CapturingListener();
        ActionListener<List<IndexMonitorResponse>> monitorListener = mock(ActionListener.class);

        action.new AsyncIndexDetectorsAction(null, mock(Task.class), request, listener)
                .importCustomRules(
                        detector, detector.getInputs().get(0), new ArrayList<>(), monitorListener);

        assertTimedOut(listener.failure);
        verify(searchResponse, never()).getHits();
        verify(monitorListener, never()).onResponse(any());
    }

    private static final String SHARED_QUERY_INDEX = ".opensearch-sap-test-detectors-queries";

    /** An action whose node creates detectors on dedicated query indices or not. */
    private TransportIndexDetectorAction createAction(
            Client client, ClusterState clusterState, boolean dedicatedQueryIndices) {
        return this.createAction(
                mock(DetectorIndices.class),
                mock(LogTypeService.class),
                client,
                clusterState,
                Settings.builder()
                        .put(
                                SecurityAnalyticsSettings.ENABLE_DETECTORS_WITH_DEDICATED_QUERY_INDICES.getKey(),
                                dedicatedQueryIndices)
                        .build());
    }

    /**
     * A cluster state with one query index behind {@code alias}, created with or without the
     * case-insensitive analysis.
     */
    private static ClusterState queryIndexState(String alias, boolean caseInsensitive)
            throws IOException {
        Settings analysis =
                Settings.builder()
                        .loadFromSource(RuleTopicIndices.ruleTopicIndexSettings(), XContentType.JSON)
                        .build()
                        .filter(key -> key.startsWith("analysis."))
                        .filter(
                                key ->
                                        caseInsensitive || !key.startsWith("analysis.normalizer.rule_ci_normalizer"));
        IndexMetadata index =
                IndexMetadata.builder(alias + "-000001")
                        .settings(
                                Settings.builder()
                                        .put(IndexMetadata.SETTING_VERSION_CREATED, Version.CURRENT)
                                        .put(analysis)
                                        .normalizePrefix("index."))
                        .numberOfShards(1)
                        .numberOfReplicas(0)
                        .putAlias(AliasMetadata.builder(alias).build())
                        .build();
        return ClusterState.builder(new ClusterName("test"))
                .metadata(Metadata.builder().put(index, false))
                .build();
    }

    public void testHasDedicatedQueryIndex_followsTheQueryIndexOfTheDetector() {
        Detector detector = randomDetectorWithInputs(List.of());
        detector.setRuleIndex(SHARED_QUERY_INDEX + "-optimized-1");
        Assert.assertTrue(TransportIndexDetectorAction.hasDedicatedQueryIndex(detector));

        detector.setRuleIndex(SHARED_QUERY_INDEX);
        Assert.assertFalse(TransportIndexDetectorAction.hasDedicatedQueryIndex(detector));
    }

    public void testNewRuleIndex_dedicatedQueryIndices_isDedicated() throws IOException {
        TransportIndexDetectorAction action =
                this.createAction(
                        mock(Client.class),
                        TransportIndexDetectorActionTests.queryIndexState(SHARED_QUERY_INDEX, true),
                        true);

        Assert.assertTrue(action.newRuleIndex("test").startsWith(SHARED_QUERY_INDEX + "-optimized-"));
    }

    public void testNewRuleIndex_sharedQueryIndices_isTheSharedOneWhileItIsCurrent()
            throws IOException {
        TransportIndexDetectorAction current =
                this.createAction(
                        mock(Client.class),
                        TransportIndexDetectorActionTests.queryIndexState(SHARED_QUERY_INDEX, true),
                        false);
        Assert.assertEquals(SHARED_QUERY_INDEX, current.newRuleIndex("test"));

        // Not created yet: alerting creates it from the current template.
        TransportIndexDetectorAction missing =
                this.createAction(mock(Client.class), ClusterState.EMPTY_STATE, false);
        Assert.assertEquals(SHARED_QUERY_INDEX, missing.newRuleIndex("test"));
    }

    public void testNewRuleIndex_sharedQueryIndices_avoidsASharedOneThatKeepsTheCase()
            throws IOException {
        // Its analysis cannot change, and the mapping of a current monitor is refused there.
        TransportIndexDetectorAction action =
                this.createAction(
                        mock(Client.class),
                        TransportIndexDetectorActionTests.queryIndexState(SHARED_QUERY_INDEX, false),
                        false);

        Assert.assertTrue(action.newRuleIndex("test").startsWith(SHARED_QUERY_INDEX + "-optimized-"));
    }

    /**
     * A client whose search of the detectors finds other detectors on the query indices {@code
     * ruleIndices}, and that records deletes.
     */
    @SuppressWarnings("unchecked")
    private static Client clientFindingDetectors(
            List<String> ruleIndices, List<SearchRequest> searches, List<DeleteIndexRequest> deletes) {
        Client client = mock(Client.class);
        SearchResponse response = mock(SearchResponse.class);
        SearchHit[] hits = new SearchHit[ruleIndices.size()];
        for (int i = 0; i < hits.length; i++) {
            hits[i] = new SearchHit(i, "other-" + i, Map.of(), Map.of());
            hits[i].sourceRef(
                    new BytesArray("{\"detector\":{\"rule_topic_index\":\"" + ruleIndices.get(i) + "\"}}"));
        }
        when(response.getHits())
                .thenReturn(
                        new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 0f));
        doAnswer(
                        invocation -> {
                            searches.add(invocation.getArgument(0));
                            invocation.<ActionListener<SearchResponse>>getArgument(1).onResponse(response);
                            return null;
                        })
                .when(client)
                .search(any(SearchRequest.class), any(ActionListener.class));
        AdminClient admin = mock(AdminClient.class);
        IndicesAdminClient indices = mock(IndicesAdminClient.class);
        when(client.admin()).thenReturn(admin);
        when(admin.indices()).thenReturn(indices);
        doAnswer(
                        invocation -> {
                            deletes.add(invocation.getArgument(0));
                            return null;
                        })
                .when(indices)
                .delete(any(DeleteIndexRequest.class), any(ActionListener.class));
        return client;
    }

    public void testDeleteReplacedQueryIndex_sharedOneStillUsed_isKept() throws IOException {
        List<SearchRequest> searches = new ArrayList<>();
        List<DeleteIndexRequest> deletes = new ArrayList<>();
        TransportIndexDetectorAction action =
                this.createAction(
                        TransportIndexDetectorActionTests.clientFindingDetectors(
                                List.of(SHARED_QUERY_INDEX + "-optimized-1", SHARED_QUERY_INDEX),
                                searches,
                                deletes),
                        TransportIndexDetectorActionTests.queryIndexState(SHARED_QUERY_INDEX, false),
                        false);

        action.deleteReplacedQueryIndex(SHARED_QUERY_INDEX, "moved-detector");

        Assert.assertEquals(1, searches.size());
        Assert.assertArrayEquals(new String[] {Detector.DETECTORS_INDEX}, searches.get(0).indices());
        String query = searches.get(0).source().toString();
        Assert.assertTrue("the detector that moved is not counted", query.contains("moved-detector"));
        Assert.assertTrue(deletes.isEmpty());
    }

    public void testDeleteReplacedQueryIndex_sharedOneNoLongerUsed_isDeleted() throws IOException {
        List<SearchRequest> searches = new ArrayList<>();
        List<DeleteIndexRequest> deletes = new ArrayList<>();
        TransportIndexDetectorAction action =
                this.createAction(
                        TransportIndexDetectorActionTests.clientFindingDetectors(
                                List.of(SHARED_QUERY_INDEX + "-optimized-1"), searches, deletes),
                        TransportIndexDetectorActionTests.queryIndexState(SHARED_QUERY_INDEX, false),
                        false);

        action.deleteReplacedQueryIndex(SHARED_QUERY_INDEX, "moved-detector");

        Assert.assertEquals(1, deletes.size());
        Assert.assertArrayEquals(
                new String[] {SHARED_QUERY_INDEX + "-000001"}, deletes.get(0).indices());
    }

    public void testDeleteReplacedQueryIndex_dedicatedOne_isDeletedWithoutSearching()
            throws IOException {
        String dedicated = SHARED_QUERY_INDEX + "-optimized-1";
        List<SearchRequest> searches = new ArrayList<>();
        List<DeleteIndexRequest> deletes = new ArrayList<>();
        TransportIndexDetectorAction action =
                this.createAction(
                        TransportIndexDetectorActionTests.clientFindingDetectors(List.of(), searches, deletes),
                        TransportIndexDetectorActionTests.queryIndexState(dedicated, false),
                        true);

        action.deleteReplacedQueryIndex(dedicated, "moved-detector");

        Assert.assertTrue(searches.isEmpty());
        Assert.assertEquals(1, deletes.size());
        Assert.assertArrayEquals(new String[] {dedicated + "-000001"}, deletes.get(0).indices());
    }

    private static void assertTimedOut(Exception failure) {
        assertTrue(failure instanceof OpenSearchStatusException);
        assertEquals(RestStatus.REQUEST_TIMEOUT, ((OpenSearchStatusException) failure).status());
    }

    private static DetectorInput inputWithIndices(String... indices) {
        return new DetectorInput(
                "test", List.of(indices), Collections.emptyList(), Collections.emptyList());
    }

    /**
     * A detector with exactly these inputs: the test helpers replace an empty list with one input.
     */
    private static Detector detectorWithInputs(List<DetectorInput> inputs) {
        Detector detector = randomDetectorWithInputs(List.of());
        detector.setInputs(inputs);
        return detector;
    }

    /** The inputs a detector cannot be created or updated with, each with the error it gets. */
    private static List<Pair<List<DetectorInput>, String>> unusableInputs() {
        return List.of(
                Pair.of(Collections.emptyList(), TransportIndexDetectorAction.NO_INPUTS_ERROR),
                Pair.of(null, TransportIndexDetectorAction.NO_INPUTS_ERROR),
                Pair.of(
                        List.of(TransportIndexDetectorActionTests.inputWithIndices()),
                        TransportIndexDetectorAction.NO_INPUT_INDICES_ERROR),
                Pair.of(
                        List.of(
                                new DetectorInput("test", null, Collections.emptyList(), Collections.emptyList())),
                        TransportIndexDetectorAction.NO_INPUT_INDICES_ERROR),
                Pair.of(
                        List.of(
                                TransportIndexDetectorActionTests.inputWithIndices("wazuh-events-v5-test"),
                                TransportIndexDetectorActionTests.inputWithIndices()),
                        TransportIndexDetectorAction.NO_INPUT_INDICES_ERROR));
    }

    private static void assertBadRequest(String context, String expectedMessage, Exception failure) {
        Assert.assertTrue(context + ": " + failure, failure instanceof OpenSearchStatusException);
        Assert.assertEquals(
                context, RestStatus.BAD_REQUEST, ((OpenSearchStatusException) failure).status());
        Assert.assertEquals(context, expectedMessage, failure.getMessage());
    }

    public void testValidateDetectorInputs_missingInputsOrIndices_returnsError() {
        for (Pair<List<DetectorInput>, String> unusable :
                TransportIndexDetectorActionTests.unusableInputs()) {
            Assert.assertEquals(
                    String.valueOf(unusable.getLeft()),
                    unusable.getRight(),
                    TransportIndexDetectorAction.validateDetectorInputs(
                            TransportIndexDetectorActionTests.detectorWithInputs(unusable.getLeft())));
        }
    }

    public void testValidateDetectorInputs_everyInputWithIndices_returnsNull() {
        Detector detector =
                TransportIndexDetectorActionTests.detectorWithInputs(
                        List.of(
                                TransportIndexDetectorActionTests.inputWithIndices("wazuh-events-v5-a"),
                                TransportIndexDetectorActionTests.inputWithIndices(
                                        "wazuh-events-v5-b", "wazuh-events-v5-c")));

        Assert.assertNull(TransportIndexDetectorAction.validateDetectorInputs(detector));
    }

    /**
     * A detector without an input, or with an input that names no index, cannot be created or
     * updated. Such a request is refused before anything else runs: on a create, before the
     * max-detectors lock is taken, so it cannot hold the lock, and on an update, before the stored
     * detector is read.
     */
    public void testDoExecute_missingInputsOrIndices_isBadRequestBeforeAnyCall() {
        for (RestRequest.Method method : List.of(RestRequest.Method.POST, RestRequest.Method.PUT)) {
            for (Pair<List<DetectorInput>, String> unusable :
                    TransportIndexDetectorActionTests.unusableInputs()) {
                Client client = mock(Client.class);
                CapturingListener listener = new CapturingListener();
                IndexDetectorRequest request =
                        new IndexDetectorRequest(
                                method == RestRequest.Method.PUT ? "detector-under-test" : "",
                                WriteRequest.RefreshPolicy.IMMEDIATE,
                                method,
                                TransportIndexDetectorActionTests.detectorWithInputs(unusable.getLeft()));

                this.createAction(client).doExecute(mock(Task.class), request, listener);

                TransportIndexDetectorActionTests.assertBadRequest(
                        method + " " + unusable.getLeft(), unusable.getRight(), listener.failure);
                verifyNoInteractions(client);
            }
        }
    }

    /**
     * The create and update steps answer a detector without usable inputs as well, instead of
     * stopping without a response, for a request that reaches them without going through doExecute's
     * check.
     */
    public void testCreateAndUpdateDetector_missingInputsOrIndices_isBadRequest() {
        for (boolean update : List.of(false, true)) {
            for (Pair<List<DetectorInput>, String> unusable :
                    TransportIndexDetectorActionTests.unusableInputs()) {
                RuleTopicIndices ruleTopicIndices = mock(RuleTopicIndices.class);
                TransportIndexDetectorAction action =
                        this.createAction(ruleTopicIndices, mock(RuleIndices.class), mock(Client.class));
                IndexDetectorRequest request =
                        new IndexDetectorRequest(
                                "detector-under-test",
                                WriteRequest.RefreshPolicy.IMMEDIATE,
                                update ? RestRequest.Method.PUT : RestRequest.Method.POST,
                                TransportIndexDetectorActionTests.detectorWithInputs(unusable.getLeft()));
                CapturingListener listener = new CapturingListener();
                TransportIndexDetectorAction.AsyncIndexDetectorsAction asyncAction =
                        action.new AsyncIndexDetectorsAction(null, mock(Task.class), request, listener);

                if (update) {
                    asyncAction.onGetResponse(
                            TransportIndexDetectorActionTests.updateRequest().getDetector(), null);
                } else {
                    asyncAction.createDetector();
                }

                TransportIndexDetectorActionTests.assertBadRequest(
                        (update ? "update " : "create ") + unusable.getLeft(),
                        unusable.getRight(),
                        listener.failure);
                verifyNoInteractions(ruleTopicIndices);
            }
        }
    }

    /**
     * The acknowledgement of the detector query index template can be delivered from the cluster
     * state applier, which only logs what its listener throws. An exception raised while importing
     * the rules from there must fail the request instead, or the request never answers and, on a
     * create, keeps the max-detectors lock.
     */
    @SuppressWarnings("unchecked")
    public void testCreateAndUpdateDetector_exceptionAfterTemplateAck_failsTheRequest()
            throws Exception {
        for (boolean update : List.of(false, true)) {
            RuleTopicIndices ruleTopicIndices = mock(RuleTopicIndices.class);
            RuleIndices ruleIndices = mock(RuleIndices.class);
            Client client = mock(Client.class);
            // The unit tests run with default_rules.enabled, which loads the pre-packaged rules index
            // first; otherwise the rules are searched right away. Make both fail.
            doThrow(new IllegalStateException("rule import rejected"))
                    .when(ruleIndices)
                    .initPrepackagedRulesIndex(any(), any(), any());
            doThrow(new IllegalStateException("rule import rejected"))
                    .when(client)
                    .search(any(SearchRequest.class), any(ActionListener.class));
            TransportIndexDetectorAction action =
                    this.createAction(ruleTopicIndices, ruleIndices, client);
            IndexDetectorRequest request =
                    update
                            ? TransportIndexDetectorActionTests.updateRequest()
                            : TransportIndexDetectorActionTests.requestWithIndices("wazuh-events-v5-test");
            CapturingListener listener = new CapturingListener();
            TransportIndexDetectorAction.AsyncIndexDetectorsAction asyncAction =
                    action.new AsyncIndexDetectorsAction(null, mock(Task.class), request, listener);

            if (update) {
                asyncAction.onGetResponse(
                        TransportIndexDetectorActionTests.updateRequest().getDetector(), null);
            } else {
                asyncAction.createDetector();
            }
            ArgumentCaptor<ActionListener<AcknowledgedResponse>> templateListener =
                    ArgumentCaptor.forClass(ActionListener.class);
            verify(ruleTopicIndices).initRuleTopicIndexTemplate(templateListener.capture());
            templateListener.getValue().onResponse(new AcknowledgedResponse(true));

            Assert.assertNotNull(update ? "update" : "create", listener.failure);
            Assert.assertTrue(
                    listener.failure.getMessage(),
                    listener.failure.getMessage().contains("rule import rejected"));
        }
    }
}
