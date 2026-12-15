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

import org.apache.lucene.search.TotalHits;
import org.opensearch.ResourceAlreadyExistsException;
import org.opensearch.action.admin.indices.create.CreateIndexResponse;
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.commons.alerting.action.PublishFindingsRequest;
import org.opensearch.commons.alerting.action.SubscribeFindingsResponse;
import org.opensearch.commons.alerting.model.Finding;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.TestHelpers;
import org.opensearch.securityanalytics.correlation.CorrelationRulesCache;
import org.opensearch.securityanalytics.correlation.DetectorLookupCache;
import org.opensearch.securityanalytics.correlation.EventsWriteBlock;
import org.opensearch.securityanalytics.correlation.LogTypeListCache;
import org.opensearch.securityanalytics.correlation.alert.CorrelationAlertService;
import org.opensearch.securityanalytics.correlation.alert.notifications.NotificationService;
import org.opensearch.securityanalytics.enrichment.WazuhEnrichedFindingService;
import org.opensearch.securityanalytics.logtype.LogTypeService;
import org.opensearch.securityanalytics.model.CustomLogType;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.securityanalytics.util.CorrelationIndices;
import org.opensearch.securityanalytics.util.DetectorIndices;
import org.opensearch.securityanalytics.util.IndexUtils;
import org.opensearch.tasks.Task;
import org.opensearch.tasks.TaskManager;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.AdminClient;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.IndicesAdminClient;
import org.junit.Assert;

import java.lang.reflect.Field;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;
import java.util.stream.Collectors;

import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class TransportCorrelateFindingActionTests extends OpenSearchTestCase {

    public void testAddLogTypeIfValid_withValidSource_addsLogType() {
        Map<String, CustomLogType> logTypes = new HashMap<>();

        TransportCorrelateFindingAction.addLogTypeIfValid(
                logTypes, validSource("windows", "Windows logs"), "hit-1", "monitor-1", "finding-1");

        assertEquals(1, logTypes.size());
        assertTrue(logTypes.containsKey("windows"));
        assertEquals("Windows logs", logTypes.get("windows").getDescription());
    }

    public void testAddLogTypeIfValid_missingName_skipsSource() {
        Map<String, CustomLogType> logTypes = new HashMap<>();
        Map<String, Object> source = new HashMap<>();
        source.put("description", "Linux logs");
        source.put("space", "default");
        source.put("tags", Map.of("source", "linux"));

        TransportCorrelateFindingAction.addLogTypeIfValid(
                logTypes, source, "hit-missing-name", "monitor-1", "finding-1");

        assertTrue(logTypes.isEmpty());
    }

    public void testAddLogTypeIfValid_mixedSources_keepsOnlyValidEntries() {
        Map<String, CustomLogType> logTypes = new HashMap<>();

        Map<String, Object> missingNameSource = new HashMap<>();
        missingNameSource.put("description", "Missing name");
        missingNameSource.put("space", "default");
        missingNameSource.put("tags", Map.of("source", "broken"));

        Map<String, Object> missingDescriptionSource = new HashMap<>();
        missingDescriptionSource.put("name", "broken");
        missingDescriptionSource.put("space", "default");
        missingDescriptionSource.put("tags", Map.of("source", "broken"));

        TransportCorrelateFindingAction.addLogTypeIfValid(
                logTypes, validSource("apache", "Apache logs"), "hit-valid", "monitor-1", "finding-1");
        TransportCorrelateFindingAction.addLogTypeIfValid(
                logTypes, missingNameSource, "hit-missing-name", "monitor-1", "finding-1");
        TransportCorrelateFindingAction.addLogTypeIfValid(
                logTypes, missingDescriptionSource, "hit-missing-description", "monitor-1", "finding-1");

        assertEquals(1, logTypes.size());
        assertTrue(logTypes.containsKey("apache"));
    }

    private static Map<String, Object> validSource(String name, String description) {
        Map<String, Object> source = new HashMap<>();
        source.put("name", name);
        source.put("description", description);
        source.put("space", "default");
        source.put("category", "web");
        source.put("tags", Map.of("source", "wazuh"));
        return source;
    }

    private static class TestSetup {
        Client client;
        CorrelationIndices correlationIndices;
        DetectorIndices detectorIndices;
        ThreadPool threadPool;
        WazuhEnrichedFindingService enrichedFindingService;
        EventsWriteBlock eventsWriteBlock;
        TransportCorrelateFindingAction transportAction;
    }

    private TestSetup buildTestSetup() {
        return buildTestSetup(Settings.EMPTY, new DetectorLookupCache(TimeValue.ZERO));
    }

    private TestSetup buildTestSetup(Settings settings, DetectorLookupCache detectorLookupCache) {
        TestSetup s = new TestSetup();
        s.client = mock(Client.class);
        s.correlationIndices = mock(CorrelationIndices.class);
        s.detectorIndices = mock(DetectorIndices.class);
        s.threadPool = mock(ThreadPool.class);
        s.enrichedFindingService = mock(WazuhEnrichedFindingService.class);
        s.eventsWriteBlock = mock(EventsWriteBlock.class);

        ClusterService clusterService = mock(ClusterService.class);
        ClusterSettings clusterSettings =
                new ClusterSettings(
                        Settings.EMPTY,
                        new HashSet<>(
                                Arrays.asList(
                                        SecurityAnalyticsSettings.INDEX_TIMEOUT,
                                        SecurityAnalyticsSettings.CORRELATION_TIME_WINDOW,
                                        SecurityAnalyticsSettings.ENABLE_AUTO_CORRELATIONS,
                                        SecurityAnalyticsSettings.ENRICHED_FINDINGS_ENABLED,
                                        SecurityAnalyticsSettings.CORRELATION_DETECTOR_CACHE_TTL,
                                        SecurityAnalyticsSettings.CORRELATION_MAX_IN_FLIGHT_FINDINGS,
                                        SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS,
                                        SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED,
                                        SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_HIGH_WATERMARK_PERCENT,
                                        SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_LOW_WATERMARK_PERCENT,
                                        SecurityAnalyticsSettings.CORRELATION_METADATA_CACHE_TTL)));
        when(clusterService.getClusterSettings()).thenReturn(clusterSettings);
        when(clusterService.state()).thenReturn(ClusterState.builder(new ClusterName("test")).build());
        when(s.detectorIndices.getThreadPool()).thenReturn(s.threadPool);
        when(s.threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));

        ExecutorService executor = mock(ExecutorService.class);
        doAnswer(
                        inv -> {
                            ((Runnable) inv.getArgument(0)).run();
                            return null;
                        })
                .when(executor)
                .execute(any());
        when(s.threadPool.executor(anyString())).thenReturn(executor);

        TransportService transportService = mock(TransportService.class);
        when(transportService.getTaskManager()).thenReturn(mock(TaskManager.class));

        s.transportAction =
                new TransportCorrelateFindingAction(
                        transportService,
                        s.client,
                        TestHelpers.xContentRegistry(),
                        s.detectorIndices,
                        s.correlationIndices,
                        mock(LogTypeService.class),
                        clusterService,
                        settings,
                        new ActionFilters(Collections.emptySet()),
                        mock(CorrelationAlertService.class),
                        mock(NotificationService.class),
                        s.enrichedFindingService,
                        detectorLookupCache,
                        new LogTypeListCache(TimeValue.ZERO),
                        new CorrelationRulesCache(TimeValue.ZERO),
                        s.eventsWriteBlock);
        return s;
    }

    private TransportCorrelateFindingAction.AsyncCorrelateFindingAction buildAsyncAction(
            TestSetup s, ActionListener<SubscribeFindingsResponse> listener) {
        return buildAsyncAction(s, "finding-1", listener);
    }

    private TransportCorrelateFindingAction.AsyncCorrelateFindingAction buildAsyncAction(
            TestSetup s, String findingId, ActionListener<SubscribeFindingsResponse> listener) {
        Finding finding =
                new Finding(
                        findingId,
                        List.of("doc-" + findingId),
                        List.of("doc-" + findingId),
                        "monitor-1",
                        "monitor-name",
                        "test-index",
                        Collections.emptyList(),
                        Instant.now(),
                        "high");
        PublishFindingsRequest request = new PublishFindingsRequest("monitor-1", finding);

        return s.transportAction
        .new AsyncCorrelateFindingAction(mock(Task.class), request, null, listener);
    }

    /**
     * Settings of a node whose correlation backlog fills with the second finding of a burst: one
     * correlation slot, one place in the backlog, and no events write block (whose cluster-settings
     * update the mocked client cannot answer).
     */
    private static Settings singleSlotBacklogSettings() {
        return Settings.builder()
                .put(SecurityAnalyticsSettings.CORRELATION_MAX_IN_FLIGHT_FINDINGS.getKey(), 1)
                .put(SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS.getKey(), 1)
                .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.getKey(), false)
                .build();
    }

    /**
     * Records the searches against the detectors index without answering them, so the test decides
     * when and how each lookup completes. Every other search is left unanswered.
     */
    @SuppressWarnings("unchecked")
    private static List<ActionListener<SearchResponse>> holdDetectorLookups(TestSetup s) {
        List<ActionListener<SearchResponse>> lookups = new ArrayList<>();
        doAnswer(
                        inv -> {
                            SearchRequest request = inv.getArgument(0);
                            if (Arrays.asList(request.indices()).contains(Detector.DETECTORS_INDEX)) {
                                lookups.add((ActionListener<SearchResponse>) inv.getArgument(1));
                            }
                            return null;
                        })
                .when(s.client)
                .search(any(), any());
        return lookups;
    }

    /** A detectors-index search response holding {@code detector} as its only hit. */
    private static SearchResponse detectorHit(Detector detector) throws Exception {
        XContentBuilder source =
                detector.toXContentWithUser(
                        XContentFactory.jsonBuilder(), new ToXContent.MapParams(Map.of("with_type", "true")));
        SearchHit hit = new SearchHit(0, "detector-1", Map.of(), Map.of());
        hit.sourceRef(BytesReference.bytes(source));
        SearchResponse response = mock(SearchResponse.class);
        when(response.isTimedOut()).thenReturn(false);
        when(response.getHits())
                .thenReturn(
                        new SearchHits(
                                new SearchHit[] {hit}, new TotalHits(1, TotalHits.Relation.EQUAL_TO), 1.0f));
        return response;
    }

    /** Ids of every finding handed to the enrichment service, in dispatch order. */
    private static List<String> enrichedFindingIds(TestSetup s) {
        ArgumentCaptor<Finding> captor = ArgumentCaptor.forClass(Finding.class);
        verify(s.enrichedFindingService, Mockito.atLeast(0)).enrich(captor.capture());
        return captor.getAllValues().stream().map(Finding::getId).collect(Collectors.toList());
    }

    /**
     * A detector run publishes all its findings at once. Once the correlation backlog is full, the
     * findings that do not fit must still reach enrichment, because enrichment is what writes the
     * finding to {@code wazuh-findings-v5-*}: only correlation may be shed.
     */
    @SuppressWarnings("unchecked")
    public void testBurstOverBacklog_everyFindingReachesEnrichment() throws Exception {
        DetectorLookupCache cache = new DetectorLookupCache(TimeValue.timeValueMinutes(5));
        cache.put("monitor-1", TestHelpers.randomDetector(List.of()));
        TestSetup s = buildTestSetup(singleSlotBacklogSettings(), cache);
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);

        // The mocked client never answers a search, so a correlation that reaches its first search
        // keeps its slot until the test ends it.
        int burst = 20;
        Set<String> published = new HashSet<>();
        List<TransportCorrelateFindingAction.AsyncCorrelateFindingAction> pipelines = new ArrayList<>();
        for (int i = 0; i < burst; i++) {
            String findingId = "finding-" + i;
            published.add(findingId);
            TransportCorrelateFindingAction.AsyncCorrelateFindingAction pipeline =
                    buildAsyncAction(s, findingId, mock(ActionListener.class));
            pipelines.add(pipeline);
            pipeline.start();
        }

        // The first finding holds the only slot, the second waits in the backlog, and the other 18
        // arrive with the backlog full. Ending the first correlation lets the waiting one start.
        pipelines.get(0).onFailures(new RuntimeException("correlation search failed"));

        List<String> enriched = enrichedFindingIds(s);
        assertEquals(
                "every finding of the burst must be enriched exactly once", burst, enriched.size());
        assertEquals(published, new HashSet<>(enriched));
    }

    /**
     * Every change of the correlation backlog reaches the events write block: when the backlog fills
     * and when it drains.
     */
    @SuppressWarnings("unchecked")
    public void testBacklogChanges_reachTheEventsWriteBlock() throws Exception {
        DetectorLookupCache cache = new DetectorLookupCache(TimeValue.timeValueMinutes(5));
        cache.put("monitor-1", TestHelpers.randomDetector(List.of()));
        TestSetup s =
                this.buildTestSetup(
                        TransportCorrelateFindingActionTests.singleSlotBacklogSettings(), cache);
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);

        // The first finding takes the only slot, the second fills the backlog.
        TransportCorrelateFindingAction.AsyncCorrelateFindingAction first =
                this.buildAsyncAction(s, "finding-1", mock(ActionListener.class));
        first.start();
        this.buildAsyncAction(s, "finding-2", mock(ActionListener.class)).start();
        verify(s.eventsWriteBlock, Mockito.atLeastOnce()).onBacklog(1, 1);

        // Ending the first correlation starts the waiting one and empties the backlog.
        Mockito.clearInvocations(s.eventsWriteBlock);
        first.onFailures(new RuntimeException("correlation search failed"));
        verify(s.eventsWriteBlock, Mockito.atLeastOnce()).onBacklog(0, 1);
    }

    /**
     * The findings that arrive with the backlog full skip correlation only: each one is answered with
     * success, takes no correlation slot, and does not grow the backlog.
     */
    @SuppressWarnings("unchecked")
    public void testBurstOverBacklog_overflowSkipsCorrelationWithoutTakingASlot() throws Exception {
        DetectorLookupCache cache = new DetectorLookupCache(TimeValue.timeValueMinutes(5));
        cache.put("monitor-1", TestHelpers.randomDetector(List.of()));
        TestSetup s = buildTestSetup(singleSlotBacklogSettings(), cache);
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);

        List<ActionListener<SubscribeFindingsResponse>> listeners = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);
            listeners.add(listener);
            buildAsyncAction(s, "finding-" + i, listener).start();
        }

        assertEquals(
                "the first finding holds the only slot", 0, correlationPermits(s).availablePermits());
        for (ActionListener<SubscribeFindingsResponse> inFlightOrQueued : listeners.subList(0, 2)) {
            verify(inFlightOrQueued, never()).onResponse(any());
            verify(inFlightOrQueued, never()).onFailure(any());
        }
        for (ActionListener<SubscribeFindingsResponse> overflow : listeners.subList(2, 10)) {
            ArgumentCaptor<SubscribeFindingsResponse> response =
                    ArgumentCaptor.forClass(SubscribeFindingsResponse.class);
            verify(overflow).onResponse(response.capture());
            assertEquals(org.opensearch.core.rest.RestStatus.OK, response.getValue().getStatus());
            verify(overflow, never()).onFailure(any());
        }
    }

    /**
     * By default a full correlation backlog leaves the events indices writable: the findings that do
     * not fit are still enriched and only skip correlation, so nothing asks for the write block.
     */
    @SuppressWarnings("unchecked")
    public void testDefaultSettings_fullBacklogLeavesEventsWritable() throws Exception {
        DetectorLookupCache cache = new DetectorLookupCache(TimeValue.timeValueMinutes(5));
        cache.put("monitor-1", TestHelpers.randomDetector(List.of()));
        Settings settings =
                Settings.builder()
                        .put(SecurityAnalyticsSettings.CORRELATION_MAX_IN_FLIGHT_FINDINGS.getKey(), 1)
                        .put(SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS.getKey(), 1)
                        .build();
        TestSetup s = this.buildTestSetup(settings, cache);
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        AdminClient admin = mock(AdminClient.class);
        IndicesAdminClient indicesAdmin = mock(IndicesAdminClient.class);
        when(s.client.admin()).thenReturn(admin);
        when(admin.indices()).thenReturn(indicesAdmin);

        int burst = 10;
        for (int i = 0; i < burst; i++) {
            this.buildAsyncAction(s, "finding-" + i, mock(ActionListener.class)).start();
        }

        Assert.assertEquals(
                "every finding of the burst is enriched",
                burst,
                TransportCorrelateFindingActionTests.enrichedFindingIds(s).size());
        verify(indicesAdmin, never()).updateSettings(any(), any());
    }

    /**
     * With the events backpressure turned on, a full correlation backlog write-blocks the events
     * indices.
     */
    @SuppressWarnings("unchecked")
    public void testBackpressureEnabled_fullBacklogWriteBlocksEvents() throws Exception {
        DetectorLookupCache cache = new DetectorLookupCache(TimeValue.timeValueMinutes(5));
        cache.put("monitor-1", TestHelpers.randomDetector(List.of()));
        Settings settings =
                Settings.builder()
                        .put(SecurityAnalyticsSettings.CORRELATION_MAX_IN_FLIGHT_FINDINGS.getKey(), 1)
                        .put(SecurityAnalyticsSettings.CORRELATION_MAX_PENDING_FINDINGS.getKey(), 1)
                        .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.getKey(), true)
                        .build();
        TestSetup s = this.buildTestSetup(settings, cache);
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        AdminClient admin = mock(AdminClient.class);
        IndicesAdminClient indicesAdmin = mock(IndicesAdminClient.class);
        when(s.client.admin()).thenReturn(admin);
        when(admin.indices()).thenReturn(indicesAdmin);

        for (int i = 0; i < 10; i++) {
            this.buildAsyncAction(s, "finding-" + i, mock(ActionListener.class)).start();
        }

        ArgumentCaptor<UpdateSettingsRequest> request =
                ArgumentCaptor.forClass(UpdateSettingsRequest.class);
        verify(indicesAdmin).updateSettings(request.capture(), any());
        Assert.assertArrayEquals(
                new String[] {IndexUtils.WCS_EVENTS_INDEX_PATTERN}, request.getValue().indices());
        Assert.assertEquals("true", request.getValue().settings().get("index.blocks.write"));
    }

    /**
     * With a cold detector cache, the findings of one monitor that arrive together share a single
     * lookup against the detectors index instead of one search each, and all of them are enriched
     * once it answers.
     */
    @SuppressWarnings("unchecked")
    public void testColdDetectorCache_burstSharesOneDetectorLookup() throws Exception {
        TestSetup s =
                buildTestSetup(
                        Settings.builder()
                                .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.getKey(), false)
                                .build(),
                        new DetectorLookupCache(TimeValue.timeValueMinutes(5)));
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        List<ActionListener<SearchResponse>> detectorLookups = holdDetectorLookups(s);

        int burst = 10;
        for (int i = 0; i < burst; i++) {
            buildAsyncAction(s, "finding-" + i, mock(ActionListener.class)).start();
        }

        assertEquals("one lookup for the whole burst", 1, detectorLookups.size());
        detectorLookups.get(0).onResponse(detectorHit(TestHelpers.randomDetector(List.of())));

        assertEquals(burst, enrichedFindingIds(s).size());
        assertEquals("the answer is cached, no further lookups", 1, detectorLookups.size());
    }

    /**
     * Findings of a monitor that no detector owns (a user doc-level monitor, an Active Response
     * monitor) are neither enriched nor correlated, and complete without taking a correlation slot.
     */
    @SuppressWarnings("unchecked")
    public void testMonitorWithoutDetector_completesWithoutEnrichmentOrSlot() throws Exception {
        TestSetup s =
                buildTestSetup(
                        Settings.builder()
                                .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.getKey(), false)
                                .build(),
                        new DetectorLookupCache(TimeValue.timeValueMinutes(5)));
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        List<ActionListener<SearchResponse>> detectorLookups = holdDetectorLookups(s);
        int freeSlots = correlationPermits(s).availablePermits();

        List<ActionListener<SubscribeFindingsResponse>> listeners = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);
            listeners.add(listener);
            buildAsyncAction(s, "finding-" + i, listener).start();
        }
        assertEquals(
                "no slot is taken while the lookup runs",
                freeSlots,
                correlationPermits(s).availablePermits());

        SearchResponse noHits = mock(SearchResponse.class);
        when(noHits.isTimedOut()).thenReturn(false);
        when(noHits.getHits()).thenReturn(SearchHits.empty());
        detectorLookups.get(0).onResponse(noHits);

        assertEquals(1, detectorLookups.size());
        assertTrue(enrichedFindingIds(s).isEmpty());
        for (ActionListener<SubscribeFindingsResponse> listener : listeners) {
            verify(listener).onResponse(any());
        }
        assertEquals(freeSlots, correlationPermits(s).availablePermits());
    }

    /**
     * Correlation bootstrap can report a failure for a finding whose pipeline has already started and
     * is waiting in the backlog (the alert index creation runs alongside the metadata check). The
     * pipeline must still run once: it is enriched once, and the slot it takes when it leaves the
     * backlog is released.
     */
    @SuppressWarnings("unchecked")
    public void testSkipCorrelationWhileQueued_runsOnceAndReleasesItsSlot() throws Exception {
        DetectorLookupCache cache = new DetectorLookupCache(TimeValue.timeValueMinutes(5));
        cache.put("monitor-1", TestHelpers.randomDetector(List.of()));
        TestSetup s =
                buildTestSetup(
                        Settings.builder()
                                .put(SecurityAnalyticsSettings.CORRELATION_MAX_IN_FLIGHT_FINDINGS.getKey(), 1)
                                .put(SecurityAnalyticsSettings.EVENTS_BACKPRESSURE_ENABLED.getKey(), false)
                                .build(),
                        cache);
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);

        TransportCorrelateFindingAction.AsyncCorrelateFindingAction inFlight =
                buildAsyncAction(s, "finding-0", mock(ActionListener.class));
        inFlight.start();
        ActionListener<SubscribeFindingsResponse> queuedListener = mock(ActionListener.class);
        TransportCorrelateFindingAction.AsyncCorrelateFindingAction queued =
                buildAsyncAction(s, "finding-1", queuedListener);
        queued.start();

        queued.skipCorrelation("failed to create correlation alert index", new RuntimeException());
        inFlight.onFailures(new RuntimeException("correlation search failed"));

        verify(queuedListener).onResponse(any());
        assertEquals(List.of("finding-0", "finding-1"), enrichedFindingIds(s));
        assertEquals("every slot is free again", 1, correlationPermits(s).availablePermits());
    }

    /**
     * Stubs the detector lookup that {@code start()} issues, answering with no hits. The pipeline
     * then treats the finding as not owned by a SAP detector and completes successfully. Enough to
     * assert that a pipeline whose correlation was skipped still reached the detector lookup that
     * gates enrichment, without having to build a parseable Detector document.
     */
    @SuppressWarnings("unchecked")
    private static void stubDetectorLookupWithNoHits(TestSetup s) {
        SearchResponse response = mock(SearchResponse.class);
        when(response.isTimedOut()).thenReturn(false);
        when(response.getHits()).thenReturn(SearchHits.empty());
        doAnswer(
                        inv -> {
                            ((ActionListener<SearchResponse>) inv.getArgument(1)).onResponse(response);
                            return null;
                        })
                .when(s.client)
                .search(any(), any());
    }

    /**
     * Reaches into the private in-flight semaphore so tests can assert skipCorrelation() releases
     * exactly the permits it should — no more, no less.
     */
    private static Semaphore correlationPermits(TestSetup s) throws Exception {
        Field f = TransportCorrelateFindingAction.class.getDeclaredField("correlationPermits");
        f.setAccessible(true);
        return (Semaphore) f.get(s.transportAction);
    }

    @SuppressWarnings("unchecked")
    public void testGetTimestampFeature_resourceAlreadyExists_retriesAndProceeds() throws Exception {
        TestSetup s = buildTestSetup();
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);
        TransportCorrelateFindingAction.AsyncCorrelateFindingAction asyncAction =
                buildAsyncAction(s, listener);

        when(s.correlationIndices.correlationMetadataIndexExists()).thenReturn(false).thenReturn(true);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onFailure(
                                    new ResourceAlreadyExistsException(
                                            CorrelationIndices.CORRELATION_METADATA_INDEX));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationMetadataIndex(any());

        asyncAction.getTimestampFeature(
                "windows", Collections.emptyMap(), null, Collections.emptyList());

        ArgumentCaptor<SearchRequest> captor = ArgumentCaptor.forClass(SearchRequest.class);
        verify(s.client).search(captor.capture(), any());
        assertTrue(
                "Expected search against metadata index",
                Arrays.asList(captor.getValue().indices())
                        .contains(CorrelationIndices.CORRELATION_METADATA_INDEX));
        verify(listener, never()).onFailure(any());
    }

    @SuppressWarnings("unchecked")
    public void testGetTimestampFeature_otherException_skipsCorrelationGracefully() throws Exception {
        TestSetup s = buildTestSetup();
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);
        TransportCorrelateFindingAction.AsyncCorrelateFindingAction asyncAction =
                buildAsyncAction(s, listener);

        // getTimestampFeature() only ever runs after drainPending() marked the permit acquired and
        // called doStart(), so reproduce that state: it is what routes skipCorrelation() to the
        // complete-and-release branch rather than to an enrichment-only restart.
        asyncAction.markPermitAcquired();

        when(s.correlationIndices.correlationMetadataIndexExists()).thenReturn(false);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onFailure(new RuntimeException("unexpected storage failure"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationMetadataIndex(any());

        asyncAction.getTimestampFeature(
                "windows", Collections.emptyMap(), null, Collections.emptyList());

        ArgumentCaptor<SubscribeFindingsResponse> responseCaptor =
                ArgumentCaptor.forClass(SubscribeFindingsResponse.class);
        verify(listener).onResponse(responseCaptor.capture());
        assertEquals(org.opensearch.core.rest.RestStatus.OK, responseCaptor.getValue().getStatus());
        verify(listener, never()).onFailure(any());
        verify(s.client, never()).search(any(), any());
    }

    @SuppressWarnings("unchecked")
    public void testSkipCorrelation_afterPermitAcquired_releasesExactlyOnePermit() throws Exception {
        TestSetup s = buildTestSetup();
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);
        TransportCorrelateFindingAction.AsyncCorrelateFindingAction asyncAction =
                buildAsyncAction(s, listener);

        // Simulates the real doStart() path: drainPending() marks the permit acquired before
        // running the pipeline that eventually reaches JoinEngine -> initCorrelationIndex ->
        // getTimestampFeature.
        Semaphore permits = correlationPermits(s);
        assertTrue("expected a free permit to acquire for this test", permits.tryAcquire());
        int permitsHeld = permits.availablePermits();
        asyncAction.markPermitAcquired();

        when(s.correlationIndices.correlationMetadataIndexExists()).thenReturn(false);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onFailure(new RuntimeException("cluster state update timed out"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationMetadataIndex(any());

        asyncAction.getTimestampFeature(
                "windows", Collections.emptyMap(), null, Collections.emptyList());

        assertEquals(
                "skipCorrelation() must release the permit start() acquired, exactly once",
                permitsHeld + 1,
                permits.availablePermits());
        verify(listener).onResponse(any());
        verify(listener, never()).onFailure(any());

        // A second call to any terminal method (onFailures/onOperation/skipCorrelation) on the same
        // pipeline instance must be a no-op: the shared `counter` guard blocks re-entry, so a
        // duplicate completion signal cannot release the same permit twice.
        asyncAction.onFailures(new RuntimeException("duplicate completion signal"));
        assertEquals(
                "a second terminal call on the same pipeline must not release again",
                permitsHeld + 1,
                permits.availablePermits());
    }

    @SuppressWarnings("unchecked")
    public void testStart_detectorLookupTimedOut_failsWithoutReadingHits() throws Exception {
        TestSetup s = buildTestSetup();
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);
        TransportCorrelateFindingAction.AsyncCorrelateFindingAction asyncAction =
                buildAsyncAction(s, listener);

        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        SearchResponse response = mock(SearchResponse.class);
        when(response.isTimedOut()).thenReturn(true);
        when(response.getHits()).thenReturn(SearchHits.empty());
        doAnswer(
                        inv -> {
                            ((ActionListener<SearchResponse>) inv.getArgument(1)).onResponse(response);
                            return null;
                        })
                .when(s.client)
                .search(any(), any());

        asyncAction.start();

        verify(listener).onFailure(any());
        verify(listener, never()).onResponse(any());
        // The hits of a timed-out lookup must not drive enrichment or correlation once the
        // request has already been failed.
        verify(response, never()).getHits();
    }

    @SuppressWarnings("unchecked")
    public void testGetTimestampFeature_metadataIndexNotAcknowledged_skipsCorrelationGracefully()
            throws Exception {
        TestSetup s = buildTestSetup();
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);
        TransportCorrelateFindingAction.AsyncCorrelateFindingAction asyncAction =
                buildAsyncAction(s, listener);

        // Same as above: this path is only reachable with a permit already held.
        asyncAction.markPermitAcquired();

        when(s.correlationIndices.correlationMetadataIndexExists()).thenReturn(false);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onResponse(new CreateIndexResponse(false, false, "metadata-index-1"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationMetadataIndex(any());

        asyncAction.getTimestampFeature(
                "windows", Collections.emptyMap(), null, Collections.emptyList());

        ArgumentCaptor<SubscribeFindingsResponse> responseCaptor =
                ArgumentCaptor.forClass(SubscribeFindingsResponse.class);
        verify(listener).onResponse(responseCaptor.capture());
        assertEquals(org.opensearch.core.rest.RestStatus.OK, responseCaptor.getValue().getStatus());
        verify(listener, never()).onFailure(any());
        verify(s.client, never()).search(any(), any());
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_metadataIndexAlreadyExists_callsStart() throws Exception {
        TestSetup s = buildTestSetup();
        when(s.correlationIndices.correlationIndexExists()).thenReturn(false);
        when(s.correlationIndices.correlationMetadataIndexExists()).thenReturn(true);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onResponse(new CreateIndexResponse(true, true, "history-index-1"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationIndex(any());

        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);

        Finding finding =
                new Finding(
                        "finding-1",
                        List.of("doc-1"),
                        List.of("doc-1"),
                        "monitor-1",
                        "monitor-name",
                        "test-index",
                        Collections.emptyList(),
                        Instant.now(),
                        "high");
        PublishFindingsRequest findingsRequest = new PublishFindingsRequest("monitor-1", finding);
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);

        s.transportAction.execute(mock(Task.class), findingsRequest, listener);

        ArgumentCaptor<SearchRequest> captor = ArgumentCaptor.forClass(SearchRequest.class);
        verify(s.client).search(captor.capture(), any());
        assertEquals(Detector.DETECTORS_INDEX, captor.getValue().indices()[0]);
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_correlationIndexCreationFails_skipsCorrelationGracefully()
            throws Exception {
        TestSetup s = buildTestSetup();
        when(s.correlationIndices.correlationIndexExists()).thenReturn(false);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onFailure(new RuntimeException("cluster state update timed out"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationIndex(any());
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        stubDetectorLookupWithNoHits(s);

        Semaphore permits = correlationPermits(s);
        int permitsBefore = permits.availablePermits();

        Finding finding =
                new Finding(
                        "finding-1",
                        List.of("doc-1"),
                        List.of("doc-1"),
                        "monitor-1",
                        "monitor-name",
                        "test-index",
                        Collections.emptyList(),
                        Instant.now(),
                        "high");
        PublishFindingsRequest findingsRequest = new PublishFindingsRequest("monitor-1", finding);
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);

        s.transportAction.execute(mock(Task.class), findingsRequest, listener);

        ArgumentCaptor<SubscribeFindingsResponse> responseCaptor =
                ArgumentCaptor.forClass(SubscribeFindingsResponse.class);
        verify(listener).onResponse(responseCaptor.capture());
        assertEquals(org.opensearch.core.rest.RestStatus.OK, responseCaptor.getValue().getStatus());
        verify(listener, never()).onFailure(any());
        // Bootstrap failed before start(), so the pipeline still starts, to resolve the detector
        // and enrich, instead of completing here: enrichment is what produces the
        // wazuh-findings-v5-* document, and skipping it would drop the finding.
        verify(s.detectorIndices).detectorIndexExists();
        // Correlation is skipped, so no permit is taken: the semaphore must be where it started —
        // no leak, no over-release.
        assertEquals(permitsBefore, permits.availablePermits());
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_correlationIndexNotAcknowledged_skipsCorrelationGracefully()
            throws Exception {
        TestSetup s = buildTestSetup();
        when(s.correlationIndices.correlationIndexExists()).thenReturn(false);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onResponse(new CreateIndexResponse(false, false, "history-index-1"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationIndex(any());
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        stubDetectorLookupWithNoHits(s);

        Finding finding =
                new Finding(
                        "finding-1",
                        List.of("doc-1"),
                        List.of("doc-1"),
                        "monitor-1",
                        "monitor-name",
                        "test-index",
                        Collections.emptyList(),
                        Instant.now(),
                        "high");
        PublishFindingsRequest findingsRequest = new PublishFindingsRequest("monitor-1", finding);
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);

        s.transportAction.execute(mock(Task.class), findingsRequest, listener);

        ArgumentCaptor<SubscribeFindingsResponse> responseCaptor =
                ArgumentCaptor.forClass(SubscribeFindingsResponse.class);
        verify(listener).onResponse(responseCaptor.capture());
        assertEquals(org.opensearch.core.rest.RestStatus.OK, responseCaptor.getValue().getStatus());
        verify(listener, never()).onFailure(any());
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_correlationMetadataIndexCreationFails_skipsCorrelationGracefully()
            throws Exception {
        TestSetup s = buildTestSetup();
        when(s.correlationIndices.correlationIndexExists()).thenReturn(false);
        when(s.correlationIndices.correlationMetadataIndexExists()).thenReturn(false);
        when(s.correlationIndices.correlationAlertIndexExists()).thenReturn(true);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onResponse(new CreateIndexResponse(true, true, "history-index-1"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationIndex(any());
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onFailure(new RuntimeException("cluster state update timed out"));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationMetadataIndex(any());
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);
        stubDetectorLookupWithNoHits(s);

        Finding finding =
                new Finding(
                        "finding-1",
                        List.of("doc-1"),
                        List.of("doc-1"),
                        "monitor-1",
                        "monitor-name",
                        "test-index",
                        Collections.emptyList(),
                        Instant.now(),
                        "high");
        PublishFindingsRequest findingsRequest = new PublishFindingsRequest("monitor-1", finding);
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);

        s.transportAction.execute(mock(Task.class), findingsRequest, listener);

        ArgumentCaptor<SubscribeFindingsResponse> responseCaptor =
                ArgumentCaptor.forClass(SubscribeFindingsResponse.class);
        verify(listener).onResponse(responseCaptor.capture());
        assertEquals(org.opensearch.core.rest.RestStatus.OK, responseCaptor.getValue().getStatus());
        verify(listener, never()).onFailure(any());
        // Correlation is skipped, but the pipeline still runs start() so enrichment can produce
        // the finding document.
        verify(s.detectorIndices).detectorIndexExists();
    }

    @SuppressWarnings("unchecked")
    public void testDoExecute_correlationIndexResourceAlreadyExists_stillProceedsToStart()
            throws Exception {
        TestSetup s = buildTestSetup();
        when(s.correlationIndices.correlationIndexExists()).thenReturn(false);
        when(s.correlationIndices.correlationMetadataIndexExists()).thenReturn(true);
        when(s.correlationIndices.correlationAlertIndexExists()).thenReturn(true);
        doAnswer(
                        inv -> {
                            ActionListener<CreateIndexResponse> l = inv.getArgument(0);
                            l.onFailure(
                                    new ResourceAlreadyExistsException(
                                            CorrelationIndices.CORRELATION_HISTORY_WRITE_INDEX));
                            return null;
                        })
                .when(s.correlationIndices)
                .initCorrelationIndex(any());
        when(s.detectorIndices.detectorIndexExists()).thenReturn(true);

        Finding finding =
                new Finding(
                        "finding-1",
                        List.of("doc-1"),
                        List.of("doc-1"),
                        "monitor-1",
                        "monitor-name",
                        "test-index",
                        Collections.emptyList(),
                        Instant.now(),
                        "high");
        PublishFindingsRequest findingsRequest = new PublishFindingsRequest("monitor-1", finding);
        ActionListener<SubscribeFindingsResponse> listener = mock(ActionListener.class);

        s.transportAction.execute(mock(Task.class), findingsRequest, listener);

        // A concurrent creator won the race (ResourceAlreadyExistsException): the pipeline must
        // still proceed to start() instead of skipping, proven by the detector-index check that
        // only start() performs.
        verify(s.detectorIndices).detectorIndexExists();
        verify(listener, never()).onFailure(any());
    }
}
