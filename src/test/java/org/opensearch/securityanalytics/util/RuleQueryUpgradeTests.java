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
package org.opensearch.securityanalytics.util;

import org.apache.lucene.search.TotalHits;
import org.opensearch.Version;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.ShardSearchFailure;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.cluster.ClusterChangedEvent;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.ClusterState;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.node.DiscoveryNodes;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.commons.ConfigConstants;
import org.opensearch.commons.authuser.User;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.search.internal.InternalSearchResponse;
import org.opensearch.securityanalytics.TestHelpers;
import org.opensearch.securityanalytics.action.IndexDetectorAction;
import org.opensearch.securityanalytics.action.IndexDetectorRequest;
import org.opensearch.securityanalytics.action.IndexDetectorResponse;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.model.DetectorRule;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.Scheduler;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;
import org.junit.Assert;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The decisions of the upgrade that brings the user's rules and detectors up to date: which rules
 * changed, and which detectors must be rebuilt. The requests around them run on a live cluster.
 */
public class RuleQueryUpgradeTests extends OpenSearchTestCase {

    /**
     * A user rule with a regular expression, the selection whose compiled form this version changes.
     */
    private static final String RULE =
            "title: Upgrade\n"
                    + "id: 22222222-3333-4444-8555-666666666666\n"
                    + "status: test\n"
                    + "level: low\n"
                    + "logsource:\n"
                    + "    product: test_product\n"
                    + "detection:\n"
                    + "    sel:\n"
                    + "        event.code: 4688\n"
                    + "        process.name|re: Tool\n"
                    + "    condition: sel\n";

    public void testARuleCompiledBeforeTheChangeNoLongerMatchesItsStoredQueries() {
        RuleQueryUpgrade.Compiled compiled = RuleQueryUpgrade.compile(RULE, Map.of());

        assertNotNull(compiled);
        assertEquals(
                List.of("(event.code: 4688) AND (process.name.cased: /.*(Tool).*/)"), compiled.queries());

        // How the rule document stored it before |re matched the case-preserving sub-field.
        Map<String, Object> stored =
                Map.of(
                        "queries",
                                List.of(Map.of("value", "(event.code: 4688) AND (process.name: /.*(Tool).*/)")),
                        "query_field_names",
                                List.of(Map.of("value", "event.code"), Map.of("value", "process.name")));
        assertFalse(compiled.matches(stored));

        Map<String, Object> document = compiled.asDocument();
        assertTrue("stored again, the rule is current", compiled.matches(document));
    }

    public void testFieldNamesAreComparedWhateverTheirOrder() {
        RuleQueryUpgrade.Compiled compiled = RuleQueryUpgrade.compile(RULE, Map.of());
        Map<String, Object> stored =
                Map.of(
                        "queries", List.of(Map.of("value", compiled.queries().get(0))),
                        "query_field_names",
                                List.of(Map.of("value", "process.name"), Map.of("value", "event.code")));

        assertTrue(compiled.matches(stored));
    }

    public void testARuleThatNoLongerCompilesIsLeftAsItIs() {
        // Inline groups are refused now; such a rule keeps the queries it was stored with.
        assertNull(
                RuleQueryUpgrade.compile(
                        RULE.replace("process.name|re: Tool", "process.name|re: (?i)tool"), Map.of()));
    }

    public void testADetectorUsingAChangedRuleIsRebuilt() {
        Detector detector =
                this.detector(".opensearch-sap-test-detectors-queries-optimized-current", "rule-1");
        Metadata metadata =
                this.metadata(".opensearch-sap-test-detectors-queries-optimized-current", true);

        assertTrue(RuleQueryUpgrade.needsRebuild(detector, Set.of("rule-1"), metadata));
        assertFalse(RuleQueryUpgrade.needsRebuild(detector, Set.of("rule-2"), metadata));
    }

    public void testADetectorOnAQueryIndexWithoutTheLowercasingChainIsRebuilt() {
        String alias = ".opensearch-sap-test-detectors-queries-optimized-stale";
        Detector detector = this.detector(alias, "rule-1");

        assertTrue(RuleQueryUpgrade.needsRebuild(detector, Set.of(), this.metadata(alias, false)));
        assertFalse(RuleQueryUpgrade.needsRebuild(detector, Set.of(), this.metadata(alias, true)));
        // An alias that resolves to nothing is created from the current template.
        assertFalse(RuleQueryUpgrade.needsRebuild(detector, Set.of(), Metadata.builder().build()));
    }

    public void testADetectorOfAnEarlierVersionIsRebuiltWhateverItsRules() {
        // Its monitor carries the document ids of its custom rules even when no rule compiles
        // differently, and the query index is what tells that it was built by an earlier version.
        String alias = ".opensearch-sap-test-detectors-queries-optimized-stale";
        Detector detector = this.detector(alias, "cm-1");

        assertTrue(RuleQueryUpgrade.needsRebuild(detector, Set.of(), this.metadata(alias, false)));
    }

    public void testAStandardDetectorIsLeftToTheContentManager() {
        // The content manager rebuilds the standard detectors when it loads the standard content.
        String alias = ".opensearch-sap-test-detectors-queries-optimized-stale";
        Detector detector = this.detector(alias, "rule-1");
        detector.setSource(Detector.STANDARD_SOURCE);

        assertFalse(
                RuleQueryUpgrade.needsRebuild(detector, Set.of("rule-1"), this.metadata(alias, false)));
    }

    public void testARuleIsKnownByItsDocumentIdAndItsContentManagerId() {
        Assert.assertEquals(
                Set.of("doc-1", "cm-1"),
                RuleQueryUpgrade.ruleIds("doc-1", Map.of("document", Map.of("id", "cm-1"))));
        // A rule indexed without a content manager document is known by its document id only.
        Assert.assertEquals(Set.of("doc-1"), RuleQueryUpgrade.ruleIds("doc-1", Map.of()));
    }

    public void testADetectorListingAChangedRuleByItsContentManagerIdIsRebuilt() {
        // Detectors list their custom rules by the content manager id, not by the rule document id.
        String alias = ".opensearch-sap-test-detectors-queries-optimized-current";
        Detector detector = this.detector(alias, "cm-1");
        Set<String> changed =
                RuleQueryUpgrade.ruleIds("doc-1", Map.of("document", Map.of("id", "cm-1")));

        Assert.assertTrue(RuleQueryUpgrade.needsRebuild(detector, changed, this.metadata(alias, true)));
    }

    public void testTheWaitBetweenFailedRunsDoublesUpToAnHour() {
        Assert.assertEquals(TimeValue.timeValueMinutes(5), RuleQueryUpgrade.retryDelay(1));
        Assert.assertEquals(TimeValue.timeValueMinutes(10), RuleQueryUpgrade.retryDelay(2));
        Assert.assertEquals(TimeValue.timeValueMinutes(20), RuleQueryUpgrade.retryDelay(3));
        Assert.assertEquals(TimeValue.timeValueMinutes(40), RuleQueryUpgrade.retryDelay(4));
        Assert.assertEquals(TimeValue.timeValueHours(1), RuleQueryUpgrade.retryDelay(5));
        Assert.assertEquals(TimeValue.timeValueHours(1), RuleQueryUpgrade.retryDelay(100));
    }

    public void testTheUpgradeWaitsForTheNodesAsLongAsItTakes() {
        // A rolling upgrade can take longer than any fixed number of attempts.
        Scheduling scheduling = new Scheduling();
        scheduling.clusterChanged();
        for (int i = 0; i < 20; i++) {
            scheduling.outcomes.add(RuleQueryUpgrade.Outcome.WAITING_FOR_NODES);
        }
        scheduling.outcomes.add(RuleQueryUpgrade.Outcome.UP_TO_DATE);

        scheduling.runAll();

        Assert.assertEquals(21, scheduling.delays.size());
        Assert.assertTrue(
                scheduling.delays.subList(1, 21).stream().allMatch(RuleQueryUpgrade.RETRY_DELAY::equals));
        // Once up to date, nothing is scheduled again on this node.
        scheduling.clusterChanged();
        Assert.assertTrue(scheduling.pending.isEmpty());
    }

    public void testAFailedRunIsTriedAgainLessOftenEachTime() {
        Scheduling scheduling = new Scheduling();
        scheduling.clusterChanged();
        scheduling.outcomes.addAll(
                List.of(
                        RuleQueryUpgrade.Outcome.FAILED,
                        RuleQueryUpgrade.Outcome.FAILED,
                        RuleQueryUpgrade.Outcome.FAILED,
                        RuleQueryUpgrade.Outcome.UP_TO_DATE));

        scheduling.runAll();

        Assert.assertEquals(
                List.of(
                        TimeValue.timeValueSeconds(30),
                        TimeValue.timeValueMinutes(5),
                        TimeValue.timeValueMinutes(10),
                        TimeValue.timeValueMinutes(20)),
                scheduling.delays);
    }

    public void testAClusterManagerElectedAgainStartsAgain() {
        Scheduling scheduling = new Scheduling();
        scheduling.clusterChanged();
        // Another node is elected before the run starts: this one stops.
        scheduling.elected.set(false);
        scheduling.runAll();
        Assert.assertEquals(0, scheduling.runs);

        scheduling.clusterChanged();
        Assert.assertTrue("not the cluster manager", scheduling.pending.isEmpty());

        scheduling.elected.set(true);
        scheduling.clusterChanged();
        scheduling.outcomes.add(RuleQueryUpgrade.Outcome.UP_TO_DATE);
        scheduling.runAll();
        Assert.assertEquals(1, scheduling.runs);
    }

    public void testOneRunIsScheduledAtATime() {
        Scheduling scheduling = new Scheduling();
        scheduling.clusterChanged();
        scheduling.clusterChanged();

        Assert.assertEquals(1, scheduling.pending.size());
    }

    public void testEachDetectorIsRebuiltAsItsOwner() throws Exception {
        String alias = ".opensearch-sap-test-detectors-queries-optimized-stale";
        Detector rebuilt = this.detector(alias, "cm-1");
        rebuilt.setUser(new User("analyst", List.of("soc"), List.of("detector_writer"), List.of()));
        Detector refused = this.detector(alias, "cm-1");
        refused.setUser(new User("other", List.of("ops"), List.of(), List.of()));
        Detector standard = this.detector(alias, "cm-1");
        standard.setSource(Detector.STANDARD_SOURCE);

        ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(threadContext);
        Client client = mock(Client.class);
        when(client.threadPool()).thenReturn(threadPool);
        PlainActionFuture<SearchResponse> search = new PlainActionFuture<>();
        search.onResponse(
                RuleQueryUpgradeTests.searchResponse(
                        Map.of("d-1", rebuilt, "d-2", refused, "d-3", standard)));
        when(client.search(any())).thenReturn(search);
        Map<String, String> userInfoById = new HashMap<>();
        when(client.execute(eq(IndexDetectorAction.INSTANCE), any(IndexDetectorRequest.class)))
                .thenAnswer(
                        invocation -> {
                            IndexDetectorRequest request = invocation.getArgument(1);
                            userInfoById.put(
                                    request.getDetectorId(),
                                    threadContext.getTransient(
                                            ConfigConstants.OPENSEARCH_SECURITY_USER_INFO_THREAD_CONTEXT));
                            PlainActionFuture<IndexDetectorResponse> future = new PlainActionFuture<>();
                            if ("d-2".equals(request.getDetectorId())) {
                                future.onFailure(new IllegalStateException("refused"));
                            } else {
                                future.onResponse(mock(IndexDetectorResponse.class));
                            }
                            return future;
                        });
        Metadata metadata =
                Metadata.builder(this.metadata(alias, false))
                        .put(
                                IndexMetadata.builder(Detector.DETECTORS_INDEX)
                                        .settings(
                                                Settings.builder()
                                                        .put(IndexMetadata.SETTING_VERSION_CREATED, Version.CURRENT))
                                        .numberOfShards(1)
                                        .numberOfReplicas(0)
                                        .build(),
                                false)
                        .build();
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.state())
                .thenReturn(ClusterState.builder(new ClusterName("test")).metadata(metadata).build());
        when(clusterService.getSettings()).thenReturn(Settings.EMPTY);
        RuleQueryUpgrade upgrade =
                new RuleQueryUpgrade(
                        client, clusterService, threadPool, null, TestHelpers.xContentRegistry());

        RuleQueryUpgrade.Rebuilt result = upgrade.rebuildDetectors(Set.of());

        // The standard detector is left to the content manager, the refused one is reported.
        Assert.assertEquals(new RuleQueryUpgrade.Rebuilt(1, 1), result);
        Assert.assertEquals(Set.of("d-1", "d-2"), userInfoById.keySet());
        Assert.assertEquals("analyst|soc|detector_writer", userInfoById.get("d-1"));
        Assert.assertEquals("other|ops|", userInfoById.get("d-2"));
        // The owner is injected for the rebuild only.
        Assert.assertNull(
                threadContext.getTransient(ConfigConstants.OPENSEARCH_SECURITY_USER_INFO_THREAD_CONTEXT));
    }

    public void testTheUpgradeWaitsForEveryNodeThatRunsThePlugin() {
        assertTrue(RuleQueryUpgrade.sameVersionEverywhere("5.1.0.0", List.of("5.1.0.0", "5.1.0.0")));
        // A node still on the previous version cannot read a monitor rebuilt with the new mappings.
        assertFalse(RuleQueryUpgrade.sameVersionEverywhere("5.1.0.0", List.of("5.1.0.0", "5.0.0.0")));
        // A client or coordinating-only node without the plugin runs no detector.
        assertTrue(RuleQueryUpgrade.sameVersionEverywhere("5.1.0.0", Arrays.asList("5.1.0.0", null)));
        assertFalse(RuleQueryUpgrade.sameVersionEverywhere(null, List.of("5.1.0.0")));
    }

    /** A search response with the detectors stored under their ids. */
    private static SearchResponse searchResponse(Map<String, Detector> detectors) throws IOException {
        List<SearchHit> hits = new ArrayList<>();
        for (Map.Entry<String, Detector> entry : detectors.entrySet()) {
            SearchHit hit = new SearchHit(hits.size(), entry.getKey(), Map.of(), Map.of());
            hit.sourceRef(
                    BytesReference.bytes(
                            entry
                                    .getValue()
                                    .toXContentWithUser(
                                            XContentFactory.jsonBuilder(),
                                            new ToXContent.MapParams(Map.of("with_type", "true")))));
            hit.version(1L);
            hits.add(hit);
        }
        SearchHits searchHits =
                new SearchHits(
                        hits.toArray(new SearchHit[0]),
                        new TotalHits(hits.size(), TotalHits.Relation.EQUAL_TO),
                        1f);
        return new SearchResponse(
                new InternalSearchResponse(searchHits, null, null, null, false, null, 1),
                null,
                1,
                1,
                0,
                1,
                ShardSearchFailure.EMPTY_ARRAY,
                SearchResponse.Clusters.EMPTY);
    }

    /**
     * Drives the scheduling of the upgrade: the runs it schedules wait in {@link #pending} until
     * {@link #runAll()} runs them, and each run returns the next of {@link #outcomes}.
     */
    private static final class Scheduling {
        final Deque<Runnable> pending = new ArrayDeque<>();
        final List<TimeValue> delays = new ArrayList<>();
        final Deque<RuleQueryUpgrade.Outcome> outcomes = new ArrayDeque<>();
        final AtomicBoolean elected = new AtomicBoolean(true);
        final RuleQueryUpgrade upgrade;
        int runs;

        Scheduling() {
            ThreadPool threadPool = mock(ThreadPool.class);
            when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
            when(threadPool.schedule(any(Runnable.class), any(TimeValue.class), anyString()))
                    .thenAnswer(
                            invocation -> {
                                this.pending.add(invocation.getArgument(0));
                                this.delays.add(invocation.getArgument(1));
                                return mock(Scheduler.ScheduledCancellable.class);
                            });
            Client client = mock(Client.class);
            when(client.threadPool()).thenReturn(threadPool);
            ClusterService clusterService = mock(ClusterService.class);
            when(clusterService.state()).thenAnswer(invocation -> this.state());
            this.upgrade =
                    new RuleQueryUpgrade(client, clusterService, threadPool, null, null) {
                        @Override
                        Outcome run() {
                            Scheduling.this.runs++;
                            return Scheduling.this.outcomes.removeFirst();
                        }
                    };
        }

        void clusterChanged() {
            ClusterState state = this.state();
            this.upgrade.clusterChanged(new ClusterChangedEvent("test", state, state));
        }

        void runAll() {
            while (!this.pending.isEmpty()) {
                this.pending.removeFirst().run();
            }
        }

        private ClusterState state() {
            DiscoveryNode local =
                    new DiscoveryNode(
                            "local", OpenSearchTestCase.buildNewFakeTransportAddress(), Version.CURRENT);
            DiscoveryNode other =
                    new DiscoveryNode(
                            "other", OpenSearchTestCase.buildNewFakeTransportAddress(), Version.CURRENT);
            DiscoveryNodes nodes =
                    DiscoveryNodes.builder()
                            .add(local)
                            .add(other)
                            .localNodeId(local.getId())
                            .clusterManagerNodeId(this.elected.get() ? local.getId() : other.getId())
                            .build();
            return ClusterState.builder(new ClusterName("test")).nodes(nodes).build();
        }
    }

    private Detector detector(String ruleIndex, String ruleId) {
        Detector detector =
                TestHelpers.randomDetectorWithInputs(
                        List.of(
                                new DetectorInput(
                                        "input",
                                        List.of("wazuh-events-v5-test"),
                                        List.of(new DetectorRule(ruleId)),
                                        List.of())));
        detector.setRuleIndex(ruleIndex);
        return detector;
    }

    /**
     * Metadata with one query index behind {@code alias}, created with or without the lowercasing
     * chain.
     */
    private Metadata metadata(String alias, boolean caseInsensitive) {
        Settings.Builder settings =
                Settings.builder().put(IndexMetadata.SETTING_VERSION_CREATED, Version.CURRENT);
        try {
            Settings analysis =
                    Settings.builder()
                            .loadFromSource(RuleTopicIndices.ruleTopicIndexSettings(), XContentType.JSON)
                            .build()
                            .filter(key -> key.startsWith("analysis."))
                            .filter(
                                    key ->
                                            caseInsensitive || !key.startsWith("analysis.normalizer.rule_ci_normalizer"));
            settings.put(analysis).normalizePrefix("index.");
        } catch (Exception e) {
            throw new AssertionError(e);
        }
        IndexMetadata index =
                IndexMetadata.builder(alias + "-000001")
                        .settings(settings)
                        .numberOfShards(1)
                        .numberOfReplicas(0)
                        .putAlias(AliasMetadata.builder(alias).build())
                        .build();
        return Metadata.builder().put(index, false).build();
    }
}
