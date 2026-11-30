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

import org.opensearch.Version;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.securityanalytics.TestHelpers;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.model.DetectorRule;
import org.opensearch.test.OpenSearchTestCase;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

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

    public void testAStandardDetectorIsLeftToTheContentManager() {
        // The content manager rebuilds the standard detectors when it loads the standard content.
        String alias = ".opensearch-sap-test-detectors-queries-optimized-stale";
        Detector detector = this.detector(alias, "rule-1");
        detector.setSource(Detector.STANDARD_SOURCE);

        assertFalse(
                RuleQueryUpgrade.needsRebuild(detector, Set.of("rule-1"), this.metadata(alias, false)));
    }

    public void testTheUpgradeWaitsForEveryNodeThatRunsThePlugin() {
        assertTrue(RuleQueryUpgrade.sameVersionEverywhere("5.1.0.0", List.of("5.1.0.0", "5.1.0.0")));
        // A node still on the previous version cannot read a monitor rebuilt with the new mappings.
        assertFalse(RuleQueryUpgrade.sameVersionEverywhere("5.1.0.0", List.of("5.1.0.0", "5.0.0.0")));
        // A client or coordinating-only node without the plugin runs no detector.
        assertTrue(RuleQueryUpgrade.sameVersionEverywhere("5.1.0.0", Arrays.asList("5.1.0.0", null)));
        assertFalse(RuleQueryUpgrade.sameVersionEverywhere(null, List.of("5.1.0.0")));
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
