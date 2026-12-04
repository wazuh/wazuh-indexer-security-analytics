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

import org.apache.lucene.index.IndexWriter;
import org.opensearch.Version;
import org.opensearch.cluster.metadata.AliasMetadata;
import org.opensearch.cluster.metadata.ComposableIndexTemplate;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.metadata.Template;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.securityanalytics.config.monitors.DetectorMonitorConfig;
import org.opensearch.test.OpenSearchTestCase;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Pins the analysis settings every detector query index inherits.
 *
 * <p>These assertions exist because nothing used to check them, and this analysis chain has been
 * the reason rules that looked fine in logtest produced no finding — once for values containing a
 * space, once for values differing only in case (both fixed, and guarded below). A change here
 * silently changes what every deployed detector matches, so it should have to break a test first.
 *
 * <p>The logtest percolator index inherits these very settings by matching the same index template
 * pattern, so these assertions cover both evaluation paths at once.
 */
public class RuleTopicIndicesTests extends OpenSearchTestCase {

    private Settings settings() throws Exception {
        return Settings.builder()
                .loadFromSource(RuleTopicIndices.ruleTopicIndexSettings(), XContentType.JSON)
                .build();
    }

    public void testRuleAnalyzerIsNotTokenized() throws Exception {
        // A compiled Sigma query matches a whole field value, so the analyzer must not split it.
        assertEquals("keyword", settings().get("analysis.analyzer.rule_analyzer.tokenizer"));
    }

    public void testWhitespacePlaceholderIsStillReversed() throws Exception {
        // Guards the earlier fix: values containing a space are compiled with a _ws_ placeholder.
        assertEquals(
                List.of("rule_ws_filter"),
                settings().getAsList("analysis.analyzer.rule_analyzer.char_filter"));
        assertEquals(
                List.of("rule_ws_filter"),
                settings().getAsList("analysis.normalizer.rule_ws_normalizer.char_filter"));
        assertEquals("pattern_replace", settings().get("analysis.char_filter.rule_ws_filter.type"));
        assertEquals(" ", settings().get("analysis.char_filter.rule_ws_filter.replacement"));
    }

    public void testRuleAnalyzerTermAlwaysFitsInALuceneTerm() throws Exception {
        // rule_analyzer makes a whole text or match_only_text value one term, and a term over
        // IndexWriter.MAX_TERM_LENGTH bytes makes the percolate search fail for the whole batch.
        // truncate counts UTF-16 code units, and none encodes to more than 3 UTF-8 bytes.
        assertEquals(
                List.of("rule_term_limit_filter"),
                settings().getAsList("analysis.analyzer.rule_analyzer.filter"));
        assertEquals("truncate", settings().get("analysis.filter.rule_term_limit_filter.type"));

        int length = settings().getAsInt("analysis.filter.rule_term_limit_filter.length", -1);
        assertTrue(
                "a truncated term must fit in a Lucene term", length * 3 <= IndexWriter.MAX_TERM_LENGTH);
        assertTrue(
                "the limit should keep as much of the value as fits",
                (length + 1) * 3 > IndexWriter.MAX_TERM_LENGTH);
    }

    public void testQueryIndexFieldOverridesUseTheAnalysisChains() {
        // WCS string fields are keyword, so the normalizer is the chain that applies to almost every
        // real rule; text fields get the analyzer. LogtestQueryIndex copies both onto its own fields.
        Map<String, Map<String, String>> overrides = DetectorMonitorConfig.getRuleIndexMappingsByType();

        assertEquals("rule_ci_analyzer", overrides.get("text").get("analyzer"));
        assertEquals("rule_ci_normalizer", overrides.get("keyword").get("normalizer"));
    }

    public void testStringFieldsAreLowercasedAndKeepACasedSubField() throws Exception {
        // Sigma matches strings whatever their case: the field the rules match by default is
        // lowercased, and the cased modifier and |re match a sub-field that keeps the case.
        assertEquals(
                List.of("lowercase"),
                settings().getAsList("analysis.normalizer.rule_ci_normalizer.filter"));
        assertEquals(
                List.of("rule_ws_filter"),
                settings().getAsList("analysis.normalizer.rule_ci_normalizer.char_filter"));
        // Lowercase first, so the truncated term still fits once lowercasing changed its length.
        assertEquals(
                List.of("lowercase", "rule_term_limit_filter"),
                settings().getAsList("analysis.analyzer.rule_ci_analyzer.filter"));
        assertEquals("keyword", settings().get("analysis.analyzer.rule_ci_analyzer.tokenizer"));
        // The case-preserving chains are the ones fields used before, and they stay as they were.
        assertTrue(settings().getAsList("analysis.normalizer.rule_ws_normalizer.filter").isEmpty());

        Map<String, Map<String, String>> overrides = DetectorMonitorConfig.getRuleIndexMappingsByType();
        assertEquals("rule_ws_normalizer", overrides.get("keyword").get("fields.cased.normalizer"));
        assertEquals("rule_analyzer", overrides.get("text").get("fields.cased.analyzer"));
        assertEquals("rule_analyzer", overrides.get("match_only_text").get("fields.cased.analyzer"));
    }

    public void testAnIndexWithoutTheLowercasingChainPredatesCaseInsensitiveMatching()
            throws Exception {
        Settings current = Settings.builder().put(settings()).build();
        Settings before =
                current.filter(key -> !key.startsWith("analysis.normalizer.rule_ci_normalizer"));

        // An index's settings carry the template's analysis under the index. prefix.
        assertTrue(
                DetectorMonitorConfig.hasCaseInsensitiveAnalysis(
                        Settings.builder().put(current).normalizePrefix("index.").build()));
        assertFalse(
                DetectorMonitorConfig.hasCaseInsensitiveAnalysis(
                        Settings.builder().put(before).normalizePrefix("index.").build()));
    }

    public void testMatchOnlyTextFieldsAreAnalyzedLikeEveryOtherRuleField() {
        // The WCS maps every unbounded string field (process.command_line, url.*, message) as
        // match_only_text to escape ignore_above: 1024. With no override the query index tokenizes
        // it with the standard analyzer, and a compiled `|contains` query matches nothing: the
        // failure is silent, so only this assertion and the percolation IT stand between that
        // mapping choice and detection quietly going dark on the process_creation rule family.
        Map<String, Map<String, String>> overrides = DetectorMonitorConfig.getRuleIndexMappingsByType();

        assertEquals("rule_ci_analyzer", overrides.get("match_only_text").get("analyzer"));
    }

    public void testEveryStringTypeTheWcsCanEmitHasAnOverride() {
        // A WCS string field is keyword, match_only_text or text. Anything the generator can emit
        // and this map does not cover is a field no rule can match.
        Map<String, Map<String, String>> overrides = DetectorMonitorConfig.getRuleIndexMappingsByType();

        assertEquals(Set.of("keyword", "match_only_text", "text"), overrides.keySet());
    }

    public void testAPreviousVersionTemplateIsNotCurrent() throws Exception {
        // After an upgrade the template in the cluster can still be the previous version's: log test
        // must put the current one before it creates its index from it.
        Settings current = this.settings();
        Settings previous =
                current.filter(key -> !key.startsWith("analysis.normalizer.rule_ci_normalizer"));

        assertTrue(RuleTopicIndices.isCurrent(RuleTopicIndicesTests.template(current)));
        assertFalse(RuleTopicIndices.isCurrent(RuleTopicIndicesTests.template(previous)));
        assertFalse(RuleTopicIndices.isCurrent(null));
    }

    private static ComposableIndexTemplate template(Settings settings) {
        return new ComposableIndexTemplate(
                List.of(".opensearch-sap-*-detectors-queries*"),
                new Template(settings, null, null),
                null,
                500L,
                null,
                null);
    }

    public void testADetectorQueryIndexWithoutTheLowercasingChainPredatesCaseInsensitiveMatching()
            throws Exception {
        // A detector update moves such a detector to a new query index: its analysis cannot change.
        String alias = ".opensearch-sap-test-detectors-queries-optimized-1";

        assertTrue(
                DetectorMonitorConfig.predatesCaseInsensitiveMatching(
                        RuleTopicIndicesTests.metadata(alias, this.settings(), false), alias));
        assertFalse(
                DetectorMonitorConfig.predatesCaseInsensitiveMatching(
                        RuleTopicIndicesTests.metadata(alias, this.settings(), true), alias));
        // An alias that resolves to nothing is created from the current template.
        assertFalse(
                DetectorMonitorConfig.predatesCaseInsensitiveMatching(Metadata.builder().build(), alias));
    }

    /**
     * Metadata with one query index behind {@code alias}, created from the template's analysis with
     * or without the lowercasing chain.
     */
    private static Metadata metadata(String alias, Settings template, boolean caseInsensitive) {
        Settings analysis =
                template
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
        return Metadata.builder().put(index, false).build();
    }
}
