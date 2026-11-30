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
package org.opensearch.securityanalytics.config.monitors;

import org.opensearch.cluster.metadata.IndexAbstraction;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.common.settings.Settings;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

public class DetectorMonitorConfig {

    public static final String OPENSEARCH_SAP_RULE_INDEX_TEMPLATE =
            ".opensearch-sap-detectors-queries-index-template";

    /**
     * The sub-field that keeps the case of a value in the query index. Rules match the field itself,
     * lowercased, unless they ask for the case: the {@code cased} modifier and {@code |re} match this
     * sub-field ({@code field.cased}).
     */
    public static final String CASED_SUB_FIELD = "cased";

    /** Lowercases a keyword value, after turning the {@code _ws_} placeholder into a space. */
    public static final String CASE_INSENSITIVE_NORMALIZER = "rule_ci_normalizer";

    /**
     * Lowercases a text value kept whole, after turning the {@code _ws_} placeholder into a space.
     */
    public static final String CASE_INSENSITIVE_ANALYZER = "rule_ci_analyzer";

    /** The keyword normalizer of {@link #CASED_SUB_FIELD}, which keeps the case. */
    public static final String CASED_NORMALIZER = "rule_ws_normalizer";

    /** The text analyzer of {@link #CASED_SUB_FIELD}, which keeps the case. */
    public static final String CASED_ANALYZER = "rule_analyzer";

    private static final String ANALYZER = "analyzer";
    private static final String NORMALIZER = "normalizer";

    public static String getRuleIndex(String logType) {
        return String.format(Locale.getDefault(), ".opensearch-sap-%s-detectors-queries", logType);
    }

    public static String getRuleIndexOptimized(String logType) {
        return String.format(
                Locale.getDefault(),
                ".opensearch-sap-%s-detectors-queries-optimized-%s",
                logType,
                UUID.randomUUID());
    }

    /**
     * Percolator index backing logtest rule evaluation for a log type.
     *
     * <p>Deliberately inside the {@code .opensearch-sap-*-detectors-queries*} pattern of {@link
     * #OPENSEARCH_SAP_RULE_INDEX_TEMPLATE}, so it inherits the very analysis settings a detector's
     * query index uses. That inheritance is what makes logtest and a deployed detector agree: same
     * compiler, same analyzers, same percolator — and it keeps agreeing when those settings change,
     * because there is no second copy to update.
     *
     * <p>Sharing the template pattern is safe in the other direction too: a detector's fan-out
     * searches the concrete query index names resolved from its monitor metadata, never a wildcard
     * ({@code TransportDocLevelMonitorFanOutAction#runPercolateQueryOnTransformedDocs}), so it can
     * never percolate against this index. Do not turn that into a wildcard.
     *
     * @param logType the integration's log type, already sanitized for use in an index name.
     * @return the logtest percolator index name.
     */
    public static String getLogtestRuleIndex(String logType) {
        return String.format(
                Locale.ROOT,
                ".opensearch-sap-%s-detectors-queries-logtest",
                logType.toLowerCase(Locale.ROOT));
    }

    public static String getAlertsIndex(String logType) {
        return String.format(Locale.getDefault(), ".opensearch-sap-%s-alerts", logType);
    }

    public static String getAlertsHistoryIndex(String logType) {
        return String.format(Locale.getDefault(), ".opensearch-sap-%s-alerts-history", logType);
    }

    public static String getAlertsHistoryIndexPattern(String logType) {
        return String.format(
                Locale.getDefault(), "<.opensearch-sap-%s-alerts-history-{now/d}-1>", logType);
    }

    public static String getAllAlertsIndicesPattern(String logType) {
        return String.format(Locale.getDefault(), ".opensearch-sap-%s-alerts*", logType);
    }

    public static String getFindingsIndexPattern(String logType) {
        return String.format(Locale.getDefault(), "<.opensearch-sap-%s-findings-{now/d}-1>", logType);
    }

    public static String getFindingsIndex(String logType) {
        return String.format(Locale.getDefault(), ".opensearch-sap-%s-findings", logType);
    }

    public static String getAllFindingsIndicesPattern(String logType) {
        return String.format(Locale.getDefault(), ".opensearch-sap-%s-findings*", logType);
    }

    public static String getWazuhFindingsIndex(String logType) {
        return String.format(Locale.getDefault(), "wazuh-findings-v5-%s", logType);
    }

    public static String getWazuhFindingsIndexPattern(String logType) {
        return String.format(Locale.getDefault(), "<wazuh-findings-v5-%s-{now/d}-1>", logType);
    }

    public static String getAllWazuhFindingsIndicesPattern(String logType) {
        return String.format(Locale.getDefault(), "wazuh-findings-v5-%s-*", logType);
    }

    /**
     * Analysis overrides applied to the query index copy of every source field, keyed by the source
     * field's type. The chains are defined in {@code mappings/detector-settings.json}: {@code text}
     * and {@code match_only_text} fields get the {@code rule_ci_analyzer}, {@code keyword} fields the
     * {@code rule_ci_normalizer}. Every WCS string field is one of those three types, so a type
     * missing from this map is a type whose fields no {@code |contains} rule can match.
     *
     * <p>Both chains lowercase, because Sigma matches strings whatever their case. Lowercasing the
     * field lowercases the compiled value as well, which the query parser runs through the same
     * analysis, so {@code -encodedcommand} matches {@code -EncodedCommand} as plain terms and
     * wildcards, without a regular expression per value. The {@code cased} modifier and {@code |re}
     * need the case, so each type also configures a {@link #CASED_SUB_FIELD} sub-field ({@code
     * fields.cased.<parameter>}) with the case-preserving {@code rule_analyzer} or {@code
     * rule_ws_normalizer}. Alerting adds it only to the fields a query names with it.
     *
     * <p>All chains share the {@code rule_ws_filter} char_filter and leave the value whole (the
     * analyzers tokenize with {@code keyword}), which is what makes a compiled Sigma query comparable
     * against a whole field value.
     *
     * <p>A whole value is one term, and Lucene refuses a term longer than 32766 UTF-8 bytes. A {@code
     * keyword} field never reaches that limit because the WCS declares {@code ignore_above}, but
     * {@code text} and {@code match_only_text} fields have no such bound. When a document holding
     * such a value is percolated, the search fails for every document of the batch. So both analyzers
     * end with {@code rule_term_limit_filter}, which truncates the term to 10922 characters. The
     * filter counts UTF-16 code units, and none encodes to more than 3 UTF-8 bytes, so 10922 is the
     * longest length that always fits. A rule only sees the first 10922 characters of such a field.
     *
     * <p>These overrides decide how a compiled Sigma query is compared against a document, so
     * whatever they contain applies identically to a deployed detector and to logtest, which copies
     * them onto its own percolator index. They apply only to the query index copy of a field; the
     * events stream keeps its own mapping, so word-level search over {@code message} is unaffected.
     *
     * @return field properties to merge into the query index mapping, keyed by source field type.
     */
    public static Map<String, Map<String, String>> getRuleIndexMappingsByType() {
        HashMap<String, Map<String, String>> fieldMappingProperties = new HashMap<>();
        fieldMappingProperties.put("text", DetectorMonitorConfig.analyzed());
        // WCS string fields are mapped as `keyword`, not `text`. Attach a normalizer that
        // reuses the `rule_ws_filter` char_filter so the `_ws_` whitespace placeholder in compiled
        // Sigma queries is reversed to a space on keyword fields too; without this, any rule whose
        // match value contains a space (e.g. "Microsoft Intune") never matches and no finding fires.
        HashMap<String, String> keywordProperties = new HashMap<>();
        keywordProperties.put(NORMALIZER, CASE_INSENSITIVE_NORMALIZER);
        keywordProperties.put(DetectorMonitorConfig.subFieldParameter(NORMALIZER), CASED_NORMALIZER);
        fieldMappingProperties.put("keyword", keywordProperties);
        // The WCS maps every unbounded string field (process.command_line, url.*, message,
        // registry.data.strings, ...) as `match_only_text`, because `keyword` drops anything past
        // ignore_above: 1024 from the index. Without an override, that field is tokenized by the
        // standard analyzer in the query index and neither shape SigmaString.convert() emits agrees
        // with it any more: `field: *a\ b*` finds no single token holding a space, and
        // `field: "a_ws_b"` analyzes to a token the document never produced. `rule_analyzer`
        // tokenizes with `keyword`, so the field stays one whole-value token and matches exactly as
        // it did under `keyword` + `rule_ws_normalizer`, with a ceiling of 10922 characters instead
        // of 1024 (see the Javadoc above).
        fieldMappingProperties.put("match_only_text", DetectorMonitorConfig.analyzed());
        return fieldMappingProperties;
    }

    /**
     * Applies the overrides of a field's type to its query index mapping, the way alerting does for a
     * detector's query index: the field's own analysis and, when asked, the {@link #CASED_SUB_FIELD}
     * sub-field with the type of the field and its {@code ignore_above}.
     *
     * @param fieldProps the mapping of one field, changed in place.
     * @param withCasedSubField whether to add the case-preserving sub-field.
     */
    @SuppressWarnings("unchecked")
    public static void applyRuleIndexMapping(
            Map<String, Object> fieldProps, boolean withCasedSubField) {
        Object type = fieldProps.get("type");
        Map<String, String> overrides =
                type == null
                        ? null
                        : DetectorMonitorConfig.getRuleIndexMappingsByType().get(type.toString());
        if (overrides == null) {
            return;
        }
        String subFieldPrefix = "fields." + CASED_SUB_FIELD + ".";
        Map<String, Object> casedField = new HashMap<>();
        overrides.forEach(
                (key, value) -> {
                    if (key.startsWith(subFieldPrefix)) {
                        casedField.put(key.substring(subFieldPrefix.length()), value);
                    } else {
                        fieldProps.put(key, value);
                    }
                });
        if (!withCasedSubField || casedField.isEmpty()) {
            return;
        }
        casedField.put("type", type);
        if (fieldProps.containsKey("ignore_above")) {
            casedField.put("ignore_above", fieldProps.get("ignore_above"));
        }
        Map<String, Object> fields =
                fieldProps.get("fields") instanceof Map
                        ? new HashMap<>((Map<String, Object>) fieldProps.get("fields"))
                        : new HashMap<>();
        fields.put(CASED_SUB_FIELD, casedField);
        fieldProps.put("fields", fields);
    }

    /**
     * The overrides of a type analyzed with an analyzer: {@code text} and {@code match_only_text}.
     */
    private static Map<String, String> analyzed() {
        HashMap<String, String> properties = new HashMap<>();
        properties.put(ANALYZER, CASE_INSENSITIVE_ANALYZER);
        properties.put(DetectorMonitorConfig.subFieldParameter(ANALYZER), CASED_ANALYZER);
        return properties;
    }

    /** The key that sets {@code parameter} on the {@link #CASED_SUB_FIELD} sub-field. */
    private static String subFieldParameter(String parameter) {
        return "fields." + CASED_SUB_FIELD + "." + parameter;
    }

    /**
     * Whether an index has the analysis that matching whatever the case needs.
     *
     * <p>A query index takes its analysis from the template when it is created, and analysis cannot
     * change on an existing index. One created before rules matched whatever their case has no {@link
     * #CASE_INSENSITIVE_NORMALIZER}, and a mapping that names it is refused there.
     *
     * @param settings the settings of the index.
     * @return true when the index defines the case-insensitive analysis.
     */
    public static boolean hasCaseInsensitiveAnalysis(Settings settings) {
        return settings.get("index.analysis.normalizer." + CASE_INSENSITIVE_NORMALIZER + ".type")
                != null;
    }

    /**
     * Whether a detector query index was created before rules matched whatever their case: one of its
     * backing indices lacks the case-insensitive analysis. An alias that resolves to no index is
     * current, since alerting creates it from the current template.
     *
     * @param metadata the cluster metadata.
     * @param ruleIndex the query index alias of a detector.
     * @return true when the detector must move to a new query index.
     */
    public static boolean predatesCaseInsensitiveMatching(Metadata metadata, String ruleIndex) {
        IndexAbstraction abstraction =
                ruleIndex == null ? null : metadata.getIndicesLookup().get(ruleIndex);
        return abstraction != null
                && abstraction.getIndices().stream()
                        .anyMatch(
                                index -> !DetectorMonitorConfig.hasCaseInsensitiveAnalysis(index.getSettings()));
    }

    public static class MonitorConfig {
        private final String alertsIndex;
        private final String alertsHistoryIndex;
        private final String alertsHistoryIndexPattern;
        private final String allAlertsIndicesPattern;
        private final String findingIndex;
        private final String findingsIndexPattern;
        private final String allFindingsIndicesPattern;
        private final String ruleIndex;

        private MonitorConfig(
                String alertsIndex,
                String alertsHistoryIndex,
                String alertsHistoryIndexPattern,
                String allAlertsIndicesPattern,
                String findingsIndex,
                String findingsIndexPattern,
                String allFindingsIndicesPattern,
                String ruleIndex) {
            this.alertsIndex = alertsIndex;
            this.alertsHistoryIndex = alertsHistoryIndex;
            this.alertsHistoryIndexPattern = alertsHistoryIndexPattern;
            this.allAlertsIndicesPattern = allAlertsIndicesPattern;
            this.findingIndex = findingsIndex;
            this.findingsIndexPattern = findingsIndexPattern;
            this.allFindingsIndicesPattern = allFindingsIndicesPattern;
            this.ruleIndex = ruleIndex;
        }

        public String getAlertsIndex() {
            return alertsIndex;
        }

        public String getAlertsHistoryIndex() {
            return alertsHistoryIndex;
        }

        public String getAlertsHistoryIndexPattern() {
            return alertsHistoryIndexPattern;
        }

        public String getAllAlertsIndicesPattern() {
            return allAlertsIndicesPattern;
        }

        public String getFindingsIndex() {
            return findingIndex;
        }

        public String getFindingsIndexPattern() {
            return findingsIndexPattern;
        }

        public String getAllFindingsIndicesPattern() {
            return allFindingsIndicesPattern;
        }

        public String getRuleIndex() {
            return ruleIndex;
        }
    }
}
