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
package org.opensearch.securityanalytics.rules.backend;

import org.apache.lucene.analysis.core.WhitespaceAnalyzer;
import org.apache.lucene.queryparser.classic.QueryParser;
import org.opensearch.common.xcontent.LoggingDeprecationHandler;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.securityanalytics.rules.objects.SigmaRule;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/**
 * Every rule of the Standard ruleset compiles, and every query it compiles to parses as a query
 * string, with the backend the content manager indexes rules with ({@code
 * WTransportIndexRuleAction}). A change to the rule compiler that breaks a Standard rule fails
 * here, not when the Standard content is loaded.
 *
 * <p>{@code rules/standard-rules.ndjson.gz} holds the Standard ruleset as Security Analytics stores
 * it: one JSON object per line with the {@code id}, the {@code category} and the Sigma text ({@code
 * rule}) of each rule, the {@code _id}, {@code rule.category} and {@code rule.rule} of the
 * documents of {@code .opensearch-sap-pre-packaged-rules-config} on an installation with the
 * Standard content.
 */
public class StandardRulesCompileTests extends OpenSearchTestCase {

    private static final String RULES = "/rules/standard-rules.ndjson.gz";

    /** The field a query string term without a field searches, as in the other backend tests. */
    private static final String DEFAULT_FIELD = "keywords_field";

    public void testEveryStandardRuleCompilesAndParses() throws IOException {
        List<Map<String, Object>> rules = StandardRulesCompileTests.standardRules();
        Assert.assertFalse("no Standard rules in " + RULES, rules.isEmpty());

        List<String> failures = new ArrayList<>();
        for (Map<String, Object> rule : rules) {
            String failure = StandardRulesCompileTests.compileAndParse((String) rule.get("rule"));
            if (failure != null) {
                failures.add(rule.get("id") + " (" + rule.get("category") + "): " + failure);
            }
        }

        Assert.assertTrue(
                failures.size()
                        + " of "
                        + rules.size()
                        + " Standard rules do not compile:\n"
                        + String.join("\n", failures),
                failures.isEmpty());
    }

    /**
     * Compiles a rule and parses each query it compiles to.
     *
     * @return why the rule fails, or null when it compiles and its queries parse.
     */
    private static String compileAndParse(String ruleText) {
        try {
            SigmaRule rule = SigmaRule.fromYaml(ruleText, true);
            if (rule.getErrors() != null && !rule.getErrors().getErrors().isEmpty()) {
                return "refused: " + rule.getErrors().getErrors();
            }
            List<Object> queries = new OSQueryBackend(Map.of(), false).convertRule(rule);
            if (queries.isEmpty()) {
                return "compiles to no query";
            }
            for (Object query : queries) {
                if (query instanceof OSQueryBackend.AggregationQueries) {
                    // An aggregation runs on the events, not through the query index.
                    continue;
                }
                QueryParser parser = new QueryParser(DEFAULT_FIELD, new WhitespaceAnalyzer());
                parser.setAllowLeadingWildcard(true);
                parser.parse(query.toString());
            }
            return null;
        } catch (Exception e) {
            return e.getClass().getSimpleName() + ": " + e.getMessage();
        }
    }

    /** The rules of {@link #RULES}, one map per rule. */
    private static List<Map<String, Object>> standardRules() throws IOException {
        List<Map<String, Object>> rules = new ArrayList<>();
        try (InputStream resource = StandardRulesCompileTests.class.getResourceAsStream(RULES)) {
            Assert.assertNotNull("missing test resource " + RULES, resource);
            // Closing the reader closes the GZIPInputStream, which releases its native Inflater.
            try (BufferedReader reader =
                    new BufferedReader(
                            new InputStreamReader(new GZIPInputStream(resource), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isBlank()) {
                        continue;
                    }
                    try (XContentParser parser =
                            XContentType.JSON
                                    .xContent()
                                    .createParser(
                                            NamedXContentRegistry.EMPTY, LoggingDeprecationHandler.INSTANCE, line)) {
                        rules.add(parser.map());
                    }
                }
            }
        }
        return rules;
    }
}
