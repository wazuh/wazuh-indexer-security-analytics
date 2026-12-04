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

import org.opensearch.securityanalytics.rules.objects.SigmaRule;
import org.opensearch.test.OpenSearchTestCase;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Pins which form of a field each kind of value is compiled against.
 *
 * <p>The query index lowercases every string field, which makes a plain value match whatever its
 * case, and keeps the case in the {@code cased} sub-field. So a value is compiled as before against
 * the field, unless it needs its case: the {@code cased} modifier and {@code |re}, which Sigma
 * defines as case-sensitive, match {@code field.cased}. {@code |re|i} goes back to the field.
 * Whether the forms then match is asserted against a real index by {@code QueryIndexFieldTypeIT}.
 */
public class CaseMatchingTests extends OpenSearchTestCase {

    public void testPlainValuesMatchTheLowercasedField() throws Exception {
        // The analysis lowercases the compiled value too, so the query keeps the value as written.
        assertEquals("process.name: \"PowerShell.exe\"", this.compile("process.name: PowerShell.exe"));
        assertEquals(
                "process.command_line: *\\-EncodedCommand*",
                this.compile("process.command_line|contains: -EncodedCommand"));
        assertEquals("process.name: Power*", this.compile("process.name|startswith: Power"));
        assertEquals("process.name: *.exe", this.compile("process.name|endswith: .exe"));
        assertEquals("process.name: Power*.exe", this.compile("process.name: Power*.exe"));
    }

    public void testCasedValuesMatchTheCasePreservingSubField() throws Exception {
        assertEquals(
                "process.name.cased: \"PowerShell.exe\"",
                this.compile("process.name|cased: PowerShell.exe"));
        assertEquals(
                "process.command_line.cased: *\\-EncodedCommand*",
                this.compile("process.command_line|contains|cased: -EncodedCommand"));
        // The modifier applies to the detection item, wherever it is written.
        assertEquals(
                "process.command_line.cased: *\\-EncodedCommand*",
                this.compile("process.command_line|cased|contains: -EncodedCommand"));
        assertEquals(
                "process.name.cased: Power*", this.compile("process.name|startswith|cased: Power"));
        assertEquals("process.name.cased: *.exe", this.compile("process.name|endswith|cased: .exe"));
    }

    public void testCasedAppliesToTheValuesOtherModifiersDerive() throws Exception {
        // windash builds new strings after `cased` ran on the original one.
        String query = this.compile("process.command_line|windash|contains|cased: -enc");
        assertEquals(
                "(process.command_line.cased: *\\-enc*) OR (process.command_line.cased: *\\/enc*)", query);
        // base64 encodes a cased value into a new string.
        assertEquals(
                "process.command_line.cased: *U2VjcmV0*",
                this.compile("process.command_line|cased|base64|contains: Secret"));
    }

    public void testANegatedCasedValueMatchesTheSubField() throws Exception {
        String query =
                this.compile(
                        "                sel:\n"
                                + "                    process.name: tool.exe\n"
                                + "                filter:\n"
                                + "                    process.command_line|contains|cased: Safe\n",
                        "sel and not filter");

        assertEquals(
                "(process.name: \"tool.exe\") AND ((NOT process.command_line.cased: *Safe*))", query);
    }

    public void testRegularExpressionsAreCaseSensitiveUnlessFlaggedI() throws Exception {
        assertEquals("process.name.cased: /.*(Tool).*/", this.compile("process.name|re: Tool"));
        assertEquals("process.name: /.*(Tool).*/", this.compile("process.name|re|i: Tool"));
        assertEquals("process.name: /.*(Tool).*/", this.compile("process.name|re|ignorecase: Tool"));
        // Lucene's dot already matches a line break, so the s flag changes nothing.
        assertEquals("process.name.cased: /.*(Tool).*/", this.compile("process.name|re|s: Tool"));
    }

    public void testTheMultilineFlagIsRefused() throws Exception {
        String error = this.compileError("process.name|re|m: ^Tool$");
        assertTrue(error, error.contains("'m' (multiline) flag"));
    }

    public void testInlineGroupsAreRefusedWithTheirName() throws Exception {
        String inline = this.compileError("process.name|re: (?i)tool");
        assertTrue(inline, inline.contains("'(?i)'"));
        assertTrue(inline, inline.contains("|re|i"));

        String nonCapturing = this.compileError("process.name|re: (?:a|b)c");
        assertTrue(nonCapturing, nonCapturing.contains("'(?:'"));

        // A question mark after a parenthesis inside a class, or after an escaped parenthesis, is a
        // literal and stays allowed.
        assertEquals("process.name.cased: /.*([(?]x).*/", this.compile("process.name|re: '[(?]x'"));
    }

    public void testModifiersOnTheWrongValueAreRefusedWithTheReason() throws Exception {
        // cased is for strings, and the regular expression flags only follow re.
        String number = this.compileError("event.code|cased: 4688");
        assertTrue(number, number.contains("The 'cased' modifier applies to strings, not to a number"));
        String regexp = this.compileError("process.name|re|cased: Tool");
        assertTrue(
                regexp,
                regexp.contains("not to a regular expression ('re' already matches with the case)"));
        String flag = this.compileError("process.name|i: Tool");
        assertTrue(
                flag,
                flag.contains(
                        "The 'i' flag applies to a regular expression: write it after 're', as in '|re|i'"));
        String flagFirst = this.compileError("process.name|i|re: Tool");
        assertTrue(flagFirst, flagFirst.contains("write it after 're'"));
    }

    public void testAKeywordCannotBeCased() throws Exception {
        // Refused when the rule is read, so the rule API answers 400 with the reason.
        SigmaRule rule =
                SigmaRule.fromYaml(
                        CaseMatchingTests.rule(
                                "                keywords:\n"
                                        + "                    '|cased':\n"
                                        + "                        - Secret\n",
                                "keywords"),
                        true);
        String errors =
                rule.getErrors().getErrors().stream()
                        .map(Throwable::getMessage)
                        .collect(Collectors.joining("; "));
        assertTrue(errors, errors.contains("'cased' modifier needs a field"));
    }

    public void testQueryFieldNamesNameTheFieldNotTheSubField() throws Exception {
        // Alerting maps the query index from these names; a sub-field is its field's.
        OSQueryBackend backend = new OSQueryBackend(Map.of(), false);
        backend.convertRule(
                SigmaRule.fromYaml(
                        CaseMatchingTests.rule(
                                "                sel:\n"
                                        + "                    process.name|cased: Tool.exe\n"
                                        + "                    process.command_line|re: Run\n",
                                "sel"),
                        true));

        assertEquals(Set.of("process.name", "process.command_line"), backend.getQueryFields().keySet());
    }

    public void testAnAggregationRuleKeepsTheFieldItRunsAgainst() throws Exception {
        // Its query runs against the event indices, which keep the case and have no sub-field.
        assertEquals(
                "process.name: /.*(Tool).*/", this.compile("process.name|re: Tool", "sel | count(*) > 5"));
    }

    private String compile(String selectionItem) throws Exception {
        return this.compile("                sel:\n                    " + selectionItem + "\n", "sel");
    }

    private String compile(String selectionItem, String condition) throws Exception {
        if (!selectionItem.startsWith(" ")) {
            return this.compile(
                    "                sel:\n                    " + selectionItem + "\n", condition);
        }
        SigmaRule rule = SigmaRule.fromYaml(CaseMatchingTests.rule(selectionItem, condition), true);
        if (rule.getErrors() != null && !rule.getErrors().getErrors().isEmpty()) {
            throw rule.getErrors().getErrors().get(0);
        }
        List<Object> queries = new OSQueryBackend(Map.of(), false).convertRule(rule);
        return queries.get(0).toString();
    }

    /** The messages of the errors the parser collects for a rule with this selection item. */
    private String compileError(String selectionItem) throws Exception {
        SigmaRule rule =
                SigmaRule.fromYaml(
                        CaseMatchingTests.rule(
                                "                sel:\n                    " + selectionItem + "\n", "sel"),
                        true);
        if (rule.getErrors() == null) {
            return "";
        }
        return rule.getErrors().getErrors().stream()
                .map(Throwable::getMessage)
                .collect(Collectors.joining("; "));
    }

    private static String rule(String detection, String condition) {
        return "            title: Case matching\n"
                + "            id: 11111111-2222-4333-8444-555555555555\n"
                + "            status: test\n"
                + "            level: low\n"
                + "            description: Case matching\n"
                + "            author: Test\n"
                + "            date: 2026/01/01\n"
                + "            logsource:\n"
                + "                category: test_category\n"
                + "                product: test_product\n"
                + "            detection:\n"
                + detection
                + "                condition: "
                + condition;
    }
}
