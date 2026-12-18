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
package org.opensearch.securityanalytics.rules.objects;

import org.apache.commons.lang3.tuple.Pair;
import org.opensearch.securityanalytics.rules.aggregation.AggregationItem;
import org.opensearch.securityanalytics.rules.condition.ConditionAND;
import org.opensearch.securityanalytics.rules.condition.ConditionItem;
import org.opensearch.securityanalytics.rules.condition.ConditionNOT;
import org.opensearch.securityanalytics.rules.condition.ConditionOR;
import org.opensearch.securityanalytics.rules.exceptions.SigmaConditionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaDetectionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaModifierError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaRegularExpressionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.util.List;
import java.util.Map;

public class SigmaConditionTests extends OpenSearchTestCase {

    private static SigmaDetections detections(String... names)
            throws SigmaDetectionError,
                    SigmaModifierError,
                    SigmaValueError,
                    SigmaRegularExpressionError,
                    SigmaConditionError {
        Map<String, Object> detectionMap = new java.util.LinkedHashMap<>();
        for (String name : names) {
            detectionMap.put(name, Map.of("field", "value"));
        }
        detectionMap.put("condition", names[0]);
        return SigmaDetections.fromDict(detectionMap);
    }

    private static SigmaDetections detectionsWithCondition(String condition, String... names)
            throws SigmaDetectionError,
                    SigmaModifierError,
                    SigmaValueError,
                    SigmaRegularExpressionError,
                    SigmaConditionError {
        Map<String, Object> detectionMap = new java.util.LinkedHashMap<>();
        for (String name : names) {
            detectionMap.put(name, Map.of("field", "value"));
        }
        detectionMap.put("condition", condition);
        return SigmaDetections.fromDict(detectionMap);
    }

    private static ConditionItem parse(String condition, String... identifiers)
            throws SigmaDetectionError,
                    SigmaModifierError,
                    SigmaValueError,
                    SigmaRegularExpressionError,
                    SigmaConditionError {
        SigmaDetections dets = detectionsWithCondition(condition, identifiers);
        SigmaCondition sigmaCondition = new SigmaCondition(condition, dets);
        Pair<ConditionItem, ?> result = sigmaCondition.parsed();
        return result.getLeft();
    }

    // --- AND operator ---

    public void testAndLowercaseIsAccepted() throws Exception {
        ConditionItem item = parse("sel1 and sel2", "sel1", "sel2");
        assertNotNull(item);
        assertSame(ConditionAND.class, item.getClass());
    }

    public void testAndUppercaseIsAccepted() throws Exception {
        ConditionItem item = parse("sel1 AND sel2", "sel1", "sel2");
        assertNotNull(item);
        assertSame(ConditionAND.class, item.getClass());
    }

    public void testAndMixedCaseIsAccepted() throws Exception {
        ConditionItem item = parse("sel1 And sel2", "sel1", "sel2");
        assertNotNull(item);
        assertSame(ConditionAND.class, item.getClass());
    }

    // --- OR operator ---

    public void testOrLowercaseIsAccepted() throws Exception {
        ConditionItem item = parse("sel1 or sel2", "sel1", "sel2");
        assertNotNull(item);
        assertSame(ConditionOR.class, item.getClass());
    }

    public void testOrUppercaseIsAccepted() throws Exception {
        ConditionItem item = parse("sel1 OR sel2", "sel1", "sel2");
        assertNotNull(item);
        assertSame(ConditionOR.class, item.getClass());
    }

    public void testOrMixedCaseIsAccepted() throws Exception {
        ConditionItem item = parse("sel1 Or sel2", "sel1", "sel2");
        assertNotNull(item);
        assertSame(ConditionOR.class, item.getClass());
    }

    // --- NOT operator ---

    public void testNotLowercaseIsAccepted() throws Exception {
        ConditionItem item = parse("not sel1", "sel1");
        assertNotNull(item);
        assertSame(ConditionNOT.class, item.getClass());
    }

    public void testNotUppercaseIsAccepted() throws Exception {
        ConditionItem item = parse("NOT sel1", "sel1");
        assertNotNull(item);
        assertSame(ConditionNOT.class, item.getClass());
    }

    public void testNotMixedCaseIsAccepted() throws Exception {
        ConditionItem item = parse("Not sel1", "sel1");
        assertNotNull(item);
        assertSame(ConditionNOT.class, item.getClass());
    }

    // --- Chained operators ---

    public void testChainedUppercaseOperators() throws Exception {
        ConditionItem item = parse("sel1 AND sel2 OR NOT sel3", "sel1", "sel2", "sel3");
        assertNotNull(item);
    }

    public void testChainedMixedCaseOperators() throws Exception {
        ConditionItem item = parse("sel1 And sel2 Or Not sel3", "sel1", "sel2", "sel3");
        assertNotNull(item);
    }

    // --- Identifier names containing operator substrings are not mangled ---

    public void testIdentifierContainingAndSubstring() throws Exception {
        ConditionItem item = parse("android_sel AND norton_filter", "android_sel", "norton_filter");
        assertNotNull(item);
        assertSame(ConditionAND.class, item.getClass());
    }

    public void testIdentifierContainingOrSubstring() throws Exception {
        ConditionItem item = parse("selector OR oracle_filter", "selector", "oracle_filter");
        assertNotNull(item);
        assertSame(ConditionOR.class, item.getClass());
    }

    // --- Lowercase operators remain unaffected ---

    public void testLowercaseOperatorsUnchanged() throws Exception {
        ConditionItem andItem = parse("sel1 and sel2", "sel1", "sel2");
        ConditionItem andUpperItem = parse("sel1 AND sel2", "sel1", "sel2");
        assertSame(andItem.getClass(), andUpperItem.getClass());

        ConditionItem orItem = parse("sel1 or sel2", "sel1", "sel2");
        ConditionItem orUpperItem = parse("sel1 OR sel2", "sel1", "sel2");
        assertSame(orItem.getClass(), orUpperItem.getClass());

        ConditionItem notItem = parse("not sel1", "sel1");
        ConditionItem notUpperItem = parse("NOT sel1", "sel1");
        assertSame(notItem.getClass(), notUpperItem.getClass());
    }

    // --- Size limits ---

    /** {@code n} copies of {@code operand} joined by {@code operator}: {@code n - 1} operators. */
    private static String chain(String operand, String operator, int n) {
        return String.join(" " + operator + " ", java.util.Collections.nCopies(n, operand));
    }

    /**
     * The largest condition the limits allow, in the shape that recurses deepest: every level of
     * parentheses and every operator, with the {@code not}s nested inside the {@code and}s.
     */
    static String largestAcceptedCondition(String identifier) {
        int nesting = SigmaCondition.MAX_CONDITION_NESTING;
        // k "not x" joined by "and" is 2k - 1 operators; the outer "not" makes it 2k.
        int nots = SigmaCondition.MAX_CONDITION_OPERATORS / 2;
        return "(".repeat(nesting - 1)
                + "not ("
                + chain("not " + identifier, "and", nots)
                + ")"
                + ")".repeat(nesting - 1);
    }

    public void testConditionAtTheLimitsIsAccepted() throws Exception {
        String condition = largestAcceptedCondition("sel1");
        assertTrue(condition.length() <= SigmaCondition.MAX_CONDITION_LENGTH);

        ConditionItem item = parse(condition, "sel1");
        assertSame(ConditionNOT.class, item.getClass());
    }

    public void testConditionLongerThanTheLimitIsRefused() {
        String identifier = "s" + "x".repeat(SigmaCondition.MAX_CONDITION_LENGTH);
        SigmaConditionError e =
                assertThrows(SigmaConditionError.class, () -> parse(identifier, identifier));
        assertTrue(
                e.getMessage(),
                e.getMessage()
                        .contains(
                                (SigmaCondition.MAX_CONDITION_LENGTH + 1)
                                        + " characters long, more than the "
                                        + SigmaCondition.MAX_CONDITION_LENGTH));
    }

    public void testConditionNestedPastTheLimitIsRefused() {
        int levels = SigmaCondition.MAX_CONDITION_NESTING + 1;
        String condition = "(".repeat(levels) + "sel1 and sel2" + ")".repeat(levels);
        SigmaConditionError e =
                assertThrows(SigmaConditionError.class, () -> parse(condition, "sel1", "sel2"));
        assertTrue(
                e.getMessage(),
                e.getMessage().contains("more than " + SigmaCondition.MAX_CONDITION_NESTING + " levels"));
    }

    public void testClosingParenthesesDoNotOffsetTheNesting() {
        // A stray closing parenthesis must not let the opening ones that follow go uncounted.
        int levels = SigmaCondition.MAX_CONDITION_NESTING + 1;
        String condition = ")".repeat(levels) + "(".repeat(levels) + "sel1" + ")".repeat(levels);
        assertThrows(SigmaConditionError.class, () -> parse(condition, "sel1"));
    }

    public void testConditionWithTooManyOperatorsIsRefused() {
        int operators = SigmaCondition.MAX_CONDITION_OPERATORS + 1;
        String condition = chain("sel1", "or", operators + 1);
        assertTrue(condition.length() <= SigmaCondition.MAX_CONDITION_LENGTH);
        SigmaConditionError e = assertThrows(SigmaConditionError.class, () -> parse(condition, "sel1"));
        assertTrue(
                e.getMessage(),
                e.getMessage()
                        .contains(
                                operators
                                        + " logical operators, more than the "
                                        + SigmaCondition.MAX_CONDITION_OPERATORS));
    }

    public void testNegationChainPastTheLimitIsRefused() {
        String condition = "NOT ".repeat(SigmaCondition.MAX_CONDITION_OPERATORS + 1) + "sel1";
        assertThrows(SigmaConditionError.class, () -> parse(condition, "sel1"));
    }

    public void testOperatorWordsInsideIdentifiersAreNotCounted() throws Exception {
        // "and", "or" and "not" inside an identifier are not operators, and must not use up the limit.
        String condition = chain("sel_and_or_not", "or", SigmaCondition.MAX_CONDITION_OPERATORS + 1);
        assertNotNull(parse(condition, "sel_and_or_not"));
    }

    public void testOperatorWordsInsideHyphenatedNamesAndPatternsAreNotCounted() throws Exception {
        String condition = chain("sel-or", "or", SigmaCondition.MAX_CONDITION_OPERATORS + 1);
        assertNotNull(parse(condition, "sel-or"));
        condition = chain("1 of or*", "or", SigmaCondition.MAX_CONDITION_OPERATORS + 1);
        assertNotNull(parse(condition, "or_selection"));
        condition = chain("1 of OR", "or", SigmaCondition.MAX_CONDITION_OPERATORS + 1);
        assertNotNull(parse(condition, "OR"));
    }

    public void testStackOverflowWhileParsingIsReportedAsAConditionError() throws Exception {
        // A detection lookup that overflows stands in for a parse too deep for the stack: what
        // reaches the caller must be a condition error, never the StackOverflowError itself.
        SigmaDetections overflowing =
                new SigmaDetections(
                        detections("sel1", "sel2").getDetections(), java.util.List.of("sel1"), null) {
                    @Override
                    public Map<String, SigmaDetection> getDetections() {
                        throw new StackOverflowError();
                    }
                };
        SigmaCondition condition = new SigmaCondition("sel1 and sel2", overflowing);
        SigmaConditionError e = assertThrows(SigmaConditionError.class, condition::parsed);
        assertTrue(e.getMessage(), e.getMessage().contains("too deeply nested"));
    }

    // --- Syntax errors ---

    public void testMalformedConditionsAreRefusedWhenRead() {
        // Each of these used to be recovered from by the parser: an incomplete expression became an
        // empty node and a NullPointerException later, and extra text was silently dropped.
        List<String> malformed =
                List.of(
                        "sel1 and not",
                        "sel1 and",
                        "sel1 or",
                        "not",
                        "and sel1",
                        "",
                        "   ",
                        "( sel1",
                        "(sel1 or sel2",
                        "sel1 )",
                        "sel1 sel2",
                        "sel1 and sel2 sel1",
                        "sel1 and and sel2",
                        "sel1 & sel2",
                        "1 of");
        for (String condition : malformed) {
            SigmaConditionError e =
                    Assert.assertThrows(
                            condition,
                            SigmaConditionError.class,
                            () -> SigmaConditionTests.parse(condition, "sel1", "sel2"));
            Assert.assertTrue(
                    e.getMessage(),
                    e.getMessage().startsWith("Sigma condition '" + condition + "' is not valid: line 1:"));
        }
    }

    public void testSyntaxErrorNamesThePositionAndQuotesTheConditionAsWritten() throws Exception {
        SigmaDetections dets = SigmaConditionTests.detections("sel1", "sel2");
        SigmaConditionError e =
                Assert.assertThrows(
                        SigmaConditionError.class, () -> new SigmaCondition("sel1 AND NOT", dets));
        Assert.assertTrue(
                e.getMessage(),
                e.getMessage()
                        .startsWith(
                                "Sigma condition 'sel1 AND NOT' is not valid: line 1:12 mismatched input '<EOF>'"));
    }

    public void testMalformedAggregationsAreRefusedWhenRead() {
        List<String> malformed =
                List.of(
                        "sel1 | count( >",
                        "sel1 | count(field) > 5 junk",
                        "sel1 | count(field) > 5 | count(field) > 6",
                        "sel1 | ");
        for (String condition : malformed) {
            SigmaConditionError e =
                    Assert.assertThrows(
                            condition,
                            SigmaConditionError.class,
                            () -> SigmaConditionTests.parse(condition, "sel1"));
            Assert.assertTrue(e.getMessage(), e.getMessage().startsWith("Sigma aggregation '"));
        }
    }

    public void testValidAggregationIsParsed() throws Exception {
        SigmaDetections dets = SigmaConditionTests.detections("sel1");
        AggregationItem aggregation =
                new SigmaCondition("sel1 | count(field) by host > 5", dets).parsed().getRight();
        Assert.assertEquals("count", aggregation.getAggFunction());
        Assert.assertEquals("field", aggregation.getAggField());
        Assert.assertEquals("host", aggregation.getGroupByField());
        Assert.assertEquals(">", aggregation.getCompOperator());
        Assert.assertEquals(5.0, aggregation.getThreshold(), 0.0);
    }

    public void testAggregationFieldWithAnOperatorWordKeepsItsCase() throws Exception {
        SigmaDetections dets = SigmaConditionTests.detections("sel1");
        AggregationItem aggregation =
                new SigmaCondition("sel1 | count(process.OR) by NOT.host > 5", dets).parsed().getRight();
        Assert.assertEquals("process.OR", aggregation.getAggField());
        Assert.assertEquals("NOT.host", aggregation.getGroupByField());
    }

    // --- Identifiers ---

    public void testParenthesizedLoneIdentifierIsParsed() throws Exception {
        Assert.assertNotNull(SigmaConditionTests.parse("(sel1)", "sel1"));
        Assert.assertNotNull(SigmaConditionTests.parse("( 1 of sel* )", "sel1", "sel2"));
    }

    public void testHyphenatedIdentifierWithAnOperatorWordKeepsItsCase() throws Exception {
        ConditionItem item =
                SigmaConditionTests.parse(
                        "sel-NOT-admin AND NOT (OR-filter OR filter-AND)",
                        "sel-NOT-admin",
                        "OR-filter",
                        "filter-AND");
        Assert.assertSame(ConditionAND.class, item.getClass());
        Assert.assertSame(ConditionNOT.class, item.getArgs().get(1).getLeft().getLeft().getClass());
    }

    public void testOperatorsNextToParenthesesAndWhitespaceAreNormalized() throws Exception {
        Assert.assertSame(
                ConditionNOT.class, SigmaConditionTests.parse("NOT(sel1)", "sel1").getClass());
        Assert.assertSame(
                ConditionAND.class,
                SigmaConditionTests.parse("(sel1)AND(sel2)", "sel1", "sel2").getClass());
        Assert.assertSame(
                ConditionOR.class, SigmaConditionTests.parse("sel1\tOR\nsel2", "sel1", "sel2").getClass());
    }

    public void testHyphenatedIdentifiersAreParsed() throws Exception {
        Assert.assertNotNull(SigmaConditionTests.parse("sel-1", "sel-1"));
        ConditionItem item = SigmaConditionTests.parse("sel-1 and not sel2", "sel-1", "sel2");
        Assert.assertSame(ConditionAND.class, item.getClass());
    }

    public void testUndefinedDetectionInsideAnExpressionIsAConditionError() {
        for (String condition : List.of("sel1 and missing", "missing or sel1", "not missing")) {
            SigmaConditionError e =
                    Assert.assertThrows(
                            condition,
                            SigmaConditionError.class,
                            () -> SigmaConditionTests.parse(condition, "sel1"));
            Assert.assertTrue(
                    e.getMessage(), e.getMessage().contains("Detection 'missing' not defined in detections"));
        }
    }

    // --- Selectors ---

    private static void assertSelectorMatchesNothing(
            String condition, String selector, String... identifiers) {
        SigmaConditionError e =
                Assert.assertThrows(
                        condition,
                        SigmaConditionError.class,
                        () -> SigmaConditionTests.parse(condition, identifiers));
        Assert.assertEquals(
                condition, "Selector '" + selector + "' doesn't match any detection", e.getMessage());
    }

    public void testSelectorMatchingNoDetectionIsAConditionError() {
        for (String condition :
                List.of(
                        "1 of other*",
                        "(1 of other*)",
                        "not 1 of other*",
                        "sel1 and not 1 of other*",
                        "sel1 and not (1 of other*)",
                        "1 of other* | count(field) > 5")) {
            SigmaConditionTests.assertSelectorMatchesNothing(condition, "1 of other*", "sel1");
        }
        SigmaConditionTests.assertSelectorMatchesNothing("any of other*", "any of other*", "sel1");
        SigmaConditionTests.assertSelectorMatchesNothing(
                "sel1 or all of other*", "all of other*", "sel1");
        // Without a wildcard the pattern must match the whole name, and the case counts.
        SigmaConditionTests.assertSelectorMatchesNothing("1 of sel", "1 of sel", "sel1");
        SigmaConditionTests.assertSelectorMatchesNothing("1 of SEL*", "1 of SEL*", "sel1");
    }

    public void testSelectorPatternWithAnOperatorWordKeepsItsCase() throws Exception {
        ConditionItem item = SigmaConditionTests.parse("1 of OR*", "OR_selection");
        Assert.assertSame(ConditionOR.class, item.getClass());
        Assert.assertEquals(1, item.getArgs().size());
        item = SigmaConditionTests.parse("1 of OR or sel1", "OR", "sel1");
        Assert.assertSame(ConditionOR.class, item.getClass());
        Assert.assertSame(ConditionOR.class, item.getArgs().get(0).getLeft().getLeft().getClass());
        item = SigmaConditionTests.parse("any of Or*", "Or_selection");
        Assert.assertSame(ConditionOR.class, item.getClass());
        item = SigmaConditionTests.parse("all of *AND", "selectionAND", "filterAND");
        Assert.assertSame(ConditionAND.class, item.getClass());
        Assert.assertEquals(2, item.getArgs().size());
        // The error quotes the pattern as written.
        SigmaConditionTests.assertSelectorMatchesNothing("1 of OR*", "1 of OR*", "sel1");
        SigmaConditionTests.assertSelectorMatchesNothing("1 of NOT", "1 of NOT", "sel1");
    }

    public void testSelectorsThatMatchAreUnchanged() throws Exception {
        String[] identifiers = {"sel1", "sel2"};
        ConditionItem item = SigmaConditionTests.parse("1 of them", identifiers);
        Assert.assertSame(ConditionOR.class, item.getClass());
        Assert.assertEquals(2, item.getArgs().size());
        item = SigmaConditionTests.parse("all of them", identifiers);
        Assert.assertSame(ConditionAND.class, item.getClass());
        Assert.assertEquals(2, item.getArgs().size());
        item = SigmaConditionTests.parse("all of s*l*", identifiers);
        Assert.assertSame(ConditionAND.class, item.getClass());
        Assert.assertEquals(2, item.getArgs().size());
        item = SigmaConditionTests.parse("1 of sel1", identifiers);
        Assert.assertSame(ConditionOR.class, item.getClass());
        Assert.assertEquals(1, item.getArgs().size());
        item = SigmaConditionTests.parse("sel1 and not (1 of sel*)", identifiers);
        Assert.assertSame(ConditionAND.class, item.getClass());
        Assert.assertSame(ConditionNOT.class, item.getArgs().get(1).getLeft().getLeft().getClass());
    }

    // --- Repeated parses ---

    public void testConditionCanBeParsedMoreThanOnce() throws Exception {
        SigmaDetections dets = SigmaConditionTests.detections("sel1", "sel2");
        SigmaCondition condition = new SigmaCondition("sel1 and not sel2 | count(field) > 1", dets);
        for (int i = 0; i < 2; i++) {
            Pair<ConditionItem, AggregationItem> parsed = condition.parsed();
            Assert.assertSame(ConditionAND.class, parsed.getLeft().getClass());
            Assert.assertEquals("count", parsed.getRight().getAggFunction());
        }
    }
}
