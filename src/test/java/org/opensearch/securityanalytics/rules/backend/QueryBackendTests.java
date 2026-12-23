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

import org.opensearch.securityanalytics.rules.exceptions.CompositeSigmaErrors;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.securityanalytics.rules.objects.SigmaRule;
import org.opensearch.securityanalytics.rules.types.SigmaRegularExpression;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class QueryBackendTests extends OpenSearchTestCase {

    private static Map<String, String> testFieldMapping =
            Map.of(
                    "EventID", "event_uid",
                    "HiveName", "unmapped.HiveName",
                    "fieldB", "mappedB",
                    "fieldA1", "mappedA",
                    "creationTime", "timestamp");

    public void testBackendPipeline() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA: valueA\n"
                                        + "                    fieldB: valueB\n"
                                        + "                    fieldC: valueC\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(fieldA: \"valueA\") AND (mappedB: \"valueB\") AND (fieldC: \"valueC\")",
                queries.get(0).toString());
    }

    public void testBackendAndCustomPipeline() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: valueA\n"
                                        + "                    fieldB1: valueB\n"
                                        + "                    fieldC1: valueC\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: \"valueA\") AND (fieldB1: \"valueB\") AND (fieldC1: \"valueC\")",
                queries.get(0).toString());
    }

    public void testConvertValueStr() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: value\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: \"value\"", queries.get(0).toString());
    }

    public void testConvertValueStrStartsWith() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|startswith: \"value\"\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: value*", queries.get(0).toString());
    }

    public void testConvertValueStrStartsWithFurtherWildcard()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|startswith: \"va*lue\"\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: va*lue*", queries.get(0).toString());
    }

    public void testConvertValueStrEndsWith() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|endswith: \"value\"\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: *value", queries.get(0).toString());
    }

    public void testConvertValueStrEndsWithFurtherWildcard()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|endswith: \"va*lue\"\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: *va*lue", queries.get(0).toString());
    }

    public void testConvertValueStrContains() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|contains: \"value\"\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: *value*", queries.get(0).toString());
    }

    public void testConvertValueStrContainsFurtherWildcard()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|contains: \"va*lue\"\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: *va*lue*", queries.get(0).toString());
    }

    public void testConvertValueStrContainsWithWhitespace()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects contains with whitespace\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|contains: \"error due\"\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: *error\\ due*", queries.get(0).toString());
    }

    public void testConvertValueExpansionWithAll()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    CommandLine|windash|contains|all:\n"
                                        + "                    - -foo\n"
                                        + "                    - -bar\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "((CommandLine: *\\-foo*) OR (CommandLine: *\\/foo*)) AND ((CommandLine: *\\-bar*) OR (CommandLine: *\\/bar*))",
                queries.get(0).toString());
    }

    public void testConvertValueNum() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: 123\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: 123", queries.get(0).toString());
    }

    public void testConvertValueBool() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: true\n"
                                        + "                    fieldB1: false\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("(mappedA: true) AND (fieldB1: false)", queries.get(0).toString());
    }

    public void testConvertValueNull() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: null\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: (NOT [* TO *])", queries.get(0).toString());
    }

    public void testConvertValueRegex() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|re: pat.*tern\"foo\"bar\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: /.*(pat.*tern\\\"foo\\\"bar).*/", queries.get(0).toString());
    }

    public void testConvertValueRegexUnbound() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    \"|re\": pat.*tern\"foo\"bar\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("/.*(pat.*tern\\\"foo\\\"bar).*/", queries.get(0).toString());
    }

    public void testConvertValueCidrWildcardNone()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|cidr: 192.168.0.0/14\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("mappedA: \"192.168.0.0/14\"", queries.get(0).toString());
    }

    public void testConvertValueWideBase64Offset()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = this.testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 6c2e9a41-3f7d-4b58-9e1c-0a8d5f2b7c34\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|wide|base64offset|contains: ping\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: *cABpAG4AZw*) OR (mappedA: *AAaQBuAGcA*) OR (mappedA: *wAGkAbgBnA*)",
                queries.get(0).toString());
    }

    public void testConvertValueBase64WithSpace()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = this.testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 8d41f0c7-2b6e-4a93-b5d8-3e7c1a9f6024\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|wide|base64offset|contains: 'ping -n'\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: *cABpAG4AZwAgAC0Abg*) OR (mappedA: *AAaQBuAGcAIAAtAG4A*) OR (mappedA: *wAGkAbgBnACAALQBuA*)",
                queries.get(0).toString());
    }

    public void testConvertCompare() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA|lt: 123\n"
                                        + "                    fieldB|lte: 123\n"
                                        + "                    fieldC|gt: 123\n"
                                        + "                    fieldD|gte: 123\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(fieldA: {* TO 123}) AND (mappedB: [* TO 123]) AND (fieldC: {123 TO *}) AND (fieldD: [123 TO *])",
                queries.get(0).toString());
    }

    public void testConvertCompareDecimalAndLong()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = this.testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 2f7b9c13-6e4a-4d81-a05c-9b3e8d1f4a67\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|gte: 7.5\n"
                                        + "                    fieldB1|gte: 5000000000\n"
                                        + "                    fieldC1: 7.5\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: [7.5 TO *]) AND (fieldB1: [5000000000 TO *]) AND (fieldC1: 7.5)",
                queries.get(0).toString());
    }

    public void testConvertCompareStr() throws IOException {
        OSQueryBackend queryBackend = testBackend();
        assertThrows(
                CompositeSigmaErrors.class,
                () -> {
                    queryBackend.convertRule(
                            SigmaRule.fromYaml(
                                    "            title: Test\n"
                                            + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                            + "            status: test\n"
                                            + "            level: critical\n"
                                            + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                            + "            author: Florian Roth\n"
                                            + "            date: 2017/05/15\n"
                                            + "            logsource:\n"
                                            + "                category: test_category\n"
                                            + "                product: test_product\n"
                                            + "            detection:\n"
                                            + "                sel:\n"
                                            + "                    fieldA|lt: test\n"
                                            + "                condition: sel",
                                    false));
                });
    }

    public void testConvertOrInList() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: \n"
                                        + "                        - value1\n"
                                        + "                        - value2\n"
                                        + "                        - value4\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: \"value1\") OR (mappedA: \"value2\") OR (mappedA: \"value4\")",
                queries.get(0).toString());
    }

    public void testConvertOrInListWithWildcards()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: \n"
                                        + "                        - value1\n"
                                        + "                        - value2*\n"
                                        + "                        - val*ue3\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: \"value1\") OR (mappedA: value2*) OR (mappedA: val*ue3)",
                queries.get(0).toString());
    }

    public void testConvertOrInSeparate() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA1: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldA1: value2\n"
                                        + "                sel3:\n"
                                        + "                    fieldA1: value4\n"
                                        + "                condition: sel1 or sel2 or sel3",
                                false));
        Assert.assertEquals(
                "((mappedA: \"value1\") OR (mappedA: \"value2\")) OR (mappedA: \"value4\")",
                queries.get(0).toString());
    }

    public void testConvertOrInMixedKeywordField()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldB: value2\n"
                                        + "                sel3: value3\n"
                                        + "                condition: sel1 or sel2 or sel3",
                                false));
        Assert.assertEquals(
                "((fieldA: \"value1\") OR (mappedB: \"value2\")) OR (\"value3\")",
                queries.get(0).toString());
    }

    public void testConvertOrInMixedFields() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA1: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldB1: value2\n"
                                        + "                sel3:\n"
                                        + "                    fieldA1: value4\n"
                                        + "                condition: sel1 or sel2 or sel3",
                                false));
        Assert.assertEquals(
                "((mappedA: \"value1\") OR (fieldB1: \"value2\")) OR (mappedA: \"value4\")",
                queries.get(0).toString());
    }

    public void testConvertOrInUnallowedValueType()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: \n"
                                        + "                        - value1\n"
                                        + "                        - value2\n"
                                        + "                        - null\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: \"value1\") OR (mappedA: \"value2\") OR (mappedA: (NOT [* TO *]))",
                queries.get(0).toString());
    }

    public void testConvertOrInListNumbers() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: \n"
                                        + "                        - 1\n"
                                        + "                        - 2\n"
                                        + "                        - 4\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("(mappedA: 1) OR (mappedA: 2) OR (mappedA: 4)", queries.get(0).toString());
    }

    public void testConvertAndInList() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|all:\n"
                                        + "                        - value1\n"
                                        + "                        - value2\n"
                                        + "                        - value4\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(mappedA: \"value1\") AND (mappedA: \"value2\") AND (mappedA: \"value4\")",
                queries.get(0).toString());
    }

    public void testConvertUnboundValues() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                        - value1\n"
                                        + "                        - value2\n"
                                        + "                        - 123\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("(\"value1\") OR (\"value2\") OR (\"123\")", queries.get(0).toString());
    }

    public void testConvertInvalidUnboundBool() throws IOException {
        OSQueryBackend queryBackend = testBackend();
        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            queryBackend.convertRule(
                                    SigmaRule.fromYaml(
                                            "            title: Test\n"
                                                    + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                                    + "            status: test\n"
                                                    + "            level: critical\n"
                                                    + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                                    + "            author: Florian Roth\n"
                                                    + "            date: 2017/05/15\n"
                                                    + "            logsource:\n"
                                                    + "                category: test_category\n"
                                                    + "                product: test_product\n"
                                                    + "            detection:\n"
                                                    + "                sel: true\n"
                                                    + "                condition: sel",
                                            false));
                        });

        String expectedMessage = "Sigma rule must have a detection definitions";
        String actualMessage = exception.getErrors().get(0).getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testConvertInvalidCidr() throws IOException {
        OSQueryBackend queryBackend = testBackend();
        CompositeSigmaErrors exception =
                assertThrows(
                        CompositeSigmaErrors.class,
                        () -> {
                            queryBackend.convertRule(
                                    SigmaRule.fromYaml(
                                            "            title: Test\n"
                                                    + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                                    + "            status: test\n"
                                                    + "            level: critical\n"
                                                    + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                                    + "            author: Florian Roth\n"
                                                    + "            date: 2017/05/15\n"
                                                    + "            logsource:\n"
                                                    + "                category: test_category\n"
                                                    + "                product: test_product\n"
                                                    + "            detection:\n"
                                                    + "                sel: \n"
                                                    + "                \"|cidr\": 192.168.0/16\n"
                                                    + "                condition: sel",
                                            false));
                        });

        String expectedMessage = "Sigma rule must have a detection definitions";
        String actualMessage = exception.getErrors().get(0).getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testConvertAnd() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldC: value2\n"
                                        + "                condition: sel1 and sel2",
                                false));
        Assert.assertEquals("(fieldA: \"value1\") AND (fieldC: \"value2\")", queries.get(0).toString());
    }

    public void testConvertOr() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldC: value2\n"
                                        + "                condition: sel1 or sel2",
                                false));
        Assert.assertEquals("(fieldA: \"value1\") OR (fieldC: \"value2\")", queries.get(0).toString());
    }

    public void testConvertNot() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA: value1\n"
                                        + "                condition: not sel",
                                false));
        Assert.assertEquals("(NOT fieldA: \"value1\")", queries.get(0).toString());
    }

    public void testConvertNotWithParenthesis() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    Opcode: Info\n"
                                        + "                sel2:\n"
                                        + "                    Severity: value2\n"
                                        + "                condition: not (sel1 or sel2)",
                                false));
        Assert.assertEquals(
                "(((NOT Opcode: \"Info\") AND (NOT Severity: \"value2\")))", queries.get(0).toString());
    }

    public void testConvertNotComplicatedExpression()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                selection1:\n"
                                        + "                    CommandLine|endswith: '.cpl'\n"
                                        + "                filter:\n"
                                        + "                    CommandLine|contains:\n"
                                        + "                        - '\\System32\\'\n"
                                        + "                        - '%System%'\n"
                                        + "                fp1_igfx:\n"
                                        + "                    CommandLine|contains|all:\n"
                                        + "                        - 'regsvr32 '\n"
                                        + "                        - ' /s '\n"
                                        + "                        - 'igfxCPL.cpl'\n"
                                        + "                condition: selection1 and not filter and not fp1_igfx",
                                false));
        Assert.assertEquals(
                "((CommandLine: *.cpl) AND ((((NOT CommandLine: *\\\\System32\\\\*) AND "
                        + "(NOT CommandLine: *%System%*))))) AND ((((NOT CommandLine: *regsvr32\\ *) OR "
                        + "(NOT CommandLine: *\\ \\/s\\ *) OR (NOT CommandLine: *igfxCPL.cpl*))))",
                queries.get(0).toString());
    }

    public void testConvertNotWithAnd() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                selection:\n"
                                        + "                    EventType: SetValue\n"
                                        + "                    TargetObject|endswith: '\\Software\\Microsoft\\WAB\\DLLPath'\n"
                                        + "                filter:\n"
                                        + "                    Details: '%CommonProgramFiles%\\System\\wab32.dll'\n"
                                        + "                condition: selection and not filter",
                                false));
        Assert.assertEquals(
                "((EventType: \"SetValue\") AND (TargetObject: *\\\\Software\\\\Microsoft\\\\WAB\\\\DLLPath)) AND ((NOT Details: \"%CommonProgramFiles%\\\\System\\\\wab32.dll\"))",
                queries.get(0).toString());
    }

    public void testConvertNotWithOrAndList() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    field1: valueA1\n"
                                        + "                    field2: valueA2\n"
                                        + "                    field3: valueA3\n"
                                        + "                sel3:\n"
                                        + "                    - resp_mime_types|contains: 'dosexec'\n"
                                        + "                    - c-uri|endswith: '.exe'\n"
                                        + "                condition: not sel1 or sel3",
                                false));
        Assert.assertEquals(
                "((((NOT field1: \"valueA1\") OR (NOT field2: \"valueA2\") OR (NOT field3: \"valueA3\")))) OR ((resp_mime_types: *dosexec*) OR (c-uri: *.exe))",
                queries.get(0).toString());
    }

    public void testConvertNotWithNumAndBool() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    field1: 1\n"
                                        + "                sel2:\n"
                                        + "                    field2: true\n"
                                        + "                condition: not sel1 and not sel2",
                                false));
        Assert.assertEquals("((NOT field1: 1)) AND ((NOT field2: true))", queries.get(0).toString());
    }

    public void testConvertNotWithNull() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA: null\n"
                                        + "                sel2:\n"
                                        + "                    fieldB: true\n"
                                        + "                condition: not sel1",
                                false));
        Assert.assertEquals("(NOT fieldA: (NOT [* TO *]))", queries.get(0).toString());
    }

    public void testConvertNotWithKeywords() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldB: value2\n"
                                        + "                keywords:\n"
                                        + "                     - test1\n"
                                        + "                     - 123\n"
                                        + "                condition: not keywords",
                                false));
        Assert.assertEquals("(((NOT \"test1\") AND (NOT \"123\")))", queries.get(0).toString());
    }

    public void testConvertPrecedence() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldB: value2\n"
                                        + "                sel3:\n"
                                        + "                    fieldC: value4\n"
                                        + "                sel4:\n"
                                        + "                    fieldD: value5\n"
                                        + "                condition: (sel1 or sel2) and not (sel3 and sel4)",
                                false));
        Assert.assertEquals(
                "((fieldA: \"value1\") OR (mappedB: \"value2\")) AND ((((NOT fieldC: \"value4\") OR (NOT fieldD: \"value5\"))))",
                queries.get(0).toString());
    }

    public void testConvertMultiConditions() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA: value1\n"
                                        + "                sel2:\n"
                                        + "                    fieldC: value2\n"
                                        + "                condition:\n"
                                        + "                    - sel1\n"
                                        + "                    - sel2",
                                false));
        Assert.assertEquals("fieldA: \"value1\"", queries.get(0).toString());
        Assert.assertEquals("fieldC: \"value2\"", queries.get(1).toString());
    }

    public void testConvertListCidrWildcardNone()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = new OSQueryBackend(null, false);
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel: \n"
                                        + "                    fieldA|cidr:\n"
                                        + "                        - 192.168.0.0/14\n"
                                        + "                        - 10.10.10.0/24\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(fieldA: \"192.168.0.0/14\") OR (fieldA: \"10.10.10.0/24\")", queries.get(0).toString());
    }

    public void testConvertNetworkRule() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                selection_webdav:\n"
                                        + "                    - c-useragent|contains: 'WebDAV'\n"
                                        + "                    - c-uri|contains: 'webdav'\n"
                                        + "                selection_executable:\n"
                                        + "                    - resp_mime_types|contains: 'dosexec'\n"
                                        + "                    - c-uri|endswith: '.exe'\n"
                                        + "                condition: selection_webdav and selection_executable",
                                false));
        Assert.assertEquals(
                "((c-useragent: *WebDAV*) OR (c-uri: *webdav*)) AND ((resp_mime_types: *dosexec*) OR (c-uri: *.exe))",
                queries.get(0).toString());
    }

    public void testConvertRegexpRule() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                select_file_with_asterisk:\n"
                                        + "                    Image: '/usr/bin/file'\n"
                                        + "                    CommandLine|re: '(.){200,}' # execution of the 'file */* *>> /tmp/output.txt' will produce huge commandline\n"
                                        + "                select_recursive_ls:\n"
                                        + "                    Image: '/bin/ls'\n"
                                        + "                    CommandLine|contains: '-R'\n"
                                        + "                select_find_execution:\n"
                                        + "                    Image: '/usr/bin/find'\n"
                                        + "                select_mdfind_execution:\n"
                                        + "                    Image: '/usr/bin/mdfind'\n"
                                        + "                select_tree_execution|endswith:\n"
                                        + "                    Image: '/tree'\n"
                                        + "                condition: 1 of select*",
                                false));
        Assert.assertEquals(
                "(Image: \"\\/usr\\/bin\\/find\") OR (Image: \"\\/tree\") OR (Image: \"\\/usr\\/bin\\/mdfind\") OR ((Image: \"\\/usr\\/bin\\/file\") AND (CommandLine: /.*((.){200,}).*/)) OR ((Image: \"\\/bin\\/ls\") AND (CommandLine: *\\-R*))",
                queries.get(0).toString());
    }

    public void testConvertProxyRule() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "title: Bitsadmin to Uncommon TLD\n"
                                        + "id: 9eb68894-7476-4cd6-8752-23b51f5883a7\n"
                                        + "status: experimental\n"
                                        + "description: Detects Bitsadmin connections to domains with uncommon TLDs - https://twitter.com/jhencinski/status/1102695118455349248 - https://isc.sans.edu/forums/diary/Investigating+Microsoft+BITS+Activity/23281/\n"
                                        + "author: Florian Roth, Tim Shelton\n"
                                        + "date: 2019/03/07\n"
                                        + "modified: 2022/05/09\n"
                                        + "logsource:\n"
                                        + "    category: proxy\n"
                                        + "detection:\n"
                                        + "    selection:\n"
                                        + "        c-useragent|startswith: 'Microsoft BITS/'\n"
                                        + "    falsepositives:\n"
                                        + "        r-dns|endswith:\n"
                                        + "            - '.com' \n"
                                        + "            - '.net' \n"
                                        + "            - '.org' \n"
                                        + "            - '.scdn.co' # spotify streaming\n"
                                        + "    condition: selection and not falsepositives\n"
                                        + "fields:\n"
                                        + "    - ClientIP\n"
                                        + "    - c-uri\n"
                                        + "    - c-useragent\n"
                                        + "falsepositives:\n"
                                        + "    - Rare programs that use Bitsadmin and update from regional TLDs e.g. .uk or .ca\n"
                                        + "level: high\n"
                                        + "tags:\n"
                                        + "    - attack.command_and_control\n"
                                        + "    - attack.t1071.001\n"
                                        + "    - attack.defense_evasion\n"
                                        + "    - attack.persistence\n"
                                        + "    - attack.t1197\n"
                                        + "    - attack.s0190",
                                false));
        Assert.assertEquals(
                "(c-useragent: Microsoft\\ BITS\\/*) AND ((((NOT r-dns: *.com)"
                        + " AND (NOT r-dns: *.net) AND (NOT r-dns: *.org)"
                        + " AND (NOT r-dns: *.scdn.co))))",
                queries.get(0).toString());
    }

    public void testConvertUnboundValuesAsWildcard()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                        + "            author: Florian Roth\n"
                                        + "            date: 2017/05/15\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1: \n"
                                        + "                        - value1\n"
                                        + "                        - value2\n"
                                        + "                        - value3\n"
                                        + "                keywords:\n"
                                        + "                     - test*\n"
                                        + "                condition: sel or keywords",
                                false));
        Assert.assertEquals(
                "((mappedA: \"value1\") OR (mappedA: \"value2\") OR (mappedA: \"value3\")) OR (test*)",
                queries.get(0).toString());
    }

    public void testConvertSkipEmptyStringStartsWithModifier() throws IOException, SigmaError {
        OSQueryBackend queryBackend = testBackend();
        Assert.assertThrows(
                CompositeSigmaErrors.class,
                () -> {
                    queryBackend.convertRule(
                            SigmaRule.fromYaml(
                                    "            title: Test\n"
                                            + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                            + "            status: test\n"
                                            + "            level: critical\n"
                                            + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                            + "            author: Florian Roth\n"
                                            + "            date: 2017/05/15\n"
                                            + "            logsource:\n"
                                            + "                category: test_category\n"
                                            + "                product: test_product\n"
                                            + "            detection:\n"
                                            + "                sel:\n"
                                            + "                    fieldA1|startswith: \n"
                                            + "                        - value1\n"
                                            + "                        - value2\n"
                                            + "                        - ''\n"
                                            + "                condition: sel",
                                    false));
                });
    }

    public void testConvertSkipEmptyStringEndsWithModifier() throws IOException, SigmaError {
        OSQueryBackend queryBackend = testBackend();
        Assert.assertThrows(
                CompositeSigmaErrors.class,
                () -> {
                    queryBackend.convertRule(
                            SigmaRule.fromYaml(
                                    "            title: Test\n"
                                            + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                            + "            status: test\n"
                                            + "            level: critical\n"
                                            + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                            + "            author: Florian Roth\n"
                                            + "            date: 2017/05/15\n"
                                            + "            logsource:\n"
                                            + "                category: test_category\n"
                                            + "                product: test_product\n"
                                            + "            detection:\n"
                                            + "                sel:\n"
                                            + "                    fieldA1|endswith: \n"
                                            + "                        - value1\n"
                                            + "                        - value2\n"
                                            + "                        - ''\n"
                                            + "                condition: sel",
                                    false));
                });
    }

    public void testConvertSkipEmptyStringContainsModifier() throws IOException, SigmaError {
        OSQueryBackend queryBackend = testBackend();
        Assert.assertThrows(
                CompositeSigmaErrors.class,
                () -> {
                    queryBackend.convertRule(
                            SigmaRule.fromYaml(
                                    "            title: Test\n"
                                            + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                            + "            status: test\n"
                                            + "            level: critical\n"
                                            + "            description: Detects QuarksPwDump clearing access history in hive\n"
                                            + "            author: Florian Roth\n"
                                            + "            date: 2017/05/15\n"
                                            + "            logsource:\n"
                                            + "                category: test_category\n"
                                            + "                product: test_product\n"
                                            + "            detection:\n"
                                            + "                sel:\n"
                                            + "                    fieldA1|contains: \n"
                                            + "                        - value1\n"
                                            + "                        - value2\n"
                                            + "                        - ''\n"
                                            + "                condition: sel",
                                    false));
                });
    }

    // -------------------------------------------------------------------------
    // exists modifier backend tests
    // -------------------------------------------------------------------------

    public void testConvertExistsTrue() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test exists modifier with true\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA|exists: true\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("_exists_: fieldA", queries.get(0).toString());
    }

    public void testConvertExistsFalse() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test exists modifier with false\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA|exists: false\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("NOT _exists_: fieldA", queries.get(0).toString());
    }

    public void testConvertExistsTrueWithFieldMapping()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test exists modifier true with field mapping\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|exists: true\n"
                                        + "                condition: sel",
                                false));
        // fieldA1 is mapped to mappedA
        Assert.assertEquals("_exists_: mappedA", queries.get(0).toString());
    }

    public void testConvertExistsFalseWithFieldMapping()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test exists modifier false with field mapping\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA1|exists: false\n"
                                        + "                condition: sel",
                                false));
        // fieldA1 is mapped to mappedA
        Assert.assertEquals("NOT _exists_: mappedA", queries.get(0).toString());
    }

    public void testConvertExistsTrueCombinedWithOtherCondition()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test exists true combined with other fields\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA|exists: true\n"
                                        + "                    fieldB: valueB\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals("(_exists_: fieldA) AND (mappedB: \"valueB\")", queries.get(0).toString());
    }

    public void testConvertExistsFalseCombinedWithOtherCondition()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test exists false combined with other fields\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel:\n"
                                        + "                    fieldA|exists: false\n"
                                        + "                    fieldB: valueB\n"
                                        + "                condition: sel",
                                false));
        Assert.assertEquals(
                "(NOT _exists_: fieldA) AND (mappedB: \"valueB\")", queries.get(0).toString());
    }

    public void testConvertExistsTrueInOrExpression()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test exists true in OR expression\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                sel1:\n"
                                        + "                    fieldA|exists: true\n"
                                        + "                sel2:\n"
                                        + "                    fieldB: valueB\n"
                                        + "                condition: sel1 or sel2",
                                false));
        Assert.assertEquals("(_exists_: fieldA) OR (mappedB: \"valueB\")", queries.get(0).toString());
    }

    public void testConvertNotSelectorWithExistsTrueDeMorgans()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 3f6d3370-e447-4aa9-a3eb-6ad6d4c5ecab\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test De Morgan with exists true\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                selection:\n"
                                        + "                    process.executable: KeePass.exe\n"
                                        + "                sub_processes:\n"
                                        + "                    process.parent.command_line|exists: true\n"
                                        + "                condition: selection and not sub_processes",
                                false));

        Assert.assertEquals(
                "(process.executable: \"KeePass.exe\") AND ((NOT _exists_: process.parent.command_line))",
                queries.get(0).toString());
        Assert.assertFalse(
                queries
                        .get(0)
                        .toString()
                        .contains(
                                "NOT _exists_: process.parent.command_line AND _exists_: process.parent.command_line"));
    }

    public void testConvertNotSelectorWithWildcardOnlyValue()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                "            title: Test\n"
                                        + "            id: 5b1d0f9e-2a7c-4de6-9f0c-9c4a20f4d1aa\n"
                                        + "            status: test\n"
                                        + "            level: critical\n"
                                        + "            description: Test negated wildcard-only filter\n"
                                        + "            author: Test\n"
                                        + "            date: 2024/01/01\n"
                                        + "            logsource:\n"
                                        + "                category: test_category\n"
                                        + "                product: test_product\n"
                                        + "            detection:\n"
                                        + "                selection:\n"
                                        + "                    fieldA: valueA\n"
                                        + "                filter_has_field:\n"
                                        + "                    fieldB: '*'\n"
                                        + "                condition: selection and not filter_has_field",
                                false));

        // `not fieldB: '*'` means "fieldB is absent", so it must not be guarded with
        // "and fieldB exists" -- that pairing can never match.
        Assert.assertEquals("(fieldA: \"valueA\") AND ((NOT mappedB: *))", queries.get(0).toString());
    }

    /**
     * Sigma reads {@code not filter} as true whenever the filter does not match, and a filter on a
     * field the document does not carry does not match. Requiring the field to exist drops exactly
     * the events the filter is meant to keep: the rule for uncategorized alerts would need a
     * category.
     */
    public void testConvertNotDoesNotRequireTheFilteredFieldToExist()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                ruleWith(
                                        "                selection:\n"
                                                + "                    fieldA: alert\n"
                                                + "                filter_known:\n"
                                                + "                    fieldB|contains:\n"
                                                + "                        - 'Trojan'\n"
                                                + "                        - 'Malware'\n",
                                        "selection and not filter_known"),
                                false));

        Assert.assertEquals(
                "(fieldA: \"alert\") AND ((((NOT mappedB: *Trojan*) AND (NOT mappedB: *Malware*))))",
                queries.get(0).toString());
    }

    /**
     * No negated value carries an existence requirement, whatever its type: a string, a number, a
     * boolean, a regular expression, a range or a null all compile to the bare negation.
     */
    public void testConvertNotNeverEmitsAnExistenceGuard()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                ruleWith(
                                        "                selection:\n"
                                                + "                    fieldA: valueA\n"
                                                + "                filter:\n"
                                                + "                    fieldC: value1\n"
                                                + "                    fieldD: 1\n"
                                                + "                    fieldE: true\n"
                                                + "                    fieldF|re: 'pattern'\n"
                                                + "                    fieldG|gte: 123\n"
                                                + "                    fieldH: null\n",
                                        "selection and not filter"),
                                false));

        Assert.assertFalse(queries.get(0).toString().contains("_exists_"));
    }

    /**
     * Lucene's regexp is implicitly anchored to the whole term, so a leading {@code ^} has to become
     * the absence of leading padding rather than a literal caret to match.
     */
    public void testConvertValueRegexAnchoredStart()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /(Repair).*/", firstQuery("fieldA1|re: '^Repair'"));
    }

    /** A pattern anchored at both ends is already a whole-term match and needs no padding. */
    public void testConvertValueRegexAnchoredBothEnds()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /Repair/", firstQuery("fieldA1|re: '^Repair$'"));
    }

    /** An escaped dollar is a character to match, not an anchor, so the trailing padding stays. */
    public void testConvertValueRegexEscapedDollarIsNotAnAnchor()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*(cost\\$).*/", firstQuery("fieldA1|re: 'cost\\$'"));
    }

    /**
     * Lucene's query parser passes a regexp to {@code RegExp} as written, so an escape in the Sigma
     * pattern has to arrive with one backslash: {@code \.} doubled to {@code \\.} would ask for a
     * literal backslash and never match.
     */
    public void testConvertValueRegexKeepsEscapes()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals(
                "mappedA: /.*(a9\\.example\\.com).*/", firstQuery("fieldA1|re: 'a9\\.example\\.com'"));
        Assert.assertEquals(
                "mappedA: /.*(\\d+[.]example).*/", firstQuery("fieldA1|re: '\\d+[.]example'"));
        Assert.assertEquals("mappedA: /.*(a\\(b\\)c).*/", firstQuery("fieldA1|re: 'a\\(b\\)c'"));
    }

    /** An escaped backslash stays one escaped backslash, which matches a single literal backslash. */
    public void testConvertValueRegexEscapedBackslash()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals(
                "mappedA: /.*(C:\\\\Windows).*/", firstQuery("fieldA1|re: 'C:\\\\Windows'"));
    }

    /**
     * An unescaped slash would end the regexp in {@code field: /pattern/} early, so it is escaped;
     * one the rule already escaped is kept as it is, not escaped again.
     */
    public void testConvertValueRegexEscapesSlashOnce()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*(x[\\/\\-]enc).*/", firstQuery("fieldA1|re: 'x[/-]enc'"));
        Assert.assertEquals("mappedA: /.*(x[\\/\\-]enc).*/", firstQuery("fieldA1|re: 'x[\\/-]enc'"));
        Assert.assertEquals("mappedA: /.*(a(-|\\/)b).*/", firstQuery("fieldA1|re: 'a(-|/)b'"));
    }

    /** A quote the rule already escaped is not escaped a second time. */
    public void testConvertValueRegexEscapesQuoteOnce()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*(a\\\"b).*/", firstQuery("fieldA1|re: 'a\\\"b'"));
    }

    /**
     * A {@code -} just before the {@code ]} that closes a class is a literal dash in Java, but Lucene
     * reads it as a range up to {@code ]}, so it is escaped. The space is compiled to {@code _ws_}.
     */
    public void testConvertValueRegexEscapesTrailingDashInClass()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*([ab\\-]).*/", firstQuery("fieldA1|re: '[ab-]'"));
        Assert.assertEquals(
                "mappedA: /.*([\u2013\u2014\u2015\\-]enc).*/",
                firstQuery("fieldA1|re: '[\u2013\u2014\u2015-]enc'"));
        Assert.assertEquals("mappedA: /.*(a[_ws_\\-]b).*/", firstQuery("fieldA1|re: 'a[ -]b'"));
        Assert.assertEquals("mappedA: /.*([+\\-][0-9]).*/", firstQuery("fieldA1|re: '[+-][0-9]'"));
        Assert.assertEquals("mappedA: /.*([^a\\-]).*/", firstQuery("fieldA1|re: '[^a-]'"));
    }

    /** A {@code ]} that opens a class is a member of it in Java and in Lucene, so it stays. */
    public void testConvertValueRegexKeepsLeadingBracketInClass()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*([]a\\-]).*/", firstQuery("fieldA1|re: '[]a-]'"));
        Assert.assertEquals("mappedA: /.*([^]a\\-]).*/", firstQuery("fieldA1|re: '[^]a-]'"));
        Assert.assertEquals("mappedA: /.*([]-a]).*/", firstQuery("fieldA1|re: '[]-a]'"));
    }

    /** A Java nested class or intersection has no Lucene form: it is left as it is, as before. */
    public void testConvertValueRegexKeepsNestedClass()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*([a[b-]]).*/", firstQuery("fieldA1|re: '[a[b-]]'"));
        Assert.assertEquals("mappedA: /.*([a&&b-]).*/", firstQuery("fieldA1|re: '[a&&b-]'"));
    }

    /**
     * A dash that is first in its class, part of a range or already escaped, and one outside a class,
     * stay as they are: Lucene reads them as Java does.
     */
    public void testConvertValueRegexKeepsOtherDashes()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*([-ab]).*/", firstQuery("fieldA1|re: '[-ab]'"));
        Assert.assertEquals("mappedA: /.*([-]).*/", firstQuery("fieldA1|re: '[-]'"));
        Assert.assertEquals("mappedA: /.*([^-]).*/", firstQuery("fieldA1|re: '[^-]'"));
        Assert.assertEquals("mappedA: /.*([a-z]).*/", firstQuery("fieldA1|re: '[a-z]'"));
        Assert.assertEquals("mappedA: /.*([a\\-]).*/", firstQuery("fieldA1|re: '[a\\-]'"));
        Assert.assertEquals("mappedA: /.*(a-]).*/", firstQuery("fieldA1|re: 'a-]'"));
        Assert.assertEquals("mappedA: /.*([a-c]-]).*/", firstQuery("fieldA1|re: '[a-c]-]'"));
    }

    /**
     * The padding has to wrap the whole pattern: {@code .*foo|bar.*} would leave the {@code foo}
     * branch anchored at the end and the {@code bar} branch at the start.
     */
    public void testConvertValueRegexAlternationIsGrouped()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*(foo|bar).*/", firstQuery("fieldA1|re: 'foo|bar'"));
    }

    /** A pattern that is nothing but an anchor constrains nothing a whole-term match can express. */
    public void testConvertValueRegexAnchorOnly()
            throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals("mappedA: /.*/", firstQuery("fieldA1|re: '^'"));
    }

    /**
     * The padding an unanchored pattern gets counts toward the query index's {@code
     * index.max_regex_length}: a pattern six characters under the limit converts to a regexp exactly
     * at it, and is accepted.
     */
    public void testRegexPaddedToTheLimitIsAccepted()
            throws IOException, SigmaError, CompositeSigmaErrors {
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 6);
        Assert.assertEquals(
                "mappedA: /.*(" + pattern + ").*/", storedQuery("fieldA1|re: '" + pattern + "'", "sel"));
    }

    /**
     * One character more is accepted as written, but its regexp would be refused by a detector's
     * query index, leaving the rule in the detector without ever matching. The rule is refused
     * instead.
     */
    public void testRegexPaddedPastTheLimitIsRefused() {
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 5);
        assertRegexTooLong(
                SigmaRegularExpression.MAX_REGEX_LENGTH + 1, "fieldA1|re: '" + pattern + "'", "sel");
    }

    /**
     * Converting alone does not refuse the rule, so logtest and the bundled rule import, which
     * convert with the same backend, behave as before.
     */
    public void testRegexPastTheLimitStillConverts()
            throws IOException, SigmaError, CompositeSigmaErrors {
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 5);
        Assert.assertEquals(
                "mappedA: /.*(" + pattern + ").*/", firstQuery("fieldA1|re: '" + pattern + "'"));
    }

    /** A pattern anchored at both ends is not padded, so its regexp is no longer than the pattern. */
    public void testRegexAnchoredAtBothEndsIsNotPadded()
            throws IOException, SigmaError, CompositeSigmaErrors {
        String body = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 2);
        Assert.assertEquals(
                "mappedA: /" + body + "/", storedQuery("fieldA1|re: '^" + body + "$'", "sel"));
    }

    /** The backslash escaping adds to the regexp's length, and the limit is checked after it. */
    public void testRegexLengthCountsEscaping() {
        // Ten double quotes, each escaped with a backslash: six under the limit as written, ten more
        // once escaped and six more once padded.
        String pattern = "\"".repeat(10) + "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 16);
        assertRegexTooLong(
                SigmaRegularExpression.MAX_REGEX_LENGTH + 10, "fieldA1|re: '" + pattern + "'", "sel");
    }

    /** A space reaches the query as the {@code _ws_} placeholder, three characters longer. */
    public void testRegexLengthCountsWhitespace() {
        // Two spaces: six under the limit as written, six more as _ws_ and six more once padded.
        String pattern = "a b c" + "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 11);
        assertRegexTooLong(
                SigmaRegularExpression.MAX_REGEX_LENGTH + 6, "fieldA1|re: '" + pattern + "'", "sel");
    }

    /** A regexp with no field is checked the same way. */
    public void testUnboundRegexPastTheLimitIsRefused() {
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 5);
        assertRegexTooLong(SigmaRegularExpression.MAX_REGEX_LENGTH + 1, "\"|re\": " + pattern, "sel");
    }

    /** A negated selection is checked the same way. */
    public void testNegatedRegexPastTheLimitIsRefused() {
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 5);
        assertRegexTooLong(
                SigmaRegularExpression.MAX_REGEX_LENGTH + 1, "fieldA1|re: '" + pattern + "'", "not sel");
    }

    /**
     * A backend that converts several rules checks each one on its own: once a rule is refused, the
     * next one is accepted when its own regexps fit.
     */
    public void testRegexLengthIsCheckedPerRule()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend backend = testBackend();
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 5);
        backend.convertRule(
                SigmaRule.fromYaml(
                        ruleWith(
                                "                sel:\n"
                                        + "                    fieldA1|re: '"
                                        + pattern
                                        + "'\n",
                                "sel"),
                        false));
        Assert.assertThrows(SigmaValueError.class, backend::checkRegexLength);
        backend.convertRule(
                SigmaRule.fromYaml(
                        ruleWith("                sel:\n" + "                    fieldA1|re: 'b'\n", "sel"),
                        false));
        backend.checkRegexLength();
    }

    /**
     * The longest regexp of a rule is checked, not the last one: a value too long once converted is
     * refused when a short one follows it.
     */
    public void testRegexListWithALongValueFirstIsRefused() {
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH - 5);
        assertRegexTooLong(
                SigmaRegularExpression.MAX_REGEX_LENGTH + 1,
                "fieldA1|re:\n"
                        + "                        - '"
                        + pattern
                        + "'\n"
                        + "                        - 'b'",
                "sel");
    }

    /**
     * {@code contains} wraps the pattern in {@code .*} after its length as written was checked, so a
     * pattern exactly at the limit as written is ten characters over it once converted.
     */
    public void testRegexContainsPastTheLimitIsRefused() {
        String pattern = "a".repeat(SigmaRegularExpression.MAX_REGEX_LENGTH);
        assertRegexTooLong(
                SigmaRegularExpression.MAX_REGEX_LENGTH + 10,
                "fieldA1|re|contains: '" + pattern + "'",
                "sel");
    }

    /** Asserts that a one-selection rule is refused for a regexp of {@code length} characters. */
    private void assertRegexTooLong(int length, String selection, String condition) {
        SigmaValueError e =
                Assert.assertThrows(SigmaValueError.class, () -> storedQuery(selection, condition));
        Assert.assertTrue(
                e.getMessage(),
                e.getMessage()
                        .contains(
                                length
                                        + " characters long once converted to a query, more than the "
                                        + SigmaRegularExpression.MAX_REGEX_LENGTH
                                        + " allowed"));
    }

    /** De Morgan's rewrite of a comparison negates the range clause, not a bare token sequence. */
    public void testConvertCompareNot() throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        List<Object> queries =
                queryBackend.convertRule(
                        SigmaRule.fromYaml(
                                ruleWith(
                                        "                sel:\n" + "                    fieldA|gte: 123\n", "not sel"),
                                false));
        Assert.assertEquals("(NOT fieldA: [123 TO *])", queries.get(0).toString());
    }

    /**
     * A comparison has to register its field: the query index maps exactly the fields the compiled
     * queries name, and a range over an unmapped field is refused.
     */
    public void testConvertCompareRegistersQueryField()
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend queryBackend = testBackend();
        queryBackend.convertRule(
                SigmaRule.fromYaml(
                        ruleWith("                sel:\n" + "                    fieldA|gte: 123\n", "sel"),
                        false));
        Assert.assertEquals(Set.of("fieldA"), queryBackend.getQueryFields().keySet());
    }

    /** A rule whose every clause is a comparison still compiles to a usable query. */
    public void testConvertCompareOnlyRule() throws IOException, SigmaError, CompositeSigmaErrors {
        Assert.assertEquals(
                "(fieldA: [5000 TO *]) AND (fieldC: {* TO 10})",
                firstQuery("fieldA|gte: 5000\n" + "                    fieldC|lt: 10"));
    }

    /** Compiles a one-selection rule and returns its single query. */
    private String firstQuery(String selection) throws IOException, SigmaError, CompositeSigmaErrors {
        return testBackend()
                .convertRule(
                        SigmaRule.fromYaml(
                                ruleWith(
                                        "                sel:\n" + "                    " + selection + "\n", "sel"),
                                false))
                .get(0)
                .toString();
    }

    /**
     * Compiles a one-selection rule as the rule APIs do before storing it, regexp length check
     * included, and returns its single query.
     */
    private String storedQuery(String selection, String condition)
            throws IOException, SigmaError, CompositeSigmaErrors {
        OSQueryBackend backend = testBackend();
        String query =
                backend
                        .convertRule(
                                SigmaRule.fromYaml(
                                        ruleWith(
                                                "                sel:\n" + "                    " + selection + "\n",
                                                condition),
                                        false))
                        .get(0)
                        .toString();
        backend.checkRegexLength();
        return query;
    }

    /** Wraps a detection block and its condition in the boilerplate every rule needs. */
    private String ruleWith(String detection, String condition) {
        return "            title: Test\n"
                + "            id: 39f919f3-980b-4e6f-a975-8af7e507ef2b\n"
                + "            status: test\n"
                + "            level: critical\n"
                + "            description: Test rule\n"
                + "            author: Test\n"
                + "            date: 2017/05/15\n"
                + "            logsource:\n"
                + "                category: test_category\n"
                + "                product: test_product\n"
                + "            detection:\n"
                + detection
                + "                condition: "
                + condition;
    }

    private OSQueryBackend testBackend() throws IOException {
        return new OSQueryBackend(testFieldMapping, true);
    }
}
