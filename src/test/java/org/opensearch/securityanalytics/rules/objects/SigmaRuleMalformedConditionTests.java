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

import org.opensearch.core.rest.RestStatus;
import org.opensearch.securityanalytics.rules.backend.OSQueryBackend;
import org.opensearch.securityanalytics.rules.exceptions.SigmaConditionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.securityanalytics.util.SecurityAnalyticsException;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.io.IOException;
import java.util.Collections;
import java.util.List;

/**
 * A rule whose condition is not valid Sigma is refused as a bad request that names the condition,
 * and a valid condition converts to the query it describes.
 */
public class SigmaRuleMalformedConditionTests extends OpenSearchTestCase {

    private static String rule(String condition) {
        return "title: malformed condition\n"
                + "id: 0c7e2f4a-9b1d-4e3f-8a2c-6d5b4a3f2e1d\n"
                + "status: test\n"
                + "level: low\n"
                + "logsource:\n"
                + "  product: test\n"
                + "detection:\n"
                + "  sel:\n"
                + "    event.action: login\n"
                + "  sel-2:\n"
                + "    event.action: logout\n"
                + "  condition: '"
                + condition
                + "'\n";
    }

    private static List<Object> convert(String condition) throws IOException, SigmaError {
        SigmaRule rule = SigmaRule.fromYaml(SigmaRuleMalformedConditionTests.rule(condition), true);
        Assert.assertTrue(
                String.valueOf(rule.getErrors().getErrors()), rule.getErrors().getErrors().isEmpty());
        return new OSQueryBackend(Collections.emptyMap(), false).convertRule(rule);
    }

    public void testIncompleteConditionIsRefusedAsABadRequest() {
        SigmaRule rule = SigmaRule.fromYaml(SigmaRuleMalformedConditionTests.rule("sel and not"), true);

        Assert.assertEquals(1, rule.getErrors().getErrors().size());
        SigmaError error = rule.getErrors().getErrors().get(0);
        Assert.assertSame(SigmaConditionError.class, error.getClass());
        Assert.assertTrue(
                error.getMessage(),
                error.getMessage().startsWith("Sigma condition 'sel and not' is not valid: line 1:11"));
        Assert.assertEquals(
                RestStatus.BAD_REQUEST, SecurityAnalyticsException.wrap(rule.getErrors()).status());
    }

    public void testExtraTextIsRefusedInsteadOfDropped() {
        SigmaRule rule =
                SigmaRule.fromYaml(SigmaRuleMalformedConditionTests.rule("sel and sel-2 sel"), true);

        Assert.assertEquals(1, rule.getErrors().getErrors().size());
        Assert.assertSame(SigmaConditionError.class, rule.getErrors().getErrors().get(0).getClass());
    }

    public void testUndefinedDetectionFailsConversionWithAConditionError() {
        SigmaConditionError e =
                Assert.assertThrows(
                        SigmaConditionError.class,
                        () -> SigmaRuleMalformedConditionTests.convert("sel and missing"));
        Assert.assertEquals("Detection 'missing' not defined in detections", e.getMessage());
    }

    public void testHyphenatedIdentifierConvertsToItsOwnDetection() throws Exception {
        // The lexer used to drop "-2", so this converted to "sel and sel".
        String query = SigmaRuleMalformedConditionTests.convert("sel-2 and sel").toString();

        Assert.assertTrue(query, query.contains("logout"));
        Assert.assertTrue(query, query.contains("login"));
    }

    public void testParenthesizedLoneIdentifierConverts() throws Exception {
        String query = SigmaRuleMalformedConditionTests.convert("(sel)").toString();

        Assert.assertTrue(query, query.contains("login"));
    }
}
