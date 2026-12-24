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
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.securityanalytics.util.SecurityAnalyticsException;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.util.Collections;
import java.util.List;

/**
 * A value no Sigma type holds is refused with the rule, never dropped: a selection without it would
 * match more than the rule says.
 */
public class SigmaRuleValueTypesTests extends OpenSearchTestCase {

    private static SigmaRule rule(String value) {
        return SigmaRule.fromYaml(
                "title: value types\n"
                        + "id: 5e2d8c1b-7a3f-4b6c-9d0e-2f4a6b8c1d3e\n"
                        + "status: test\n"
                        + "level: low\n"
                        + "logsource:\n"
                        + "  product: test\n"
                        + "detection:\n"
                        + "  sel:\n"
                        + "    event.action: login\n"
                        + "    event.code: "
                        + value
                        + "\n"
                        + "  condition: sel\n",
                true);
    }

    private static void assertRefused(String value, String shown) {
        SigmaRule rule = rule(value);
        Assert.assertEquals(
                String.valueOf(rule.getErrors().getErrors()), 1, rule.getErrors().getErrors().size());
        SigmaError error = rule.getErrors().getErrors().get(0);
        Assert.assertTrue(
                error.getMessage(),
                error.getMessage().contains("Field [event.code]: Value [" + shown + "] cannot be matched"));
        Assert.assertEquals(
                RestStatus.BAD_REQUEST, SecurityAnalyticsException.wrap(rule.getErrors()).status());
    }

    public void testANumberOutsideTheIntegerRangeIsRefused() {
        assertRefused("3000000000", "3000000000");
    }

    public void testADecimalNumberIsRefused() {
        assertRefused("1.5", "1.5");
    }

    public void testSuchANumberInAListIsRefused() {
        assertRefused("[4624, 3000000000]", "3000000000");
    }

    public void testAWholeNumberAndAQuotedOneAreKept() throws Exception {
        for (String value : List.of("4624", "'3000000000'")) {
            SigmaRule rule = rule(value);
            Assert.assertTrue(
                    String.valueOf(rule.getErrors().getErrors()), rule.getErrors().getErrors().isEmpty());
            String query =
                    new OSQueryBackend(Collections.emptyMap(), false).convertRule(rule).get(0).toString();
            Assert.assertTrue(query, query.contains("event.code"));
        }
    }
}
