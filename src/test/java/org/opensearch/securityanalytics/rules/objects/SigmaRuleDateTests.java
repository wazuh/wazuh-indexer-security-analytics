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

import org.opensearch.common.io.stream.BytesStreamOutput;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.securityanalytics.model.Rule;
import org.opensearch.securityanalytics.rules.exceptions.SigmaDateError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

import java.io.IOException;
import java.time.Instant;
import java.util.Collections;
import java.util.Date;

/**
 * Covers the parsing of a rule's {@code metadata.date}, from the rule body through to the {@link
 * Rule} document.
 *
 * <p>The content indices map the date as {@code strict_date_optional_time||epoch_millis}, so every
 * value that mapping accepts must parse here too, and a value it rejects must be reported as a
 * {@link SigmaDateError} rather than left unparsed, which is the defect behind <a
 * href="https://github.com/wazuh/wazuh-indexer-security-analytics/issues/426">issue 426</a>.
 */
public class SigmaRuleDateTests extends OpenSearchTestCase {

    private static final String RULE_ID = "ed85157d-711b-4edb-8390-492ec63c92ac";

    /** A rule whose metadata carries the given {@code date} line, or none when the line is empty. */
    private static String ruleYaml(String dateLine) {
        return "id: "
                + RULE_ID
                + "\n"
                + "status: experimental\n"
                + "level: low\n"
                + "logsource:\n"
                + "    product: qa-sap-int\n"
                + "detection:\n"
                + "    sel:\n"
                + "        event.code: x\n"
                + "    condition: sel\n"
                + "metadata:\n"
                + "    title: qa-sap-rule\n"
                + "    author: QA\n"
                + dateLine;
    }

    private static SigmaRule parsed(String dateLine) {
        SigmaRule rule = SigmaRule.fromYaml(ruleYaml(dateLine), true);
        Assert.assertTrue(
                "rule must parse cleanly: " + rule.getErrors().getErrors(),
                rule.getErrors().getErrors().isEmpty());
        return rule;
    }

    private static Rule ruleDoc(SigmaRule parsed) {
        return new Rule(
                "rules-index-id",
                1L,
                parsed,
                "qa-sap-int",
                Collections.emptyList(),
                Collections.emptyList(),
                "original");
    }

    /** An epoch milliseconds date, as the index mapping accepts, parses to that instant. */
    public void testEpochMillisDate() {
        SigmaRule rule = parsed("    date: '1765000000000'\n");

        Assert.assertEquals(new Date(1765000000000L), rule.getDate());
        Assert.assertEquals(Instant.ofEpochMilli(1765000000000L), ruleDoc(rule).getDate());
    }

    /** An ISO 8601 date-time, the form the content manager generates, parses to that instant. */
    public void testIsoDateTime() {
        SigmaRule rule = parsed("    date: '2026-01-02T03:04:05Z'\n");

        Assert.assertEquals(Date.from(Instant.parse("2026-01-02T03:04:05Z")), rule.getDate());
    }

    /** An ISO 8601 date parses to midnight UTC of that day. */
    public void testIsoDate() {
        SigmaRule rule = parsed("    date: '2026-01-02'\n");

        Assert.assertEquals(Date.from(Instant.parse("2026-01-02T00:00:00Z")), rule.getDate());
    }

    /** The {@code yyyy/MM/dd} form of the Sigma specification is still accepted. */
    public void testSigmaSlashDate() {
        SigmaRule rule = parsed("    date: '2017/05/15'\n");

        Assert.assertEquals(Date.from(Instant.parse("2017-05-15T00:00:00Z")), rule.getDate());
    }

    /**
     * An unquoted ISO date is resolved by the YAML loader to a {@link Date} before the rule sees it,
     * and is used as is.
     */
    public void testUnquotedYamlDate() {
        SigmaRule rule = parsed("    date: 2026-01-02\n");

        Assert.assertEquals(Date.from(Instant.parse("2026-01-02T00:00:00Z")), rule.getDate());
        Assert.assertEquals("2026-01-02T00:00:00Z", rule.getMetadata().getDate());
    }

    /** A value in none of the accepted formats is reported as a date error, not left unparsed. */
    public void testInvalidDateIsReported() {
        SigmaRule rule = SigmaRule.fromYaml(ruleYaml("    date: zzz\n"), true);

        Assert.assertNull(rule.getDate());
        Assert.assertEquals(1, rule.getErrors().getErrors().size());
        SigmaError error = rule.getErrors().getErrors().get(0);
        Assert.assertTrue(error instanceof SigmaDateError);
        Assert.assertTrue(error.getMessage(), error.getMessage().contains("Rule date zzz is invalid"));
    }

    /** A value that matches a pattern but is not a real date is reported too. */
    public void testImpossibleDateIsReported() {
        SigmaRule rule = SigmaRule.fromYaml(ruleYaml("    date: '2017/02/30'\n"), true);

        Assert.assertNull(rule.getDate());
        Assert.assertEquals(1, rule.getErrors().getErrors().size());
        Assert.assertTrue(rule.getErrors().getErrors().get(0) instanceof SigmaDateError);
    }

    /** A rule without a date is valid and builds a document with no date. */
    public void testMissingDate() throws IOException {
        SigmaRule rule = parsed("");
        Assert.assertNull(rule.getDate());

        Rule doc = ruleDoc(rule);
        Assert.assertNull(doc.getDate());

        BytesStreamOutput out = new BytesStreamOutput();
        doc.writeTo(out);
        Rule read = Rule.readFrom(StreamInput.wrap(out.bytes().toBytesRef().bytes));
        Assert.assertNull(read.getDate());
        Assert.assertEquals(doc.getId(), read.getId());
    }
}
