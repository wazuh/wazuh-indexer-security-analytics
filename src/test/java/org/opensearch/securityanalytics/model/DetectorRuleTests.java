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
package org.opensearch.securityanalytics.model;

import org.opensearch.common.io.stream.BytesStreamOutput;
import org.opensearch.common.xcontent.json.JsonXContent;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.xcontent.DeprecationHandler;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.test.OpenSearchTestCase;

import java.io.IOException;

/** The origin a detector records for each of its rules (integration and space). */
public class DetectorRuleTests extends OpenSearchTestCase {

    private static String toJson(DetectorRule rule) throws IOException {
        XContentBuilder builder = JsonXContent.contentBuilder();
        rule.toXContent(builder, ToXContent.EMPTY_PARAMS);
        return builder.toString();
    }

    private static DetectorRule parse(String json) throws IOException {
        XContentParser parser =
                JsonXContent.jsonXContent.createParser(
                        NamedXContentRegistry.EMPTY, DeprecationHandler.THROW_UNSUPPORTED_OPERATION, json);
        parser.nextToken();
        return DetectorRule.parse(parser);
    }

    public void testOriginIsWrittenAndReadBack() throws IOException {
        DetectorRule rule = new DetectorRule("rule-1", "windows", "standard");

        String json = toJson(rule);
        DetectorRule parsed = parse(json);

        assertEquals("{\"id\":\"rule-1\",\"integration\":\"windows\",\"space\":\"standard\"}", json);
        assertEquals("rule-1", parsed.getId());
        assertEquals("windows", parsed.getIntegration());
        assertEquals("standard", parsed.getSpace());
    }

    public void testRuleWithoutOriginKeepsTheOriginalShape() throws IOException {
        // Detectors stored before the origin existed, and the requests of clients that do not send it.
        DetectorRule rule = new DetectorRule("rule-1");

        String json = toJson(rule);
        DetectorRule parsed = parse(json);

        assertEquals("{\"id\":\"rule-1\"}", json);
        assertNull(parsed.getIntegration());
        assertNull(parsed.getSpace());
    }

    public void testUnknownFieldsAreSkipped() throws IOException {
        DetectorRule parsed =
                parse(
                        "{\"future\":{\"nested\":[1,2]},\"id\":\"rule-1\",\"other\":[\"a\"],"
                                + "\"space\":\"custom\",\"note\":\"x\"}");

        assertEquals("rule-1", parsed.getId());
        assertEquals("custom", parsed.getSpace());
        assertNull(parsed.getIntegration());
    }

    public void testStreamCarriesTheIdOnly() throws IOException {
        // The transport stream is unchanged, so nodes of different versions keep reading each other.
        DetectorRule rule = new DetectorRule("rule-1", "windows", "standard");

        BytesStreamOutput out = new BytesStreamOutput();
        rule.writeTo(out);
        StreamInput in = out.bytes().streamInput();
        DetectorRule read = DetectorRule.readFrom(in);

        assertEquals("rule-1", read.getId());
        assertNull(read.getIntegration());
        assertEquals(0, in.available());

        BytesStreamOutput idOnly = new BytesStreamOutput();
        new DetectorRule("rule-1").writeTo(idOnly);
        assertEquals(idOnly.bytes(), out.bytes());
    }

    public void testEqualityIgnoresTheOrigin() {
        // A user enabling a standard detector sends its rules without origin; the stored detector has
        // it. The two must still compare equal, or the toggle is refused as a content change.
        DetectorRule stored = new DetectorRule("rule-1", "windows", "standard");
        DetectorRule incoming = new DetectorRule("rule-1");

        assertEquals(stored, incoming);
        assertEquals(stored.hashCode(), incoming.hashCode());
        assertNotEquals(stored, new DetectorRule("rule-2", "windows", "standard"));
    }

    public void testIdIsRequired() {
        expectThrows(
                IllegalArgumentException.class, () -> new DetectorRule(null, "windows", "standard"));
        expectThrows(IllegalArgumentException.class, () -> new DetectorRule("", "windows", "standard"));
    }
}
