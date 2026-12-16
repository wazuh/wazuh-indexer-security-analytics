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
package org.opensearch.securityanalytics.resthandler;

import org.opensearch.common.CheckedConsumer;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.rest.RestChannel;
import org.opensearch.rest.RestRequest;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.test.rest.FakeRestRequest;

import java.io.IOException;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The alerts, findings and correlation alerts search handlers must reject a negative {@code size}
 * or {@code startIndex} and an invalid {@code sortOrder} while reading the request, so the REST
 * layer answers 400. Alerts and findings used to fail later, while building the search, with 500.
 */
public class TableParamsRestHandlerTests extends OpenSearchTestCase {

    /** Runs a handler's prepareRequest, which is where the parameters are read. */
    private interface Handler {
        CheckedConsumer<RestChannel, Exception> prepare(RestRequest request) throws IOException;
    }

    private static Map<String, Handler> handlers() {
        Map<String, Handler> handlers = new LinkedHashMap<>();
        handlers.put("alerts", request -> new RestGetAlertsAction().prepareRequest(request, null));
        handlers.put("findings", request -> new RestGetFindingsAction().prepareRequest(request, null));
        handlers.put(
                "correlationAlerts",
                request -> new RestGetCorrelationsAlertsAction().prepareRequest(request, null));
        return handlers;
    }

    private static RestRequest request(Map<String, String> params) {
        return new FakeRestRequest.Builder(NamedXContentRegistry.EMPTY)
                .withParams(new HashMap<>(params))
                .build();
    }

    /** Asserts that every handler rejects the params with the given message. */
    private static void assertRejected(Map<String, String> params, String expectedMessage) {
        for (Map.Entry<String, Handler> handler : handlers().entrySet()) {
            IllegalArgumentException e =
                    expectThrows(
                            IllegalArgumentException.class, () -> handler.getValue().prepare(request(params)));
            assertEquals(handler.getKey() + " " + params, expectedMessage, e.getMessage());
        }
    }

    /** Asserts that every handler accepts the params. */
    private static void assertAccepted(Map<String, String> params) throws IOException {
        for (Map.Entry<String, Handler> handler : handlers().entrySet()) {
            assertNotNull(handler.getKey() + " " + params, handler.getValue().prepare(request(params)));
        }
    }

    public void testNegativeSizeIsRejected() {
        assertRejected(Map.of("size", "-1"), "[size] parameter cannot be negative, found [-1]");
        assertRejected(
                Map.of("size", String.valueOf(Integer.MIN_VALUE)),
                "[size] parameter cannot be negative, found [" + Integer.MIN_VALUE + "]");
    }

    /** The message names startIndex, the parameter the client sent, not the search's "from". */
    public void testNegativeStartIndexIsRejected() {
        assertRejected(
                Map.of("startIndex", "-5"), "[startIndex] parameter cannot be negative, found [-5]");
    }

    public void testInvalidSortOrderIsRejected() {
        assertRejected(
                Map.of("sortOrder", "foo"), "[sortOrder] parameter must be [asc] or [desc], found [foo]");
        assertRejected(
                Map.of("sortOrder", ""), "[sortOrder] parameter must be [asc] or [desc], found []");
    }

    /** A value that is not an int is still rejected by paramAsInt, as before. */
    public void testNonNumericSizeIsStillRejected() {
        assertRejected(Map.of("size", "x"), "Failed to parse int parameter [size] with value [x]");
        assertRejected(
                Map.of("startIndex", "2147483648"),
                "Failed to parse int parameter [startIndex] with value [2147483648]");
    }

    public void testValidValuesAreAccepted() throws IOException {
        assertAccepted(Map.of());
        assertAccepted(Map.of("size", "0", "startIndex", "0"));
        assertAccepted(Map.of("size", "5", "startIndex", "10"));
        assertAccepted(Map.of("size", String.valueOf(Integer.MAX_VALUE)));
        for (String sortOrder : new String[] {"asc", "desc", "ASC", "Desc"}) {
            assertAccepted(Map.of("sortOrder", sortOrder));
        }
    }

    /** The values that pass are handed on as sent, and the defaults apply when they are absent. */
    public void testValuesArePassedOnUnchanged() {
        RestRequest sent = request(Map.of("size", "5", "startIndex", "10", "sortOrder", "Desc"));
        assertEquals(5, TableParams.nonNegativeInt(sent, "size", 20));
        assertEquals(10, TableParams.nonNegativeInt(sent, "startIndex", 0));
        assertEquals("Desc", TableParams.sortOrder(sent, "asc"));

        RestRequest empty = request(Map.of());
        assertEquals(20, TableParams.nonNegativeInt(empty, "size", 20));
        assertEquals(0, TableParams.nonNegativeInt(empty, "startIndex", 0));
        assertEquals("asc", TableParams.sortOrder(empty, "asc"));
    }
}
