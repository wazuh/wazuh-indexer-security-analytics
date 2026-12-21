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

import org.opensearch.rest.RestRequest;
import org.opensearch.search.sort.SortOrder;

/**
 * Reads the paging and sorting parameters that {@link RestGetAlertsAction}, {@link
 * RestGetFindingsAction} and {@link RestGetCorrelationsAlertsAction} put in their {@code Table}.
 *
 * <p>A negative {@code size} or {@code startIndex} and a {@code sortOrder} other than {@code asc}
 * or {@code desc} are rejected here with an {@link IllegalArgumentException}, which the REST layer
 * answers with 400. Without this check the alerts and findings searches fail later, while the
 * search is being built, and the error comes back as 500.
 */
final class TableParams {

    private TableParams() {}

    /**
     * Reads an int parameter that must not be negative, such as {@code size} or {@code startIndex}.
     *
     * @throws IllegalArgumentException if the value is not an int or is negative
     */
    static int nonNegativeInt(RestRequest request, String name, int defaultValue) {
        int value = request.paramAsInt(name, defaultValue);
        if (value < 0) {
            throw new IllegalArgumentException(
                    "[" + name + "] parameter cannot be negative, found [" + value + "]");
        }
        return value;
    }

    /**
     * Reads {@code sortOrder}. The value is returned as sent, so any case of {@code asc} or {@code
     * desc} keeps working.
     *
     * @throws IllegalArgumentException if the value is not {@code asc} or {@code desc}
     */
    static String sortOrder(RestRequest request, String defaultValue) {
        String value = request.param("sortOrder", defaultValue);
        try {
            SortOrder.fromString(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "[sortOrder] parameter must be [asc] or [desc], found [" + value + "]");
        }
        return value;
    }
}
