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
package com.wazuh.securityanalytics.action;

import org.opensearch.core.action.ActionResponse;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;

import java.io.IOException;
import java.util.List;

/** The detectors a {@link WAddRuleToDetectorsRequest} added the rule to. */
public class WAddRuleToDetectorsResponse extends ActionResponse {

    private final List<String> updatedDetectorIds;

    public WAddRuleToDetectorsResponse(List<String> updatedDetectorIds) {
        this.updatedDetectorIds = updatedDetectorIds;
    }

    public WAddRuleToDetectorsResponse(StreamInput sin) throws IOException {
        this(sin.readStringList());
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeStringCollection(this.updatedDetectorIds);
    }

    /**
     * The detectors that did not hold the rule and were updated. A detector that already held it, or
     * that no longer exists, is not listed.
     */
    public List<String> getUpdatedDetectorIds() {
        return this.updatedDetectorIds;
    }
}
