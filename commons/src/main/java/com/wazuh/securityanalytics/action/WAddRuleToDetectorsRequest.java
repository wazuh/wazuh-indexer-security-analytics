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

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionRequestValidationException;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;

import java.io.IOException;
import java.util.List;

import static org.opensearch.action.ValidateActions.addValidationError;

/**
 * Request to add a custom rule to existing detectors, identified by their ids. The rule is
 * identified the way detectors reference custom rules: by the content manager's document id.
 */
public class WAddRuleToDetectorsRequest extends ActionRequest {

    private final String ruleId;
    private final List<String> detectorIds;
    private final WriteRequest.RefreshPolicy refreshPolicy;

    public WAddRuleToDetectorsRequest(
            String ruleId, List<String> detectorIds, WriteRequest.RefreshPolicy refreshPolicy) {
        this.ruleId = ruleId;
        this.detectorIds = detectorIds;
        this.refreshPolicy = refreshPolicy;
    }

    public WAddRuleToDetectorsRequest(StreamInput sin) throws IOException {
        this(sin.readString(), sin.readStringList(), WriteRequest.RefreshPolicy.readFrom(sin));
    }

    @Override
    public ActionRequestValidationException validate() {
        ActionRequestValidationException validationException = null;
        if (this.ruleId == null || this.ruleId.isEmpty()) {
            validationException = addValidationError("ruleId is missing", validationException);
        }
        if (this.detectorIds == null || this.detectorIds.isEmpty()) {
            validationException = addValidationError("detectorIds is missing", validationException);
        }
        return validationException;
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeString(this.ruleId);
        out.writeStringCollection(this.detectorIds);
        this.refreshPolicy.writeTo(out);
    }

    public String getRuleId() {
        return this.ruleId;
    }

    public List<String> getDetectorIds() {
        return this.detectorIds;
    }

    public WriteRequest.RefreshPolicy getRefreshPolicy() {
        return this.refreshPolicy;
    }
}
