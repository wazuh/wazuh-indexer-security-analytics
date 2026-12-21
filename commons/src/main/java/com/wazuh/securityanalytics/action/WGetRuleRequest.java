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
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;

import java.io.IOException;

import static org.opensearch.action.ValidateActions.addValidationError;

/**
 * Request to read a rule stored in Security Analytics, by the id the Content Manager gave it and
 * its space. A Standard rule is stored with that id; a rule of any other space is found by it and
 * the space.
 *
 * @see WGetRuleAction
 */
public class WGetRuleRequest extends ActionRequest {

    /** The space of the Standard rules. */
    public static final String STANDARD_SPACE = "standard";

    /** The rule's Content Manager id ({@code document.id}). */
    private final String documentId;

    /** The rule's space. */
    private final String space;

    /**
     * Constructs a new WGetRuleRequest.
     *
     * @param documentId the rule's Content Manager id
     * @param space the rule's space
     */
    public WGetRuleRequest(String documentId, String space) {
        super();
        this.documentId = documentId;
        this.space = space;
    }

    /**
     * Constructs a WGetRuleRequest by deserializing from a stream.
     *
     * @param sin the stream input to read from
     * @throws IOException if an I/O error occurs during deserialization
     */
    public WGetRuleRequest(StreamInput sin) throws IOException {
        this(sin.readString(), sin.readString());
    }

    @Override
    public ActionRequestValidationException validate() {
        ActionRequestValidationException validationException = null;
        if (this.documentId == null || this.documentId.isEmpty()) {
            validationException = addValidationError("rule id is missing", validationException);
        }
        if (this.space == null || this.space.isEmpty()) {
            validationException = addValidationError("rule space is missing", validationException);
        }
        return validationException;
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeString(this.documentId);
        out.writeString(this.space);
    }

    public String getDocumentId() {
        return this.documentId;
    }

    public String getSpace() {
        return this.space;
    }

    /**
     * Whether the rule is a Standard one, stored with its Content Manager id.
     *
     * @return true for the standard space
     */
    public boolean isStandard() {
        return STANDARD_SPACE.equals(this.space);
    }
}
