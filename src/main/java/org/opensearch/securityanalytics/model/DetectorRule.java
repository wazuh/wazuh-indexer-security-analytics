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

import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.common.io.stream.Writeable;
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.core.xcontent.XContentParserUtils;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A rule a detector runs, referenced by its Content Manager id.
 *
 * <p>It also records where the rule comes from: the integration it belongs to and its space ({@code
 * standard} or {@code custom}). A user detector may hold Standard rules in {@code
 * pre_packaged_rules} and Custom rules in {@code custom_rules}, from different integrations, so the
 * detector's {@code detector_type} alone does not say where each rule comes from. The origin is
 * derived by Security Analytics from the stored rule every time the detector is saved; a value sent
 * by a client is never kept. It is part of the detector document and of the REST responses, but not
 * of the transport stream: detectors are only built and read on the node that handles the request,
 * and leaving the stream as it is keeps nodes of different versions readable to each other.
 *
 * <p>Two references are equal when their ids are: the origin is derived data, so comparing a stored
 * detector with an incoming one that carries no origin still finds them equal.
 */
public class DetectorRule implements Writeable, ToXContentObject {

    private String id;

    private String integration;

    private String space;

    private static final List<String> INVALID_CHARACTERS = List.of(" ", "[", "]", "{", "}", "(", ")");

    protected static final String RULE_ID_FIELD = "id";
    protected static final String INTEGRATION_FIELD = "integration";
    protected static final String SPACE_FIELD = "space";

    public DetectorRule(String id) {
        this(id, null, null);
    }

    /**
     * Creates a rule reference with its origin.
     *
     * @param id the rule id
     * @param integration the integration the rule belongs to, or {@code null} if unknown
     * @param space the space of the rule, or {@code null} if unknown
     */
    public DetectorRule(String id, String integration, String space) {
        if (id == null || id.isEmpty()) {
            throw new IllegalArgumentException("Custom Rule id is invalid");
        }
        this.id = id;
        this.integration = integration;
        this.space = space;
    }

    public DetectorRule(StreamInput sin) throws IOException {
        this(sin.readString());
    }

    public Map<String, Object> asTemplateArg() {
        return Map.of(RULE_ID_FIELD, id);
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeString(id);
    }

    @Override
    public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
        builder.startObject().field(RULE_ID_FIELD, id);
        if (integration != null) {
            builder.field(INTEGRATION_FIELD, integration);
        }
        if (space != null) {
            builder.field(SPACE_FIELD, space);
        }
        return builder.endObject();
    }

    public static DetectorRule parse(XContentParser xcp) throws IOException {
        String id = null;
        String integration = null;
        String space = null;

        XContentParserUtils.ensureExpectedToken(
                XContentParser.Token.START_OBJECT, xcp.currentToken(), xcp);
        while (xcp.nextToken() != XContentParser.Token.END_OBJECT) {
            String fieldName = xcp.currentName();
            xcp.nextToken();

            switch (fieldName) {
                case RULE_ID_FIELD:
                    id = xcp.text();
                    break;
                case INTEGRATION_FIELD:
                    integration = xcp.textOrNull();
                    break;
                case SPACE_FIELD:
                    space = xcp.textOrNull();
                    break;
                default:
                    xcp.skipChildren();
            }
        }
        return new DetectorRule(id, integration, space);
    }

    public static DetectorRule readFrom(StreamInput sin) throws IOException {
        return new DetectorRule(sin);
    }

    public String getId() {
        return id;
    }

    /** Returns the integration the rule belongs to, or {@code null} when it was not recorded. */
    public String getIntegration() {
        return integration;
    }

    /** Returns the space of the rule, or {@code null} when it was not recorded. */
    public String getSpace() {
        return space;
    }

    @Override
    public boolean equals(Object object) {
        if (this == object) return true;
        if (object == null || getClass() != object.getClass()) return false;
        DetectorRule that = (DetectorRule) object;
        return Objects.equals(id, that.id);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id);
    }
}
