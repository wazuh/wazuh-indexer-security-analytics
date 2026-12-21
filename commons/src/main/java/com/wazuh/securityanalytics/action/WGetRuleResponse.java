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
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.core.xcontent.XContentBuilder;

import java.io.IOException;
import java.util.List;

/**
 * Response of a rule read: the compiled queries Security Analytics stores for the rule, which are
 * what its detectors run, and the fields they name. It never carries Security Analytics' own id of
 * the rule.
 *
 * @see WGetRuleAction
 */
public class WGetRuleResponse extends ActionResponse implements ToXContentObject {

    /** The compiled queries of the rule, as stored. */
    private final List<String> queries;

    /** The fields the compiled queries name, as stored. */
    private final List<String> queryFieldNames;

    /**
     * Constructs a new WGetRuleResponse.
     *
     * @param queries the compiled queries of the rule
     * @param queryFieldNames the fields the queries name
     */
    public WGetRuleResponse(List<String> queries, List<String> queryFieldNames) {
        super();
        this.queries = queries;
        this.queryFieldNames = queryFieldNames;
    }

    /**
     * Constructs a WGetRuleResponse by deserializing from a stream.
     *
     * @param sin the stream input to read from
     * @throws IOException if an I/O error occurs during deserialization
     */
    public WGetRuleResponse(StreamInput sin) throws IOException {
        this(sin.readStringList(), sin.readStringList());
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeStringCollection(this.queries);
        out.writeStringCollection(this.queryFieldNames);
    }

    @Override
    public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
        return builder
                .startObject()
                .field("queries", this.queries)
                .field("query_field_names", this.queryFieldNames)
                .endObject();
    }

    /**
     * Gets the compiled queries of the rule.
     *
     * @return the compiled queries
     */
    public List<String> getQueries() {
        return this.queries;
    }

    /**
     * Gets the fields the compiled queries name.
     *
     * @return the field names
     */
    public List<String> getQueryFieldNames() {
        return this.queryFieldNames;
    }
}
