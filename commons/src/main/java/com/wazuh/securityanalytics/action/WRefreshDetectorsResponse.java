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
import java.util.Collections;
import java.util.Map;
import java.util.TreeMap;

/**
 * Response of a detector refresh: how many detectors were rebuilt, and which ones failed.
 *
 * @see WRefreshDetectorsAction
 */
public class WRefreshDetectorsResponse extends ActionResponse implements ToXContentObject {

    /** Number of detectors rebuilt. */
    private final int detectors;

    /** Detectors whose rebuild failed, by id, with the reason: they keep their old queries. */
    private final Map<String, String> failed;

    /**
     * Constructs a new WRefreshDetectorsResponse with no failed detector.
     *
     * @param detectors number of detectors rebuilt
     */
    public WRefreshDetectorsResponse(int detectors) {
        this(detectors, Collections.emptyMap());
    }

    /**
     * Constructs a new WRefreshDetectorsResponse.
     *
     * @param detectors number of detectors rebuilt
     * @param failed detectors whose rebuild failed, by id, with the reason
     */
    public WRefreshDetectorsResponse(int detectors, Map<String, String> failed) {
        super();
        this.detectors = detectors;
        this.failed = Collections.unmodifiableMap(new TreeMap<>(failed));
    }

    /**
     * Constructs a WRefreshDetectorsResponse by deserializing from a stream.
     *
     * @param sin the stream input to read from
     * @throws IOException if an I/O error occurs during deserialization
     */
    public WRefreshDetectorsResponse(StreamInput sin) throws IOException {
        this(sin.readVInt(), sin.readMap(StreamInput::readString, StreamInput::readString));
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeVInt(this.detectors);
        out.writeMap(this.failed, StreamOutput::writeString, StreamOutput::writeString);
    }

    @Override
    public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
        return builder
                .startObject()
                .field("detectors", this.detectors)
                .field("failed", this.failed)
                .endObject();
    }

    /**
     * Gets the number of detectors rebuilt.
     *
     * @return the number of detectors rebuilt
     */
    public int getDetectors() {
        return this.detectors;
    }

    /**
     * Gets the detectors whose rebuild failed. They keep the queries compiled before the change.
     *
     * @return the failed detectors, by id, with the reason; empty if every rebuild succeeded
     */
    public Map<String, String> getFailed() {
        return this.failed;
    }
}
