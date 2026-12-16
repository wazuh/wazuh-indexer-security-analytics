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
package org.opensearch.securityanalytics.action;

import org.opensearch.action.support.nodes.BaseNodesRequest;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.transport.TransportRequest;

import java.io.IOException;

/** Request of {@link EventsBackpressureStatusAction}, sent to every node of the cluster. */
public class EventsBackpressureStatusRequest
        extends BaseNodesRequest<EventsBackpressureStatusRequest> {

    public EventsBackpressureStatusRequest() {
        super((String[]) null);
    }

    public EventsBackpressureStatusRequest(StreamInput in) throws IOException {
        super(in);
    }

    /** The request each node receives. It carries nothing: a node only reports its own state. */
    public static class NodeRequest extends TransportRequest {
        public NodeRequest() {
            super();
        }

        public NodeRequest(StreamInput in) throws IOException {
            super(in);
        }
    }
}
