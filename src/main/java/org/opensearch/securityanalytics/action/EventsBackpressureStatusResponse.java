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

import org.opensearch.action.FailedNodeException;
import org.opensearch.action.support.nodes.BaseNodeResponse;
import org.opensearch.action.support.nodes.BaseNodesResponse;
import org.opensearch.cluster.ClusterName;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;

import java.io.IOException;
import java.util.List;

/** Response of {@link EventsBackpressureStatusAction}: the backpressure state of each node. */
public class EventsBackpressureStatusResponse
        extends BaseNodesResponse<EventsBackpressureStatusResponse.NodeStatus> {

    public EventsBackpressureStatusResponse(StreamInput in) throws IOException {
        super(in);
    }

    public EventsBackpressureStatusResponse(
            ClusterName clusterName, List<NodeStatus> nodes, List<FailedNodeException> failures) {
        super(clusterName, nodes, failures);
    }

    @Override
    protected List<NodeStatus> readNodesFrom(StreamInput in) throws IOException {
        return in.readList(NodeStatus::new);
    }

    @Override
    protected void writeNodesTo(StreamOutput out, List<NodeStatus> nodes) throws IOException {
        out.writeList(nodes);
    }

    /**
     * Whether a node holds the events write block, that is, whether its correlation backlog reached
     * the high watermark and has not fallen back to the low one, with the backlog it last saw.
     */
    public static class NodeStatus extends BaseNodeResponse {
        private final boolean holding;
        private final int pending;
        private final int maxPending;

        public NodeStatus(DiscoveryNode node, boolean holding, int pending, int maxPending) {
            super(node);
            this.holding = holding;
            this.pending = pending;
            this.maxPending = maxPending;
        }

        public NodeStatus(StreamInput in) throws IOException {
            super(in);
            this.holding = in.readBoolean();
            this.pending = in.readVInt();
            this.maxPending = in.readVInt();
        }

        @Override
        public void writeTo(StreamOutput out) throws IOException {
            super.writeTo(out);
            out.writeBoolean(this.holding);
            out.writeVInt(this.pending);
            out.writeVInt(this.maxPending);
        }

        public boolean isHolding() {
            return this.holding;
        }

        public int getPending() {
            return this.pending;
        }

        public int getMaxPending() {
            return this.maxPending;
        }
    }
}
