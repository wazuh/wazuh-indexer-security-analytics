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
package org.opensearch.securityanalytics.transport;

import org.opensearch.action.FailedNodeException;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.nodes.TransportNodesAction;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusAction;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusRequest;
import org.opensearch.securityanalytics.action.EventsBackpressureStatusResponse;
import org.opensearch.securityanalytics.correlation.EventsWriteBlock;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;

import java.io.IOException;
import java.util.List;

/**
 * Collects from every node whether its correlation backlog holds the events write block. A node
 * answers from memory, on the transport thread, so a node whose thread pools are saturated still
 * answers.
 */
public class TransportEventsBackpressureStatusAction
        extends TransportNodesAction<
                EventsBackpressureStatusRequest,
                EventsBackpressureStatusResponse,
                EventsBackpressureStatusRequest.NodeRequest,
                EventsBackpressureStatusResponse.NodeStatus> {

    private final EventsWriteBlock eventsWriteBlock;

    @Inject
    public TransportEventsBackpressureStatusAction(
            ThreadPool threadPool,
            ClusterService clusterService,
            TransportService transportService,
            ActionFilters actionFilters,
            EventsWriteBlock eventsWriteBlock) {
        super(
                EventsBackpressureStatusAction.NAME,
                threadPool,
                clusterService,
                transportService,
                actionFilters,
                EventsBackpressureStatusRequest::new,
                EventsBackpressureStatusRequest.NodeRequest::new,
                ThreadPool.Names.SAME,
                EventsBackpressureStatusResponse.NodeStatus.class);
        this.eventsWriteBlock = eventsWriteBlock;
    }

    @Override
    protected EventsBackpressureStatusResponse newResponse(
            EventsBackpressureStatusRequest request,
            List<EventsBackpressureStatusResponse.NodeStatus> responses,
            List<FailedNodeException> failures) {
        return new EventsBackpressureStatusResponse(
                this.clusterService.getClusterName(), responses, failures);
    }

    @Override
    protected EventsBackpressureStatusRequest.NodeRequest newNodeRequest(
            EventsBackpressureStatusRequest request) {
        return new EventsBackpressureStatusRequest.NodeRequest();
    }

    @Override
    protected EventsBackpressureStatusResponse.NodeStatus newNodeResponse(StreamInput in)
            throws IOException {
        return new EventsBackpressureStatusResponse.NodeStatus(in);
    }

    @Override
    protected EventsBackpressureStatusResponse.NodeStatus nodeOperation(
            EventsBackpressureStatusRequest.NodeRequest request) {
        return this.eventsWriteBlock.localStatus(this.clusterService.localNode());
    }
}
