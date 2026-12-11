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

import org.opensearch.action.ActionType;

/**
 * Internal action that asks every node whether its correlation backlog still needs the events write
 * block. It has no REST handler.
 */
public class EventsBackpressureStatusAction extends ActionType<EventsBackpressureStatusResponse> {
    public static final EventsBackpressureStatusAction INSTANCE =
            new EventsBackpressureStatusAction();
    public static final String NAME =
            "cluster:monitor/opensearch/securityanalytics/correlation/events_backpressure";

    private EventsBackpressureStatusAction() {
        super(NAME, EventsBackpressureStatusResponse::new);
    }
}
