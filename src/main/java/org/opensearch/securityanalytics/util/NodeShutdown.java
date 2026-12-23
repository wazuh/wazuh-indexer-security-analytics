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
package org.opensearch.securityanalytics.util;

import org.apache.logging.log4j.Level;
import org.opensearch.common.lifecycle.LifecycleComponent;
import org.opensearch.common.lifecycle.LifecycleListener;

/**
 * Tells whether the local node is shutting down, so that the requests it cuts are not logged as
 * errors.
 *
 * <p>A node that stops during a content sync fails every request still in flight. The Content
 * Manager keeps the phases of that sync pending and runs them again on the next start, so those
 * failures are an expected outcome of the stop and are logged at debug.
 *
 * <p>The exception is not looked at. A stop fails requests with a closed node or with a lost
 * connection, and a peer that leaves gives both as well. In that case this node keeps running, and
 * nothing repeats what was lost, such as the field mappings of a rule, so it stays an error.
 */
public final class NodeShutdown {

    /** Set once the watched component starts stopping. */
    private static volatile boolean stopping;

    private NodeShutdown() {}

    /**
     * Starts watching the given component, normally the node's cluster service, and forgets a stop
     * seen on a component watched before (a node restarted in the same JVM by the test framework).
     *
     * @param component the component whose stop marks the node as shutting down
     */
    public static void watch(LifecycleComponent component) {
        stopping = false;
        component.addLifecycleListener(
                new LifecycleListener() {
                    @Override
                    public void beforeStop() {
                        stopping = true;
                    }
                });
    }

    /**
     * Returns the level to log a failure at.
     *
     * @param level the level while the node runs
     * @return debug once the local node has started shutting down, the given level otherwise
     */
    public static Level levelFor(Level level) {
        return stopping ? Level.DEBUG : level;
    }
}
