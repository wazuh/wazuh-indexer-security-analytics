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
import org.opensearch.common.lifecycle.AbstractLifecycleComponent;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.After;

import java.util.concurrent.atomic.AtomicReference;

/** Unit tests for {@link NodeShutdown}. */
public class NodeShutdownTests extends OpenSearchTestCase {

    /** Returns a component like the cluster service, to start and stop in a test. */
    public static AbstractLifecycleComponent idleComponent() {
        return new AbstractLifecycleComponent() {
            @Override
            protected void doStart() {}

            @Override
            protected void doStop() {}

            @Override
            protected void doClose() {}
        };
    }

    /** Leaves the node shutting down. Undo it with {@link #resetShutdown()}. */
    public static void stopNode() {
        AbstractLifecycleComponent clusterService = idleComponent();
        NodeShutdown.watch(clusterService);
        clusterService.start();
        clusterService.stop();
    }

    /** The flag is JVM-wide: leaves a running node behind for the tests that follow. */
    @After
    public void resetShutdown() {
        NodeShutdown.watch(idleComponent());
    }

    /** The level drops when the component starts stopping, not before, and a new node starts anew. */
    public void testLevelDropsWhenTheNodeStops() {
        AtomicReference<Level> whileStopping = new AtomicReference<>();
        AbstractLifecycleComponent clusterService =
                new AbstractLifecycleComponent() {
                    @Override
                    protected void doStart() {}

                    @Override
                    protected void doStop() {
                        whileStopping.set(NodeShutdown.levelFor(Level.ERROR));
                    }

                    @Override
                    protected void doClose() {}
                };
        NodeShutdown.watch(clusterService);
        clusterService.start();
        assertEquals(Level.ERROR, NodeShutdown.levelFor(Level.ERROR));

        clusterService.stop();
        assertEquals("the requests are cut during the stop", Level.DEBUG, whileStopping.get());

        NodeShutdown.watch(idleComponent());
        assertEquals(Level.ERROR, NodeShutdown.levelFor(Level.ERROR));
    }
}
