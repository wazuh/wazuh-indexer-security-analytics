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
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Property;
import org.opensearch.common.logging.Loggers;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Collects what a class logs, so a test can assert on the level of a message. */
public final class CapturedLevels extends AbstractAppender implements AutoCloseable {

    private final List<LogEvent> events = new CopyOnWriteArrayList<>();
    private final Class<?> source;

    public CapturedLevels(Class<?> source) {
        super("captured-" + source.getName(), null, null, true, Property.EMPTY_ARRAY);
        this.source = source;
        this.start();
        Loggers.addAppender(LogManager.getLogger(source), this);
    }

    @Override
    public void append(LogEvent event) {
        this.events.add(event.toImmutable());
    }

    /** Returns the messages logged at {@code level}. */
    public List<String> at(Level level) {
        return this.events.stream()
                .filter(event -> event.getLevel() == level)
                .map(event -> event.getMessage().getFormattedMessage())
                .toList();
    }

    /** Returns the messages logged at WARN or above, the ones that the stop must not leave. */
    public List<String> visible() {
        return this.events.stream()
                .filter(event -> event.getLevel().isMoreSpecificThan(Level.WARN))
                .map(event -> event.getMessage().getFormattedMessage())
                .toList();
    }

    @Override
    public void close() {
        Loggers.removeAppender(LogManager.getLogger(this.source), this);
        this.stop();
    }
}
