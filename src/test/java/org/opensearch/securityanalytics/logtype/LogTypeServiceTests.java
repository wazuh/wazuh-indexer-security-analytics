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
package org.opensearch.securityanalytics.logtype;

import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.index.IndexRequest;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.securityanalytics.model.FieldMappingDoc;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.client.Client;
import org.junit.Before;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.mockito.ArgumentMatchers;

import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** The field mappings of rules sent together are written in batches that lose no log type. */
public class LogTypeServiceTests extends OpenSearchTestCase {

    /** What the index holds: the log types of each field. */
    private final Map<String, Set<String>> index = new TreeMap<>();

    /** The writes that were sent and not answered yet. */
    private final List<Runnable> unanswered = new ArrayList<>();

    private final List<BulkRequest> writes = new ArrayList<>();

    private Client client;
    private LogTypeService service;

    @Before
    public void setUpService() {
        this.client = mock(Client.class);
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        when(this.client.threadPool()).thenReturn(threadPool);
        this.answerWrites(false);

        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.getSettings()).thenReturn(Settings.EMPTY);
        when(clusterService.getClusterSettings())
                .thenReturn(
                        new ClusterSettings(
                                Settings.EMPTY, Set.of(SecurityAnalyticsSettings.DEFAULT_MAPPING_SCHEMA)));
        this.service =
                new LogTypeService(
                        this.client,
                        clusterService,
                        NamedXContentRegistry.EMPTY,
                        mock(BuiltinLogTypeLoader.class)) {
                    @Override
                    public void ensureConfigIndexIsInitialized(ActionListener<Void> listener) {
                        listener.onResponse(null);
                    }

                    @Override
                    public void getAllFieldMappings(ActionListener<List<FieldMappingDoc>> listener) {
                        List<FieldMappingDoc> stored = new ArrayList<>();
                        LogTypeServiceTests.this.index.forEach(
                                (field, logTypes) ->
                                        stored.add(
                                                new FieldMappingDoc(
                                                        field + "|" + field,
                                                        field,
                                                        new HashMap<>(Map.of(this.getDefaultSchemaField(), field)),
                                                        new HashSet<>(logTypes))));
                        listener.onResponse(stored);
                    }
                };
    }

    /** A write reaches the index when it is answered, as a refresh would make it visible. */
    private void answerWrites(boolean fail) {
        doAnswer(
                        invocation -> {
                            BulkRequest request = invocation.getArgument(0);
                            ActionListener<BulkResponse> listener = invocation.getArgument(1);
                            this.writes.add(request);
                            this.unanswered.add(
                                    () -> {
                                        if (fail) {
                                            listener.onFailure(new IllegalStateException("invented failure"));
                                            return;
                                        }
                                        request
                                                .requests()
                                                .forEach(
                                                        write -> {
                                                            Map<String, Object> source = ((IndexRequest) write).sourceAsMap();
                                                            Set<String> logTypes = new TreeSet<>();
                                                            ((List<?>) source.get("log_types"))
                                                                    .forEach(type -> logTypes.add((String) type));
                                                            this.index.put((String) source.get("raw_field"), logTypes);
                                                        });
                                        listener.onResponse(new BulkResponse(new BulkItemResponse[0], 1));
                                    });
                            return null;
                        })
                .when(this.client)
                .bulk(ArgumentMatchers.any(), ArgumentMatchers.any());
    }

    private void send(List<String> answers, String logType, String... fields) {
        List<FieldMappingDoc> docs = new ArrayList<>();
        for (String field : fields) {
            docs.add(
                    new FieldMappingDoc(
                            field,
                            new HashMap<>(Map.of(this.service.getDefaultSchemaField(), field)),
                            Set.of(logType)));
        }
        this.service.indexFieldMappingsForWazuh(
                docs,
                ActionListener.wrap(
                        v -> answers.add(logType + " ok"), e -> answers.add(logType + " failed")));
    }

    private void answerNext() {
        this.unanswered.removeFirst().run();
    }

    public void testRulesSentTogetherShareOneWrite() {
        List<String> answers = new ArrayList<>();
        this.send(answers, "apache", "url.path");
        this.send(answers, "windows", "process.name", "user.name");
        this.send(answers, "linux", "process.name");
        this.send(answers, "nginx", "url.path");

        // The first is on its way; the others wait for it.
        assertEquals(1, this.writes.size());
        this.answerNext();
        assertEquals(List.of("apache ok"), answers);
        assertEquals(2, this.writes.size());
        this.answerNext();

        assertEquals(List.of("apache ok", "windows ok", "linux ok", "nginx ok"), answers);
        assertEquals("one write for the three that waited", 2, this.writes.size());
        for (BulkRequest write : this.writes) {
            assertEquals(WriteRequest.RefreshPolicy.IMMEDIATE, write.getRefreshPolicy());
        }
        // A field keeps the log type of every rule that uses it, in the same batch or not.
        assertEquals(
                Map.of(
                        "url.path", Set.of("apache", "nginx"),
                        "process.name", Set.of("windows", "linux"),
                        "user.name", Set.of("windows")),
                this.index);
    }

    public void testMappingsAlreadyStoredAreNotWritten() {
        this.index.put("process.name", new TreeSet<>(Set.of("windows", "linux")));
        List<String> answers = new ArrayList<>();
        this.send(answers, "linux", "process.name");

        assertEquals(List.of("linux ok"), answers);
        assertEquals(0, this.writes.size());
    }

    public void testAFailedWriteDoesNotStopTheNextOne() {
        List<String> answers = new ArrayList<>();
        this.answerWrites(true);
        this.send(answers, "apache", "url.path");
        this.answerWrites(false);
        this.send(answers, "nginx", "url.path");
        this.answerNext();
        assertEquals(List.of("apache failed"), answers);
        this.answerNext();

        assertEquals(List.of("apache failed", "nginx ok"), answers);
        assertEquals(Map.of("url.path", Set.of("nginx")), this.index);
    }

    public void testACallerThatFailsDoesNotAffectTheOthers() {
        List<String> answers = new ArrayList<>();
        this.send(answers, "apache", "url.path");
        this.service.indexFieldMappingsForWazuh(
                List.of(
                        new FieldMappingDoc(
                                "user.name",
                                new HashMap<>(Map.of(this.service.getDefaultSchemaField(), "user.name")),
                                Set.of("windows"))),
                new ActionListener<>() {
                    @Override
                    public void onResponse(Void unused) {
                        answers.add("windows threw");
                        throw new IllegalStateException("invented failure");
                    }

                    @Override
                    public void onFailure(Exception e) {
                        answers.add("windows failed");
                        throw new IllegalStateException(e);
                    }
                });
        this.send(answers, "linux", "process.name");
        this.answerNext();
        this.answerNext();

        assertTrue(answers.toString(), answers.contains("linux ok"));
        assertEquals(
                "each caller is answered once", 1, answers.stream().filter("linux ok"::equals).count());
        this.send(answers, "nginx", "url.path");
        this.answerNext();
        assertTrue("later writes go on", answers.contains("nginx ok"));
    }
}
