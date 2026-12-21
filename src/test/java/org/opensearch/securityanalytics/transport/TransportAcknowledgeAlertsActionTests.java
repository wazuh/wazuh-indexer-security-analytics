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

import org.opensearch.OpenSearchException;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.commons.alerting.action.AcknowledgeAlertRequest;
import org.opensearch.commons.alerting.action.AcknowledgeAlertResponse;
import org.opensearch.commons.alerting.action.AlertingActions;
import org.opensearch.commons.alerting.action.GetAlertsResponse;
import org.opensearch.commons.alerting.model.Alert;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.securityanalytics.action.AckAlertsRequest;
import org.opensearch.securityanalytics.action.AckAlertsResponse;
import org.opensearch.securityanalytics.action.GetDetectorRequest;
import org.opensearch.securityanalytics.action.GetDetectorResponse;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.node.NodeClient;
import org.junit.Assert;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link TransportAcknowledgeAlertsAction}: what the action answers for alert ids
 * that the lookup does not find or that another detector's monitor raised.
 */
public class TransportAcknowledgeAlertsActionTests extends OpenSearchTestCase {

    private static final String DETECTOR_ID = "detector-under-test";
    private static final String MONITOR_ID = "monitor-of-the-detector";
    private static final String OWN_ALERT = "alert-of-the-detector";
    private static final String UNKNOWN_ALERT = "alert-that-does-not-exist";

    /**
     * Stands for the detector lookup and for Alerting: answers the alerts lookup with {@code found},
     * acknowledges every requested alert that is not in {@code alertingMissing}, and records the
     * acknowledge requests it receives.
     */
    private static final class Fake {
        final NodeClient client = mock(NodeClient.class);
        final TransportGetDetectorAction getDetector = mock(TransportGetDetectorAction.class);
        final List<AcknowledgeAlertRequest> acks = new ArrayList<>();
        List<Alert> found = List.of();
        List<String> alertingMissing = List.of();

        @SuppressWarnings("unchecked")
        Fake() {
            Detector detector = mock(Detector.class);
            when(detector.getId()).thenReturn(DETECTOR_ID);
            when(detector.getDetectorType()).thenReturn("windows");
            when(detector.getMonitorIds()).thenReturn(List.of(MONITOR_ID));
            doAnswer(
                            invocation -> {
                                ActionListener<GetDetectorResponse> listener = invocation.getArgument(2);
                                listener.onResponse(
                                        new GetDetectorResponse(DETECTOR_ID, 1L, RestStatus.OK, detector));
                                return null;
                            })
                    .when(this.getDetector)
                    .doExecute(any(Task.class), any(GetDetectorRequest.class), any(ActionListener.class));
            doAnswer(
                            invocation -> {
                                ActionListener<GetAlertsResponse> listener = invocation.getArgument(2);
                                listener.onResponse(new GetAlertsResponse(this.found, this.found.size()));
                                return null;
                            })
                    .when(this.client)
                    .execute(eq(AlertingActions.GET_ALERTS_ACTION_TYPE), any(), any(ActionListener.class));
            doAnswer(
                            invocation -> {
                                AcknowledgeAlertRequest request = invocation.getArgument(1);
                                this.acks.add(request);
                                List<Alert> acknowledged = new ArrayList<>();
                                for (Alert alert : this.found) {
                                    if (request.getAlertIds().contains(alert.getId())
                                            && !this.alertingMissing.contains(alert.getId())) {
                                        acknowledged.add(alert);
                                    }
                                }
                                ActionListener<AcknowledgeAlertResponse> listener = invocation.getArgument(2);
                                listener.onResponse(
                                        new AcknowledgeAlertResponse(
                                                acknowledged, List.of(), this.alertingMissing));
                                return null;
                            })
                    .when(this.client)
                    .execute(
                            eq(AlertingActions.ACKNOWLEDGE_ALERTS_ACTION_TYPE),
                            any(),
                            any(ActionListener.class));
        }
    }

    private static Alert alert(String id, String monitorId) {
        return new Alert(
                id, 1L, 5, monitorId, "", "", "monitor-name", 1L, null, "trigger-id", "trigger-name",
                List.of(), List.of(), Alert.State.ACTIVE, Instant.EPOCH, null, null, null, null,
                List.of(), "1", List.of(), null, null, List.of(), null);
    }

    /** Runs the action and returns what the listener got: the response or the exception. */
    private static Object run(Fake fake, List<String> alertIds) {
        ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.getThreadContext()).thenReturn(new ThreadContext(Settings.EMPTY));
        ClusterService clusterService = mock(ClusterService.class);
        when(clusterService.getClusterSettings())
                .thenReturn(
                        new ClusterSettings(
                                Settings.EMPTY, Set.of(SecurityAnalyticsSettings.FILTER_BY_BACKEND_ROLES)));
        TransportAcknowledgeAlertsAction action =
                new TransportAcknowledgeAlertsAction(
                        mock(TransportService.class),
                        mock(ActionFilters.class),
                        clusterService,
                        threadPool,
                        Settings.EMPTY,
                        fake.getDetector,
                        mock(NamedXContentRegistry.class),
                        fake.client);
        AtomicReference<Object> outcome = new AtomicReference<>();
        AtomicInteger calls = new AtomicInteger();
        action.doExecute(
                mock(Task.class),
                new AckAlertsRequest(DETECTOR_ID, alertIds),
                ActionListener.<AckAlertsResponse>wrap(
                        response -> {
                            calls.incrementAndGet();
                            outcome.set(response);
                        },
                        e -> {
                            calls.incrementAndGet();
                            outcome.set(e);
                        }));
        Assert.assertEquals("listener calls", 1, calls.get());
        return outcome.get();
    }

    private static void assertRefused(Object outcome, RestStatus status, String message) {
        Assert.assertTrue("got " + outcome, outcome instanceof OpenSearchException);
        OpenSearchException e = (OpenSearchException) outcome;
        Assert.assertEquals(e.getMessage(), status, e.status());
        Assert.assertEquals(OpenSearchStatusException.class, e.getClass());
        Assert.assertEquals(message, e.getMessage());
    }

    /** Alert ids that the lookup does not find answer 404 naming each id once, and nothing is acknowledged. */
    public void testUnknownAlertsAreNotFound() {
        Fake fake = new Fake();
        Object outcome =
                TransportAcknowledgeAlertsActionTests.run(
                        fake, List.of(UNKNOWN_ALERT, "another-unknown-alert", UNKNOWN_ALERT));
        TransportAcknowledgeAlertsActionTests.assertRefused(
                outcome,
                RestStatus.NOT_FOUND,
                "Alerts [alert-that-does-not-exist, another-unknown-alert] are not found for detector"
                        + " detector-under-test");
        Assert.assertEquals(0, fake.acks.size());
    }

    /** An alert raised by a monitor of another detector answers 400 naming it. */
    public void testAlertOfAnotherDetectorIsBadRequest() {
        Fake fake = new Fake();
        fake.found =
                List.of(
                        TransportAcknowledgeAlertsActionTests.alert(
                                "alert-of-another-detector", "monitor-of-another-detector"));
        Object outcome =
                TransportAcknowledgeAlertsActionTests.run(fake, List.of("alert-of-another-detector"));
        TransportAcknowledgeAlertsActionTests.assertRefused(
                outcome,
                RestStatus.BAD_REQUEST,
                "Alerts [alert-of-another-detector] do not belong to detector detector-under-test");
        Assert.assertEquals(0, fake.acks.size());
    }

    /**
     * One alert of another detector refuses the whole request: the answer names only that alert, and
     * the detector's own alert is not acknowledged.
     */
    public void testAlertOfAnotherDetectorRefusesTheWholeRequest() {
        Fake fake = new Fake();
        fake.found =
                List.of(
                        TransportAcknowledgeAlertsActionTests.alert(OWN_ALERT, MONITOR_ID),
                        TransportAcknowledgeAlertsActionTests.alert(
                                "alert-of-another-detector", "monitor-of-another-detector"));
        Object outcome =
                TransportAcknowledgeAlertsActionTests.run(
                        fake, List.of(OWN_ALERT, "alert-of-another-detector", UNKNOWN_ALERT));
        TransportAcknowledgeAlertsActionTests.assertRefused(
                outcome,
                RestStatus.BAD_REQUEST,
                "Alerts [alert-of-another-detector] do not belong to detector detector-under-test");
        Assert.assertEquals(0, fake.acks.size());
    }

    /** An unknown id next to a known one is listed once under missing, and only the known one is sent on. */
    public void testUnknownAlertNextToAKnownOneIsListedAsMissing() {
        Fake fake = new Fake();
        fake.found = List.of(TransportAcknowledgeAlertsActionTests.alert(OWN_ALERT, MONITOR_ID));
        Object outcome =
                TransportAcknowledgeAlertsActionTests.run(
                        fake, List.of(OWN_ALERT, UNKNOWN_ALERT, UNKNOWN_ALERT));
        Assert.assertTrue("got " + outcome, outcome instanceof AckAlertsResponse);
        AckAlertsResponse response = (AckAlertsResponse) outcome;
        Assert.assertEquals(1, response.getAcknowledged().size());
        Assert.assertEquals(OWN_ALERT, response.getAcknowledged().get(0).getId());
        Assert.assertEquals(0, response.getFailed().size());
        Assert.assertEquals(List.of(UNKNOWN_ALERT), response.getMissing());
        Assert.assertEquals(1, fake.acks.size());
        Assert.assertEquals(MONITOR_ID, fake.acks.get(0).getMonitorId());
        Assert.assertEquals(List.of(OWN_ALERT), fake.acks.get(0).getAlertIds());
    }

    /** The ids that Alerting reports as missing stay in the answer next to the ones not found. */
    public void testMissingKeepsWhatAlertingReports() {
        Fake fake = new Fake();
        fake.found =
                List.of(
                        TransportAcknowledgeAlertsActionTests.alert(OWN_ALERT, MONITOR_ID),
                        TransportAcknowledgeAlertsActionTests.alert("alert-in-history", MONITOR_ID));
        fake.alertingMissing = List.of("alert-in-history");
        Object outcome =
                TransportAcknowledgeAlertsActionTests.run(
                        fake, List.of(OWN_ALERT, "alert-in-history", UNKNOWN_ALERT));
        Assert.assertTrue("got " + outcome, outcome instanceof AckAlertsResponse);
        AckAlertsResponse response = (AckAlertsResponse) outcome;
        Assert.assertEquals(1, response.getAcknowledged().size());
        Assert.assertEquals(
                Set.of("alert-in-history", UNKNOWN_ALERT), Set.copyOf(response.getMissing()));
        Assert.assertEquals(2, response.getMissing().size());
    }
}
