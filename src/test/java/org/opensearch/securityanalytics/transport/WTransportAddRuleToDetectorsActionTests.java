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

import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.ActionType;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.WriteRequest;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.index.get.GetResult;
import org.opensearch.rest.RestRequest;
import org.opensearch.securityanalytics.TestHelpers;
import org.opensearch.securityanalytics.action.IndexDetectorAction;
import org.opensearch.securityanalytics.action.IndexDetectorRequest;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.model.DetectorRule;
import org.opensearch.tasks.Task;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import com.wazuh.securityanalytics.action.WAddRuleToDetectorsRequest;
import com.wazuh.securityanalytics.action.WAddRuleToDetectorsResponse;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link WTransportAddRuleToDetectorsAction}: a custom rule is added back to the
 * detectors a rule delete removed it from, and nothing else of the detector changes.
 */
public class WTransportAddRuleToDetectorsActionTests extends OpenSearchTestCase {

    private static Detector detector(String... customRuleIds) {
        DetectorInput input =
                new DetectorInput(
                        "detector input",
                        List.of("wazuh-events-v5-other"),
                        List.of(customRuleIds).stream().map(DetectorRule::new).collect(Collectors.toList()),
                        List.of(new DetectorRule("prepackaged-1")));
        return TestHelpers.randomDetectorWithInputs(List.of(input));
    }

    private static List<String> customRuleIds(Detector detector) {
        return detector.getInputs().get(0).getCustomRules().stream()
                .map(DetectorRule::getId)
                .collect(Collectors.toList());
    }

    /** The rule is appended to the custom rules; the other rules stay. */
    public void testAddsAMissingRule() {
        Detector detector = WTransportAddRuleToDetectorsActionTests.detector("rule-a");

        assertTrue(WTransportAddRuleToDetectorsAction.addCustomRule(detector, "rule-b"));
        assertEquals(
                List.of("rule-a", "rule-b"),
                WTransportAddRuleToDetectorsActionTests.customRuleIds(detector));
        assertEquals(
                List.of("prepackaged-1"),
                detector.getInputs().get(0).getPrePackagedRules().stream()
                        .map(DetectorRule::getId)
                        .collect(Collectors.toList()));
    }

    /** A detector that already holds the rule is left as it is. */
    public void testLeavesADetectorThatHoldsTheRule() {
        Detector detector = WTransportAddRuleToDetectorsActionTests.detector("rule-a", "rule-b");

        assertFalse(WTransportAddRuleToDetectorsAction.addCustomRule(detector, "rule-b"));
        assertEquals(
                List.of("rule-a", "rule-b"),
                WTransportAddRuleToDetectorsActionTests.customRuleIds(detector));
    }

    /** A detector with no inputs has nowhere to hold a rule. */
    public void testIgnoresADetectorWithoutInputs() {
        Detector detector = mock(Detector.class);
        when(detector.getInputs()).thenReturn(List.of());

        assertFalse(WTransportAddRuleToDetectorsAction.addCustomRule(detector, "rule-a"));
    }

    private static GetResponse stored(String id, Detector detector) throws Exception {
        XContentBuilder builder = XContentFactory.jsonBuilder();
        detector.toXContent(builder, new ToXContent.MapParams(Map.of("with_type", "true")));
        return new GetResponse(
                new GetResult(
                        Detector.DETECTORS_INDEX,
                        id,
                        0,
                        1,
                        3,
                        true,
                        BytesReference.bytes(builder),
                        null,
                        null));
    }

    private static GetResponse missing(String id) {
        return new GetResponse(
                new GetResult(Detector.DETECTORS_INDEX, id, -2, 0, -1, false, null, null, null));
    }

    /**
     * Each detector is handled on its own: the one without the rule is updated through the normal
     * update path as an internal caller, the one that holds it and the one that no longer exists are
     * skipped, and the one whose update fails does not stop the rest. The request then fails, naming
     * that detector.
     */
    @SuppressWarnings("unchecked")
    public void testUpdatesEachDetectorAndNamesTheOnesThatFailed() throws Exception {
        Map<String, GetResponse> detectors =
                Map.of(
                        "d-without",
                        WTransportAddRuleToDetectorsActionTests.stored(
                                "d-without", WTransportAddRuleToDetectorsActionTests.detector("rule-a")),
                        "d-with",
                        WTransportAddRuleToDetectorsActionTests.stored(
                                "d-with", WTransportAddRuleToDetectorsActionTests.detector("rule-a", "rule-x")),
                        "d-gone",
                        WTransportAddRuleToDetectorsActionTests.missing("d-gone"),
                        "d-failing",
                        WTransportAddRuleToDetectorsActionTests.stored(
                                "d-failing", WTransportAddRuleToDetectorsActionTests.detector("rule-b")));
        Client client = mock(Client.class);
        doAnswer(
                        invocation -> {
                            GetRequest request = invocation.getArgument(0);
                            invocation
                                    .<ActionListener<GetResponse>>getArgument(1)
                                    .onResponse(detectors.get(request.id()));
                            return null;
                        })
                .when(client)
                .get(any(GetRequest.class), any(ActionListener.class));
        List<String> sent = new ArrayList<>();
        doAnswer(
                        invocation -> {
                            IndexDetectorRequest request = invocation.getArgument(1);
                            sent.add(
                                    request.getDetectorId()
                                            + " "
                                            + request.getMethod()
                                            + " internal="
                                            + request.isInternalCaller()
                                            + " "
                                            + WTransportAddRuleToDetectorsActionTests.customRuleIds(
                                                    request.getDetector()));
                            ActionListener<Object> listener = invocation.getArgument(2);
                            if ("d-failing".equals(request.getDetectorId())) {
                                listener.onFailure(
                                        new OpenSearchStatusException("invented failure", RestStatus.BAD_REQUEST));
                            } else {
                                listener.onResponse(null);
                            }
                            return null;
                        })
                .when(client)
                .execute(eq(IndexDetectorAction.INSTANCE), any(), any());
        WTransportAddRuleToDetectorsAction action =
                new WTransportAddRuleToDetectorsAction(
                        mock(TransportService.class),
                        client,
                        mock(ActionFilters.class),
                        TestHelpers.xContentRegistry());

        AtomicReference<WAddRuleToDetectorsResponse> response = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        action.doExecute(
                mock(Task.class),
                new WAddRuleToDetectorsRequest(
                        "rule-x",
                        List.of("d-without", "d-with", "d-gone", "d-failing"),
                        WriteRequest.RefreshPolicy.IMMEDIATE),
                ActionListener.wrap(response::set, failure::set));

        assertEquals(
                List.of(
                        "d-without " + RestRequest.Method.PUT + " internal=true [rule-a, rule-x]",
                        "d-failing " + RestRequest.Method.PUT + " internal=true [rule-b, rule-x]"),
                sent);
        assertNull(response.get());
        assertTrue(failure.get() instanceof OpenSearchStatusException);
        assertEquals(RestStatus.BAD_REQUEST, ((OpenSearchStatusException) failure.get()).status());
        assertEquals(
                "Failed to add rule [rule-x] to detectors [d-failing]: invented failure",
                failure.get().getMessage());
    }

    /** When every detector could be handled, the answer lists the ones that were updated. */
    @SuppressWarnings("unchecked")
    public void testListsTheUpdatedDetectors() throws Exception {
        GetResponse without =
                WTransportAddRuleToDetectorsActionTests.stored(
                        "d-without", WTransportAddRuleToDetectorsActionTests.detector("rule-a"));
        Client client = mock(Client.class);
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<GetResponse>>getArgument(1).onResponse(without);
                            return null;
                        })
                .when(client)
                .get(any(GetRequest.class), any(ActionListener.class));
        doAnswer(
                        invocation -> {
                            invocation.<ActionListener<Object>>getArgument(2).onResponse(null);
                            return null;
                        })
                .when(client)
                .execute(any(ActionType.class), any(), any());
        WTransportAddRuleToDetectorsAction action =
                new WTransportAddRuleToDetectorsAction(
                        mock(TransportService.class),
                        client,
                        mock(ActionFilters.class),
                        TestHelpers.xContentRegistry());

        AtomicReference<WAddRuleToDetectorsResponse> response = new AtomicReference<>();
        action.doExecute(
                mock(Task.class),
                new WAddRuleToDetectorsRequest(
                        "rule-x", List.of("d-without"), WriteRequest.RefreshPolicy.IMMEDIATE),
                ActionListener.wrap(response::set, e -> fail(e.getMessage())));

        assertEquals(List.of("d-without"), response.get().getUpdatedDetectorIds());
    }
}
