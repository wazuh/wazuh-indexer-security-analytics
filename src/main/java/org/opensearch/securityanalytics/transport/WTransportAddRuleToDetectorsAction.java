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

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.opensearch.ExceptionsHelper;
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.xcontent.LoggingDeprecationHandler;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.rest.RestRequest;
import org.opensearch.securityanalytics.action.IndexDetectorAction;
import org.opensearch.securityanalytics.action.IndexDetectorRequest;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.model.DetectorRule;
import org.opensearch.tasks.Task;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.wazuh.securityanalytics.action.WAddRuleToDetectorsAction;
import com.wazuh.securityanalytics.action.WAddRuleToDetectorsRequest;
import com.wazuh.securityanalytics.action.WAddRuleToDetectorsResponse;

/**
 * Adds a custom rule back to detectors, leaving the rest of each detector as it is.
 *
 * <p>Deleting the custom copy of a rule removes it from every detector that uses it (see {@code
 * TransportDeleteRuleAction}). When the content manager rolls back a promotion that deleted such a
 * rule, it creates the rule again and then sends this request with the detectors the rule was
 * removed from. Each detector is fetched by id, the rule is added to the custom rules of its first
 * input, which is where the delete removed it from, and the detector is re-indexed through the
 * normal update path as an internal caller.
 *
 * <p>The detectors are updated one at a time. A detector that no longer exists, or that already
 * holds the rule, is skipped. A detector that cannot be updated does not stop the others: the
 * request fails after all were tried, naming the ones that failed.
 */
public class WTransportAddRuleToDetectorsAction
        extends HandledTransportAction<WAddRuleToDetectorsRequest, WAddRuleToDetectorsResponse> {

    private static final Logger log = LogManager.getLogger(WTransportAddRuleToDetectorsAction.class);
    private final Client client;
    private final NamedXContentRegistry xContentRegistry;

    @Inject
    public WTransportAddRuleToDetectorsAction(
            TransportService transportService,
            Client client,
            ActionFilters actionFilters,
            NamedXContentRegistry xContentRegistry) {
        super(
                WAddRuleToDetectorsAction.NAME,
                transportService,
                actionFilters,
                WAddRuleToDetectorsRequest::new);
        this.client = client;
        this.xContentRegistry = xContentRegistry;
    }

    @Override
    protected void doExecute(
            Task task,
            WAddRuleToDetectorsRequest request,
            ActionListener<WAddRuleToDetectorsResponse> listener) {
        this.addToNext(request, 0, new ArrayList<>(), new LinkedHashMap<>(), listener);
    }

    /**
     * Adds the rule to the custom rules of the detector's first input, unless it already holds it.
     *
     * @return whether the detector changed.
     */
    static boolean addCustomRule(Detector detector, String ruleId) {
        if (detector.getInputs() == null || detector.getInputs().isEmpty()) {
            return false;
        }
        DetectorInput input = detector.getInputs().get(0);
        List<DetectorRule> customRules =
                input.getCustomRules() == null
                        ? new ArrayList<>()
                        : new ArrayList<>(input.getCustomRules());
        for (DetectorRule rule : customRules) {
            if (ruleId.equals(rule.getId())) {
                return false;
            }
        }
        customRules.add(new DetectorRule(ruleId));
        input.setCustomRules(customRules);
        return true;
    }

    private void addToNext(
            WAddRuleToDetectorsRequest request,
            int idx,
            List<String> updated,
            Map<String, Exception> failed,
            ActionListener<WAddRuleToDetectorsResponse> listener) {
        if (idx >= request.getDetectorIds().size()) {
            if (failed.isEmpty()) {
                listener.onResponse(new WAddRuleToDetectorsResponse(updated));
                return;
            }
            Exception first = failed.values().iterator().next();
            OpenSearchStatusException failure =
                    new OpenSearchStatusException(
                            String.format(
                                    Locale.ROOT,
                                    "Failed to add rule [%s] to detectors %s: %s",
                                    request.getRuleId(),
                                    failed.keySet(),
                                    first.getMessage()),
                            ExceptionsHelper.status(first),
                            first);
            listener.onFailure(failure);
            return;
        }
        String detectorId = request.getDetectorIds().get(idx);
        ActionListener<Boolean> next =
                ActionListener.wrap(
                        changed -> {
                            if (changed) {
                                updated.add(detectorId);
                            }
                            this.addToNext(request, idx + 1, updated, failed, listener);
                        },
                        e -> {
                            log.warn(
                                    "Failed to add rule [{}] to detector [{}]: {}",
                                    request.getRuleId(),
                                    detectorId,
                                    e.getMessage());
                            failed.put(detectorId, e);
                            this.addToNext(request, idx + 1, updated, failed, listener);
                        });
        this.addToDetector(request, detectorId, next);
    }

    private void addToDetector(
            WAddRuleToDetectorsRequest request, String detectorId, ActionListener<Boolean> listener) {
        this.client.get(
                new GetRequest(Detector.DETECTORS_INDEX, detectorId),
                ActionListener.wrap(
                        response -> {
                            if (!response.isExists()) {
                                log.debug(
                                        "No detector found with id [{}]; rule [{}] not added.",
                                        detectorId,
                                        request.getRuleId());
                                listener.onResponse(false);
                                return;
                            }
                            Detector detector = this.parse(response, detectorId);
                            if (!WTransportAddRuleToDetectorsAction.addCustomRule(
                                    detector, request.getRuleId())) {
                                listener.onResponse(false);
                                return;
                            }
                            detector.setLastUpdateTime(Instant.now());
                            this.client.execute(
                                    IndexDetectorAction.INSTANCE,
                                    new IndexDetectorRequest(
                                            detectorId,
                                            request.getRefreshPolicy(),
                                            RestRequest.Method.PUT,
                                            detector,
                                            true),
                                    ActionListener.wrap(
                                            indexResponse -> {
                                                log.debug(
                                                        "Rule [{}] added to detector [{}].", request.getRuleId(), detectorId);
                                                listener.onResponse(true);
                                            },
                                            listener::onFailure));
                        },
                        listener::onFailure));
    }

    private Detector parse(GetResponse response, String detectorId) throws Exception {
        try (XContentParser xcp =
                XContentHelper.createParser(
                        this.xContentRegistry,
                        LoggingDeprecationHandler.INSTANCE,
                        response.getSourceAsBytesRef(),
                        XContentType.JSON)) {
            return Detector.docParse(xcp, detectorId, response.getVersion());
        }
    }
}
