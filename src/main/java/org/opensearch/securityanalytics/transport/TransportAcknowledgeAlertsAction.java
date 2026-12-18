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
import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.StepListener;
import org.opensearch.action.support.ActionFilters;
import org.opensearch.action.support.HandledTransportAction;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.Settings;
import org.opensearch.commons.alerting.action.GetAlertsResponse;
import org.opensearch.commons.alerting.model.Alert;
import org.opensearch.commons.alerting.model.Table;
import org.opensearch.commons.authuser.User;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.securityanalytics.action.AckAlertsAction;
import org.opensearch.securityanalytics.action.AckAlertsRequest;
import org.opensearch.securityanalytics.action.AckAlertsResponse;
import org.opensearch.securityanalytics.action.GetDetectorRequest;
import org.opensearch.securityanalytics.action.GetDetectorResponse;
import org.opensearch.securityanalytics.alerts.AlertsService;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.tasks.Task;
import org.opensearch.threadpool.ThreadPool;
import org.opensearch.transport.TransportService;
import org.opensearch.transport.client.Client;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

public class TransportAcknowledgeAlertsAction
        extends HandledTransportAction<AckAlertsRequest, AckAlertsResponse>
        implements SecureTransportAction {
    private final TransportGetDetectorAction transportGetDetectorAction;

    private final NamedXContentRegistry xContentRegistry;

    private final ClusterService clusterService;

    private final Settings settings;

    private final ThreadPool threadPool;
    private final AlertsService alertsService;

    private volatile Boolean filterByEnabled;

    private static final Logger log = LogManager.getLogger(TransportAcknowledgeAlertsAction.class);

    @Inject
    public TransportAcknowledgeAlertsAction(
            TransportService transportService,
            ActionFilters actionFilters,
            ClusterService clusterService,
            ThreadPool threadPool,
            Settings settings,
            TransportGetDetectorAction transportGetDetectorAction,
            NamedXContentRegistry xContentRegistry,
            Client client) {
        super(AckAlertsAction.NAME, transportService, actionFilters, AckAlertsRequest::new);
        this.transportGetDetectorAction = transportGetDetectorAction;
        this.xContentRegistry = xContentRegistry;
        this.clusterService = clusterService;
        this.threadPool = threadPool;
        this.settings = settings;
        this.filterByEnabled = SecurityAnalyticsSettings.FILTER_BY_BACKEND_ROLES.get(this.settings);
        this.alertsService = new AlertsService(client);
        this.clusterService
                .getClusterSettings()
                .addSettingsUpdateConsumer(
                        SecurityAnalyticsSettings.FILTER_BY_BACKEND_ROLES, this::setFilterByEnabled);
    }

    @Override
    protected void doExecute(
            Task task, AckAlertsRequest request, ActionListener<AckAlertsResponse> actionListener) {

        User user = readUserFromThreadContext(this.threadPool);

        String validateBackendRoleMessage = validateUserBackendRoles(user, this.filterByEnabled);
        if (!validateBackendRoleMessage.isEmpty()) {
            actionListener.onFailure(
                    new OpenSearchStatusException(
                            "Do not have permissions to resource", RestStatus.FORBIDDEN));
            return;
        }

        GetDetectorRequest getDetectorRequest = new GetDetectorRequest(request.getDetectorId(), -3L);
        transportGetDetectorAction.doExecute(
                task,
                getDetectorRequest,
                new ActionListener<GetDetectorResponse>() {
                    @Override
                    public void onResponse(GetDetectorResponse getDetectorResponse) {
                        StepListener<GetAlertsResponse> getAlertsResponseStepListener = new StepListener<>();
                        alertsService.getAlerts(
                                request.getAlertIds(),
                                getDetectorResponse.getDetector(),
                                new Table("asc", "id", null, 10000, 0, null),
                                null,
                                null,
                                getAlertsResponseStepListener);
                        getAlertsResponseStepListener.whenComplete(
                                getAlertsResponse -> {
                                    List<String> foreignIds =
                                            TransportAcknowledgeAlertsAction.foreignAlertIds(
                                                    getDetectorResponse.getDetector(), getAlertsResponse);
                                    List<String> missingIds =
                                            TransportAcknowledgeAlertsAction.missingAlertIds(
                                                    request.getAlertIds(), getAlertsResponse);
                                    if (!foreignIds.isEmpty()) {
                                        actionListener.onFailure(
                                                new OpenSearchStatusException(
                                                        String.format(
                                                                Locale.ROOT,
                                                                "Alerts %s do not belong to detector %s",
                                                                foreignIds,
                                                                request.getDetectorId()),
                                                        RestStatus.BAD_REQUEST));
                                    } else if (getAlertsResponse.getAlerts().isEmpty()) {
                                        actionListener.onFailure(
                                                new OpenSearchStatusException(
                                                        String.format(
                                                                Locale.ROOT,
                                                                "Alerts %s are not found for detector %s",
                                                                missingIds,
                                                                request.getDetectorId()),
                                                        RestStatus.NOT_FOUND));
                                    } else {
                                        alertsService.ackknowledgeAlerts(
                                                getAlertsResponse, getDetectorResponse, missingIds, actionListener);
                                    }
                                },
                                actionListener::onFailure);
                    }

                    @Override
                    public void onFailure(Exception e) {
                        actionListener.onFailure(e);
                    }
                });
    }

    /** Ids of the alerts found that no monitor of the detector raised. */
    private static List<String> foreignAlertIds(
            Detector detector, GetAlertsResponse getAlertsResponse) {
        return getAlertsResponse.getAlerts().stream()
                .filter(alert -> false == detector.getMonitorIds().contains(alert.getMonitorId()))
                .map(Alert::getId)
                .collect(Collectors.toList());
    }

    /** Requested alert ids that the lookup did not find, once each, in the order of the request. */
    private static List<String> missingAlertIds(
            List<String> requestedIds, GetAlertsResponse getAlertsResponse) {
        Set<String> foundIds =
                getAlertsResponse.getAlerts().stream().map(Alert::getId).collect(Collectors.toSet());
        return requestedIds.stream()
                .distinct()
                .filter(id -> false == foundIds.contains(id))
                .collect(Collectors.toList());
    }

    private void setFilterByEnabled(boolean filterByEnabled) {
        this.filterByEnabled = filterByEnabled;
    }
}
