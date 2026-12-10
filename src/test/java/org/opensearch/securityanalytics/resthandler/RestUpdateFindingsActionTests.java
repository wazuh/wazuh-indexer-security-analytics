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
package org.opensearch.securityanalytics.resthandler;

import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.bulk.BulkItemResponse;
import org.opensearch.action.bulk.BulkRequest;
import org.opensearch.action.bulk.BulkResponse;
import org.opensearch.action.update.UpdateRequest;
import org.opensearch.common.settings.ClusterSettings;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.xcontent.MediaTypeRegistry;
import org.opensearch.rest.RestRequest;
import org.opensearch.securityanalytics.SecurityAnalyticsPlugin;
import org.opensearch.securityanalytics.settings.SecurityAnalyticsSettings;
import org.opensearch.test.rest.FakeRestRequest;
import org.opensearch.test.rest.RestActionTestCase;
import org.junit.Before;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Checks the bulk request {@link RestUpdateFindingsAction} sends, without a cluster: the updates
 * are captured before they reach the client.
 */
public class RestUpdateFindingsActionTests extends RestActionTestCase {

    private final AtomicReference<BulkRequest> sent = new AtomicReference<>();

    @Before
    public void setUpAction() {
        ClusterSettings clusterSettings =
                new ClusterSettings(
                        Settings.EMPTY, Set.of(SecurityAnalyticsSettings.MAX_CASE_MANAGEMENT_BULK_SIZE));
        this.controller().registerHandler(new RestUpdateFindingsAction(clusterSettings));
        this.verifyingClient.<BulkRequest, BulkResponse>setExecuteVerifier(
                (action, request) -> {
                    this.sent.set(request);
                    return new BulkResponse(new BulkItemResponse[0], 1L);
                });
    }

    /**
     * Every update, on a state document or on a finding, is retried on a version conflict: the
     * manager can rewrite a state document between the read and the write of the update.
     */
    public void testEveryUpdateRetriesOnConflict() {
        this.dispatchRequest(
                this.updateRequest(
                        "{\"findings\":["
                                + "{\"_index\":\"wazuh-states-inventory-packages-a\",\"_id\":\"a\","
                                + "\"case\":{\"status\":\"acknowledged\"}},"
                                + "{\"_index\":\".ds-wazuh-findings-v5-security-000001\",\"_id\":\"b\","
                                + "\"case\":{\"status\":\"active\"}}"
                                + "]}"));

        BulkRequest bulk = this.sent.get();
        assertNotNull("the handler sent no bulk request", bulk);
        assertEquals(2, bulk.requests().size());
        for (DocWriteRequest<?> request : bulk.requests()) {
            UpdateRequest update = (UpdateRequest) request;
            assertEquals(RestUpdateFindingsAction.RETRY_ON_CONFLICT, update.retryOnConflict());
            assertTrue(update.retryOnConflict() > 0);
        }
    }

    /** The update carries only wazuh.case: a retry over a newer version changes nothing else. */
    public void testUpdateCarriesOnlyTheCase() {
        this.dispatchRequest(
                this.updateRequest(
                        "{\"findings\":[{\"_index\":\"wazuh-states-fim-files-a\",\"_id\":\"a\","
                                + "\"case\":{\"status\":\"ACKNOWLEDGED\",\"tags\":[\"t\"]}}]}"));

        UpdateRequest update = (UpdateRequest) this.sent.get().requests().get(0);
        Map<String, Object> doc = update.doc().sourceAsMap();
        assertEquals(Set.of("wazuh"), doc.keySet());
        @SuppressWarnings("unchecked")
        Map<String, Object> wazuh = (Map<String, Object>) doc.get("wazuh");
        assertEquals(Set.of("case"), wazuh.keySet());
        @SuppressWarnings("unchecked")
        Map<String, Object> caseObject = (Map<String, Object>) wazuh.get("case");
        assertEquals("acknowledged", caseObject.get("status"));
        assertNull("a case update must never insert a document", update.upsertRequest());
        assertFalse(update.docAsUpsert());
    }

    private RestRequest updateRequest(String body) {
        return new FakeRestRequest.Builder(this.xContentRegistry())
                .withMethod(RestRequest.Method.PUT)
                .withPath(SecurityAnalyticsPlugin.FINDINGS_BASE_URI + "/_update")
                .withContent(new BytesArray(body), MediaTypeRegistry.JSON)
                .build();
    }
}
