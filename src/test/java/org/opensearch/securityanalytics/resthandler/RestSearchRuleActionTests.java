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

import org.apache.lucene.search.TotalHits;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.action.search.SearchResponseSections;
import org.opensearch.action.search.ShardSearchFailure;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.common.xcontent.XContentType;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.test.OpenSearchTestCase;

import java.io.IOException;
import java.util.List;
import java.util.Map;

public class RestSearchRuleActionTests extends OpenSearchTestCase {

    /** Rules are listed by the id users know them by; everything else in the response is kept. */
    @SuppressWarnings("unchecked")
    public void testHitsCarryThePublicIds() throws IOException {
        SearchHit[] hits = {hit("copy-1"), hit("copy-2"), hit("rule-3")};
        SearchResponse response =
                new SearchResponse(
                        new SearchResponseSections(
                                new SearchHits(hits, new TotalHits(3, TotalHits.Relation.EQUAL_TO), 1.0f),
                                null,
                                null,
                                false,
                                null,
                                null,
                                1),
                        null,
                        1,
                        1,
                        0,
                        7,
                        ShardSearchFailure.EMPTY_ARRAY,
                        SearchResponse.Clusters.EMPTY);

        Map<String, Object> body =
                XContentHelper.convertToMap(
                                BytesReference.bytes(
                                        RestSearchRuleAction.withPublicIds(
                                                response, List.of("rule-1", "rule-2"), XContentFactory.jsonBuilder())),
                                true,
                                XContentType.JSON)
                        .v2();

        Map<String, Object> found = (Map<String, Object>) body.get("hits");
        List<Map<String, Object>> listed = (List<Map<String, Object>>) found.get("hits");
        assertEquals(
                List.of("rule-1", "rule-2", "rule-3"), listed.stream().map(hit -> hit.get("_id")).toList());
        assertEquals(Map.of("space", "custom"), listed.get(0).get("_source"));
        assertEquals(Map.of("value", 3, "relation", "eq"), found.get("total"));
        assertEquals(7, body.get("took"));
    }

    private static SearchHit hit(String id) {
        SearchHit hit = new SearchHit(0, id, Map.of(), Map.of());
        hit.sourceRef(new BytesArray("{\"space\":\"custom\"}"));
        return hit;
    }
}
