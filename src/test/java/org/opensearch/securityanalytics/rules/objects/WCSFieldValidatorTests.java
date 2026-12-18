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
package org.opensearch.securityanalytics.rules.objects;

import org.opensearch.Version;
import org.opensearch.cluster.metadata.ComposableIndexTemplate;
import org.opensearch.cluster.metadata.IndexMetadata;
import org.opensearch.cluster.metadata.Metadata;
import org.opensearch.cluster.metadata.Template;
import org.opensearch.common.compress.CompressedXContent;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.After;
import org.junit.Assert;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class WCSFieldValidatorTests extends OpenSearchTestCase {

    /** Events mapping: one field from a dynamic template, one from the properties. */
    private static final String EVENTS_MAPPING =
            "{\"dynamic\":\"strict_allow_templates\","
                    + "\"dynamic_templates\":[{\"event.dataset\":{\"path_match\":\"event.dataset\","
                    + "\"mapping\":{\"type\":\"keyword\"}}}],"
                    + "\"properties\":{\"wazuh\":{\"properties\":{\"agent\":{\"properties\":"
                    + "{\"name\":{\"type\":\"keyword\"}}}}}}}";

    /** The events mapping plus event.action. */
    private static final String EVENTS_MAPPING_WITH_ACTION =
            EVENTS_MAPPING.replace(
                    "\"properties\":{\"wazuh\"",
                    "\"properties\":{\"event\":{\"properties\":{\"action\":{\"type\":\"keyword\"}}},\"wazuh\"");

    /** Raw events mapping: strict, a handful of fields, none of the events-only ones. */
    private static final String RAW_MAPPING =
            "{\"dynamic\":\"strict\",\"properties\":{\"event\":{\"properties\":"
                    + "{\"original\":{\"type\":\"keyword\"}}}}}";

    /**
     * Events mapping with typed fields: a keyword and a long from dynamic templates, and an object, a
     * long and a keyword from the properties.
     */
    private static final String TYPED_MAPPING =
            "{\"dynamic\":\"strict_allow_templates\",\"dynamic_templates\":["
                    + "{\"wcs_event_code\":{\"path_match\":\"event.code\","
                    + "\"mapping\":{\"ignore_above\":4096,\"type\":\"keyword\"}}},"
                    + "{\"wcs_event_severity\":{\"path_match\":\"event.severity\","
                    + "\"mapping\":{\"type\":\"long\"}}}],"
                    + "\"properties\":{\"labels\":{\"type\":\"object\"},"
                    + "\"event\":{\"properties\":{\"duration\":{\"type\":\"long\"}}},"
                    + "\"wazuh\":{\"properties\":{\"agent\":{\"properties\":"
                    + "{\"name\":{\"type\":\"keyword\"}}}}}}}";

    /** Start of the error for fields compared with lt, lte, gt or gte that are not numeric. */
    private static final String NON_NUMERIC_COMPARISON =
            "The lt, lte, gt and gte modifiers compare numbers, but the following fields are not"
                    + " numeric in the Wazuh Common Schema (WCS): ";

    @After
    public void resetValidator() {
        WCSFieldValidator.reset();
    }

    public void testIgnoresRawEventsTemplateAndBackingIndices() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put("wazuh-events-raw-v5-template", template(RAW_MAPPING))
                        .put(backingIndex(".ds-wazuh-events-raw-v5-000040", RAW_MAPPING), false)
                        .build());

        assertFalse(WCSFieldValidator.isInitialized());
    }

    public void testLoadsFieldsFromEventsTemplate() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put("wazuh-events-raw-v5-template", template(RAW_MAPPING))
                        .put(backingIndex(".ds-wazuh-events-raw-v5-000040", RAW_MAPPING), false)
                        .put("wazuh-events-v5-other-template", template(EVENTS_MAPPING))
                        .build());

        assertTrue(WCSFieldValidator.isWCSField("event.dataset"));
        assertTrue(WCSFieldValidator.isWCSField("wazuh.agent.name"));
        assertFalse(WCSFieldValidator.isWCSField("event.original"));
    }

    public void testReloadsWhenEventsTemplateMappingChanges() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder().put("wazuh-events-v5-other-template", template(EVENTS_MAPPING)).build());
        assertFalse(WCSFieldValidator.isWCSField("event.action"));

        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put("wazuh-events-v5-other-template", template(EVENTS_MAPPING_WITH_ACTION))
                        .build());
        assertTrue(WCSFieldValidator.isWCSField("event.action"));
    }

    public void testKeepsFieldsWhenEventsTemplateIsRemoved() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder().put("wazuh-events-v5-other-template", template(EVENTS_MAPPING)).build());

        WCSFieldValidator.initFromMetadata(Metadata.builder().build());

        assertTrue(WCSFieldValidator.isWCSField("event.dataset"));
        assertFalse(WCSFieldValidator.isWCSField("event.action"));
    }

    public void testPicksEventsTemplateByName() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put("wazuh-events-v5-security-template", template(EVENTS_MAPPING_WITH_ACTION))
                        .put("wazuh-events-v5-applications-template", template(EVENTS_MAPPING))
                        .build());

        assertTrue(WCSFieldValidator.isWCSField("event.dataset"));
        assertFalse(WCSFieldValidator.isWCSField("event.action"));
    }

    /** A template written by a put request keeps its mapping wrapped in {@code _doc}. */
    public void testLoadsMappingWrappedInType() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put(
                                "wazuh-events-v5-other-template",
                                template("{\"_doc\":" + EVENTS_MAPPING_WITH_ACTION + "}"))
                        .build());

        assertTrue(WCSFieldValidator.isWCSField("event.action"));
        assertTrue(WCSFieldValidator.isWCSField("wazuh.agent.name"));
    }

    public void testRefusesComparisonOfKeywordField() throws IOException {
        WCSFieldValidatorTests.loadTypedMapping();

        for (String modifier : List.of("lt", "lte", "gt", "gte")) {
            SigmaError e =
                    Assert.assertThrows(
                            SigmaError.class,
                            () ->
                                    WCSFieldValidator.validateDetectionFields(
                                            WCSFieldValidatorTests.detection(Map.of("event.code|" + modifier, 900))));
            Assert.assertEquals(NON_NUMERIC_COMPARISON + "[event.code (keyword)]", e.getMessage());
        }
    }

    public void testRefusesComparisonOfPropertiesField() throws IOException {
        WCSFieldValidatorTests.loadTypedMapping();

        SigmaError e =
                Assert.assertThrows(
                        SigmaError.class,
                        () ->
                                WCSFieldValidator.validateDetectionFields(
                                        WCSFieldValidatorTests.detection(
                                                Map.of("wazuh.agent.name|lt", 5, "labels|gte", 1))));
        Assert.assertEquals(
                NON_NUMERIC_COMPARISON + "[labels (object), wazuh.agent.name (keyword)]", e.getMessage());
    }

    public void testRefusesComparisonAnywhereInModifierChain() throws IOException {
        WCSFieldValidatorTests.loadTypedMapping();

        for (String key : List.of("event.code|gt|all", "event.code|all|lte")) {
            SigmaError e =
                    Assert.assertThrows(
                            SigmaError.class,
                            () ->
                                    WCSFieldValidator.validateDetectionFields(
                                            WCSFieldValidatorTests.detection(Map.of(key, List.of(1, 2)))));
            Assert.assertEquals(NON_NUMERIC_COMPARISON + "[event.code (keyword)]", e.getMessage());
        }
    }

    public void testRefusesComparisonInListSelections() throws IOException {
        WCSFieldValidatorTests.loadTypedMapping();

        for (Object selection :
                List.of(
                        List.of(Map.of("wazuh.agent.name", "x"), Map.of("event.code|gt", 5)),
                        List.of(List.of(Map.of("event.code|gt", 5))))) {
            SigmaError e =
                    Assert.assertThrows(
                            SigmaError.class,
                            () ->
                                    WCSFieldValidator.validateDetectionFields(
                                            WCSFieldValidatorTests.detection(selection)));
            Assert.assertEquals(NON_NUMERIC_COMPARISON + "[event.code (keyword)]", e.getMessage());
        }
    }

    public void testReportsUnknownAndNonNumericFieldsTogether() throws IOException {
        WCSFieldValidatorTests.loadTypedMapping();

        SigmaError e =
                Assert.assertThrows(
                        SigmaError.class,
                        () ->
                                WCSFieldValidator.validateDetectionFields(
                                        WCSFieldValidatorTests.detection(
                                                Map.of("event.custom", "x", "event.code|gt", 900))));
        Assert.assertEquals(
                "The following fields are not part of the Wazuh Common Schema (WCS): [event.custom]. "
                        + NON_NUMERIC_COMPARISON
                        + "[event.code (keyword)]",
                e.getMessage());
    }

    public void testFindsUnknownFieldInNestedList() throws IOException {
        WCSFieldValidatorTests.loadTypedMapping();

        Assert.assertEquals(
                List.of("event.custom"),
                WCSFieldValidator.findUnknownFields(
                        WCSFieldValidatorTests.detection(List.of(List.of(Map.of("event.custom", "x"))))));
    }

    public void testAcceptsComparisonOfNumericField() throws IOException, SigmaError {
        WCSFieldValidatorTests.loadTypedMapping();

        WCSFieldValidator.validateDetectionFields(
                WCSFieldValidatorTests.detection(
                        Map.of("event.severity|gt", 900, "event.duration|gte", 5000)));
    }

    public void testAcceptsComparisonOfEveryNumericType() throws IOException, SigmaError {
        for (String type :
                List.of(
                        "long",
                        "integer",
                        "short",
                        "byte",
                        "double",
                        "float",
                        "half_float",
                        "scaled_float",
                        "unsigned_long")) {
            WCSFieldValidator.initFromMetadata(
                    Metadata.builder()
                            .put(
                                    "wazuh-events-v5-other-template",
                                    WCSFieldValidatorTests.template(
                                            "{\"dynamic_templates\":[{\"wcs_event_severity\":"
                                                    + "{\"path_match\":\"event.severity\","
                                                    + "\"mapping\":{\"type\":\""
                                                    + type
                                                    + "\"}}}]}"))
                            .build());
            Assert.assertTrue(type, WCSFieldValidator.isInitialized());

            WCSFieldValidator.validateDetectionFields(
                    WCSFieldValidatorTests.detection(Map.of("event.severity|gte", 1)));
        }
    }

    public void testAcceptsOtherModifiersOnKeywordField() throws IOException, SigmaError {
        WCSFieldValidatorTests.loadTypedMapping();

        WCSFieldValidator.validateDetectionFields(
                WCSFieldValidatorTests.detection(
                        Map.of("event.code", 900, "wazuh.agent.name|contains", "gt")));
    }

    public void testAcceptsComparisonWhenTypeIsUnknown() throws SigmaError {
        WCSFieldValidator.validateDetectionFields(
                WCSFieldValidatorTests.detection(Map.of("event.code|gt", 900)));

        WCSFieldValidator.initFromFieldSet(Set.of("event.code"));
        WCSFieldValidator.validateDetectionFields(
                WCSFieldValidatorTests.detection(Map.of("event.code|gt", 900)));
    }

    public void testAcceptsComparisonWhenTemplateDeclaresNoType() throws IOException, SigmaError {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put(
                                "wazuh-events-v5-other-template",
                                WCSFieldValidatorTests.template(
                                        "{\"dynamic_templates\":[{\"wcs_event_code\":"
                                                + "{\"path_match\":\"event.code\"}}]}"))
                        .build());

        Assert.assertTrue(WCSFieldValidator.isWCSField("event.code"));
        Assert.assertFalse(WCSFieldValidator.isWCSField("event.custom"));
        WCSFieldValidator.validateDetectionFields(
                WCSFieldValidatorTests.detection(Map.of("event.code|gt", 900)));
    }

    public void testIgnoresUnknownModifierInChain() throws IOException, SigmaError {
        WCSFieldValidatorTests.loadTypedMapping();

        WCSFieldValidator.validateDetectionFields(
                WCSFieldValidatorTests.detection(Map.of("event.code|contians", "x")));
    }

    private static void loadTypedMapping() throws IOException {
        WCSFieldValidator.initFromMetadata(
                Metadata.builder()
                        .put("wazuh-events-v5-other-template", WCSFieldValidatorTests.template(TYPED_MAPPING))
                        .build());
    }

    /** A detection whose condition is its one selection. */
    private static Map<String, Object> detection(Object selection) {
        return Map.of("condition", "sel", "sel", selection);
    }

    /**
     * A composable template with its mapping as given; a template recovered from disk has it without
     * the {@code _doc} wrapper.
     */
    private static ComposableIndexTemplate template(String mapping) throws IOException {
        return new ComposableIndexTemplate(
                List.of("wazuh-events-*"),
                new Template(null, new CompressedXContent(mapping), null),
                null,
                null,
                null,
                null,
                new ComposableIndexTemplate.DataStreamTemplate());
    }

    private static IndexMetadata backingIndex(String name, String mapping) throws IOException {
        return IndexMetadata.builder(name)
                .settings(settings(Version.CURRENT))
                .numberOfShards(1)
                .numberOfReplicas(0)
                .putMapping(mapping)
                .build();
    }
}
