/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.rules.modifiers;

import org.opensearch.securityanalytics.rules.exceptions.SigmaModifierError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaRegularExpressionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaTypeError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.securityanalytics.rules.objects.SigmaDetectionItem;
import org.opensearch.securityanalytics.rules.types.SigmaExpansion;
import org.opensearch.securityanalytics.rules.types.SigmaRegularExpression;
import org.opensearch.securityanalytics.rules.types.SigmaString;
import org.opensearch.securityanalytics.rules.types.SigmaType;
import org.opensearch.securityanalytics.rules.utils.Either;
import org.junit.Assert;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class SigmaBase64OffsetModifierTests extends SigmaModifierTests {

    public void testBase64Offset() throws SigmaRegularExpressionError, SigmaValueError, SigmaModifierError {
        List<SigmaType> values = new SigmaBase64OffsetModifier(dummyDetectionItem(), Collections.emptyList()).apply(Either.left(new SigmaString("foobar")));
        assertTrue(values.get(0) instanceof SigmaExpansion);
        assertEquals("Zm9vYmFy", ((SigmaExpansion) values.get(0)).getValues().get(0).toString());
        assertEquals("Zvb2Jhc", ((SigmaExpansion) values.get(0)).getValues().get(1).toString());
        assertEquals("mb29iYX", ((SigmaExpansion) values.get(0)).getValues().get(2).toString());
    }

    public void testBase64Wildcards() {
        Exception exception = assertThrows(SigmaValueError.class, () -> {
            new SigmaBase64OffsetModifier(dummyDetectionItem(), Collections.emptyList()).apply(Either.left(new SigmaString("foo*bar")));
        });

        String expectedMessage = "Base64 encoding of strings with wildcards is not allowed";
        String actualMessage = exception.getMessage();

        assertTrue(actualMessage.contains(expectedMessage));
    }

    public void testBase64Re() {
        assertThrows(SigmaTypeError.class, () -> {
            new SigmaBase64OffsetModifier(dummyDetectionItem(), Collections.emptyList()).apply(Either.left(new SigmaRegularExpression("foo.*bar")));
        });
    }

    public void testBase64OffsetNeedsTwoBytes() {
        Map<String, String> items = new LinkedHashMap<>();
        items.put("field|base64offset", "");
        items.put("field|wide|base64offset", "");
        items.put("field|base64offset|contains", "a");
        for (Map.Entry<String, String> item: items.entrySet()) {
            SigmaValueError e = Assert.assertThrows(item.getKey(), SigmaValueError.class, () -> SigmaDetectionItem.fromMapping(item.getKey(), Either.left(item.getValue())));
            Assert.assertEquals(item.getKey(), "Base64 offset encoding needs a value of at least two bytes", e.getMessage());
        }
    }

    public void testBase64OffsetAcceptsTwoBytes() throws SigmaRegularExpressionError, SigmaValueError, SigmaModifierError {
        SigmaDetectionItem item = SigmaDetectionItem.fromMapping("field|wide|base64offset", Either.left("a"));
        Assert.assertEquals(1, item.getValue().size());
        Assert.assertTrue(item.getValue().get(0) instanceof SigmaExpansion);
        List<String> values = ((SigmaExpansion) item.getValue().get(0)).getValues().stream().map(SigmaType::toString).collect(Collectors.toList());
        Assert.assertEquals(List.of("YQ", "EA", "hA"), values);
    }

    public void testBase64OffsetCutsByBytes() throws SigmaRegularExpressionError, SigmaValueError, SigmaModifierError {
        List<SigmaType> values = new SigmaBase64OffsetModifier(this.dummyDetectionItem(), Collections.emptyList()).apply(Either.left(new SigmaString("caf\u00e9")));
        Assert.assertTrue(values.get(0) instanceof SigmaExpansion);
        List<String> encoded = ((SigmaExpansion) values.get(0)).getValues().stream().map(SigmaType::toString).collect(Collectors.toList());
        Assert.assertEquals(List.of("Y2Fmw6", "NhZsOp", "jYWbDq"), encoded);
    }
}