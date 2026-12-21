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
import org.opensearch.securityanalytics.rules.types.SigmaString;
import org.opensearch.securityanalytics.rules.types.SigmaType;
import org.opensearch.securityanalytics.rules.utils.Either;
import org.junit.Assert;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;

public class SigmaWideModifierTests extends SigmaModifierTests {

    private static final String WIDE_WITHOUT_ENCODING = "Modifier 'wide' must be followed by 'base64' or 'base64offset', because the UTF-16 value it produces contains null bytes";

    public void testWide() throws SigmaRegularExpressionError, SigmaValueError, SigmaModifierError {
        List<SigmaType> values = new SigmaWideModifier(dummyDetectionItem(), Collections.emptyList()).apply(Either.left(new SigmaString("*foobar*")));
        assertTrue(values.get(0) instanceof SigmaString);
        byte[] expected = new byte[]{102, 0, 111, 0, 111, 0, 98, 0, 97, 0, 114, 0};
        assertArrayEquals(expected, ((SigmaString) values.get(0)).getsOpt().get(1).getLeft().getBytes(StandardCharsets.UTF_8));
    }

    public void testWideWithoutEncodingIsRefused() {
        for (String key: List.of("field|wide", "field|contains|wide", "field|base64|wide", "field|wide|contains", "field|wide|base64|wide", "|wide")) {
            SigmaModifierError e = Assert.assertThrows(key, SigmaModifierError.class, () -> SigmaDetectionItem.fromMapping(key, Either.left("x")));
            Assert.assertEquals(key, WIDE_WITHOUT_ENCODING, e.getMessage());
        }
    }

    public void testWideWithoutEncodingIsRefusedWhateverTheValue() {
        SigmaModifierError e = Assert.assertThrows(SigmaModifierError.class, () -> SigmaDetectionItem.fromMapping("field|wide", Either.right(List.of())));
        Assert.assertEquals(WIDE_WITHOUT_ENCODING, e.getMessage());
    }

    public void testWideFollowedByEncodingIsAccepted() throws SigmaRegularExpressionError, SigmaValueError, SigmaModifierError {
        SigmaDetectionItem base64 = SigmaDetectionItem.fromMapping("field|wide|base64", Either.left("x"));
        Assert.assertEquals("eAA=", base64.getValue().get(0).toString());

        SigmaDetectionItem windash = SigmaDetectionItem.fromMapping("field|windash|wide|base64offset|contains|all", Either.right(List.of("ping", "pong")));
        Assert.assertEquals(2, windash.getValue().size());
        Assert.assertTrue(windash.getValue().get(0) instanceof SigmaExpansion);

        SigmaDetectionItem allBeforeEncoding = SigmaDetectionItem.fromMapping("field|wide|all|base64offset|contains", Either.right(List.of("ab", "cd")));
        Assert.assertEquals(2, allBeforeEncoding.getValue().size());
        Assert.assertTrue(allBeforeEncoding.getValue().get(0) instanceof SigmaExpansion);
        Assert.assertTrue(allBeforeEncoding.getValueLinking().isLeft());
    }

    public void testWideRefusesCharactersItCannotEncode() {
        SigmaValueError e = Assert.assertThrows(SigmaValueError.class, () -> SigmaDetectionItem.fromMapping("field|wide|base64", Either.left("caf\u00e9")));
        Assert.assertEquals("Modifier 'wide' cannot encode 'caf\u00e9': use ASCII text", e.getMessage());
    }

    public void testWideEncodesCharactersWhoseBytesReadBack() throws SigmaRegularExpressionError, SigmaValueError, SigmaModifierError {
        SigmaDetectionItem item = SigmaDetectionItem.fromMapping("field|wide|base64", Either.left("\u0430"));
        Assert.assertEquals("MAQ=", item.getValue().get(0).toString());
    }

    public void testWideKeepsTheTypeErrorOfItsValue() {
        for (Object value: List.of(true, 5)) {
            SigmaTypeError e = Assert.assertThrows(String.valueOf(value), SigmaTypeError.class, () -> SigmaDetectionItem.fromMapping("field|wide", Either.left(value)));
            Assert.assertTrue(e.getMessage(), e.getMessage().contains("SigmaWideModifier incompatible to value type"));
        }
    }

    public void testWideCheckRunsAfterTheOtherModifiers() {
        SigmaValueError e = Assert.assertThrows(SigmaValueError.class, () -> SigmaDetectionItem.fromMapping("field|base64offset|wide|contains", Either.left("a")));
        Assert.assertEquals("Base64 offset encoding needs a value of at least two bytes", e.getMessage());
    }
}