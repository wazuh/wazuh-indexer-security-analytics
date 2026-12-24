/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.rules.types;

import org.junit.Assert;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.test.OpenSearchTestCase;

public class SigmaTypeFacadeTests extends OpenSearchTestCase {

    public void testConversionStr() throws SigmaValueError {
        SigmaType sigmaType = SigmaTypeFacade.sigmaType("Test");
        Assert.assertTrue(sigmaType instanceof SigmaString);
        Assert.assertEquals("Test", sigmaType.toString());
    }

    public void testConversionInt() throws SigmaValueError {
        SigmaType sigmaType = SigmaTypeFacade.sigmaType(123);
        Assert.assertTrue(sigmaType instanceof SigmaNumber);
        Assert.assertEquals("123", sigmaType.toString());
    }

    public void testConversionFloat() throws SigmaValueError {
        SigmaType sigmaType = SigmaTypeFacade.sigmaType(12.34f);
        Assert.assertTrue(sigmaType instanceof SigmaNumber);
        Assert.assertEquals("12.34", sigmaType.toString());
    }

    public void testConversionBool() throws SigmaValueError {
        SigmaType sigmaType = SigmaTypeFacade.sigmaType(true);
        Assert.assertTrue(sigmaType instanceof SigmaBool);
        Assert.assertEquals("true", sigmaType.toString());
    }

    public void testConversionNull() throws SigmaValueError {
        SigmaType sigmaType = SigmaTypeFacade.sigmaType(null);
        Assert.assertTrue(sigmaType instanceof SigmaNull);
    }

    public void testAValueNoSigmaTypeHoldsIsRefused() {
        // What SnakeYAML reads from 3000000000 and from 1.5.
        for (Object value : new Object[] {3000000000L, 1.5d}) {
            SigmaValueError e = Assert.assertThrows(SigmaValueError.class, () -> SigmaTypeFacade.sigmaType(value));
            Assert.assertTrue(e.getMessage(), e.getMessage().contains("Value [" + value + "] cannot be matched"));
        }
    }
}
