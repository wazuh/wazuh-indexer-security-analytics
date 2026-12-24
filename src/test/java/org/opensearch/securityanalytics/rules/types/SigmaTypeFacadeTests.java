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
package org.opensearch.securityanalytics.rules.types;

import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.test.OpenSearchTestCase;
import org.junit.Assert;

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
            SigmaValueError e =
                    Assert.assertThrows(SigmaValueError.class, () -> SigmaTypeFacade.sigmaType(value));
            Assert.assertTrue(
                    e.getMessage(), e.getMessage().contains("Value [" + value + "] cannot be matched"));
        }
    }
}
