/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.rules.objects;

import org.junit.Assert;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.test.OpenSearchTestCase;

public class SigmaRuleTagTests extends OpenSearchTestCase {

    public void testSigmaRuleTagFromStr() throws SigmaError {
        SigmaRuleTag actualRuleTag = SigmaRuleTag.fromStr("namespace.name");
        SigmaRuleTag expectedRuleTag = new SigmaRuleTag("namespace", "name");

        Assert.assertEquals(expectedRuleTag.getNamespace(), actualRuleTag.getNamespace());
        Assert.assertEquals(expectedRuleTag.getName(), actualRuleTag.getName());
    }

    public void testSigmaRuleTagFromStrNoDot() {
        SigmaError exception = Assert.assertThrows(SigmaError.class, () -> SigmaRuleTag.fromStr("tag"));

        Assert.assertEquals("Sigma tag 'tag' must be a dotted namespace.name pair", exception.getMessage());
    }

    public void testSigmaRuleTagFromStrEmpty() {
        SigmaError exception = Assert.assertThrows(SigmaError.class, () -> SigmaRuleTag.fromStr(""));

        Assert.assertEquals("Sigma tag '' must be a dotted namespace.name pair", exception.getMessage());
    }

    public void testSigmaRuleTagFromStrNull() {
        SigmaError exception = Assert.assertThrows(SigmaError.class, () -> SigmaRuleTag.fromStr(null));

        Assert.assertEquals("Sigma tag 'null' must be a dotted namespace.name pair", exception.getMessage());
    }

    public void testSigmaRuleTagFromStr3Dots() throws SigmaError {
        SigmaRuleTag actualRuleTag = SigmaRuleTag.fromStr("namespace.subnamespace.tag");
        SigmaRuleTag expectedRuleTag = new SigmaRuleTag("namespace", "subnamespace.tag");

        Assert.assertEquals(expectedRuleTag.getNamespace(), actualRuleTag.getNamespace());
        Assert.assertEquals(expectedRuleTag.getName(), actualRuleTag.getName());
    }
}