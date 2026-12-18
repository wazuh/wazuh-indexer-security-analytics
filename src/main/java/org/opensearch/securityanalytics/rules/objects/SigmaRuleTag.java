/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.rules.objects;

import org.opensearch.securityanalytics.rules.exceptions.SigmaError;

public class SigmaRuleTag {

    private String namespace;

    private String name;

    public SigmaRuleTag(String namespace, String name) {
        this.namespace = namespace;
        this.name = name;
    }

    public static SigmaRuleTag fromStr(String tag) throws SigmaError {
        if (tag == null || tag.indexOf('.') < 0) {
            throw new SigmaError("Sigma tag '" + tag + "' must be a dotted namespace.name pair");
        }
        String[] tagParts = tag.split("\\.", 2);
        return new SigmaRuleTag(tagParts[0], tagParts[1]);
    }

    public String getNamespace() {
        return namespace;
    }

    public String getName() {
        return name;
    }
}