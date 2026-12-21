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
package org.opensearch.securityanalytics.rules.condition;

import org.opensearch.securityanalytics.rules.exceptions.SigmaConditionError;
import org.opensearch.securityanalytics.rules.objects.SigmaDetectionItem;
import org.opensearch.securityanalytics.rules.objects.SigmaDetections;
import org.opensearch.securityanalytics.rules.utils.AnyOneOf;
import org.opensearch.securityanalytics.rules.utils.Either;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public class ConditionSelector {

    private int argCount;
    private boolean tokenList;
    private Either<Class<ConditionAND>, Class<ConditionOR>> condClass;
    private String pattern;

    private Either<ConditionItem, SigmaDetectionItem> parent;
    private boolean operator;

    public ConditionSelector(String quantifier, String identifierPattern) {
        this.argCount = 2;
        this.tokenList = true;

        if ("1".equals(quantifier) || "any".equals(quantifier)) {
            this.condClass = Either.right(ConditionOR.class);
        } else {
            this.condClass = Either.left(ConditionAND.class);
        }
        this.pattern = identifierPattern;
    }

    public ConditionItem postProcess(SigmaDetections detections, Object parent)
            throws SigmaConditionError {
        this.parent =
                parent instanceof ConditionItem
                        ? Either.left((ConditionItem) parent)
                        : Either.right((SigmaDetectionItem) parent);

        Pattern r;
        if (this.pattern.equals("them")) {
            r = Pattern.compile(".*");
        } else {
            r = Pattern.compile(this.pattern.replace("*", ".*"));
        }

        List<
                        Either<
                                AnyOneOf<
                                        ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>,
                                String>>
                ids = new ArrayList<>();
        for (String identifier : detections.getDetections().keySet()) {
            // Sigma specification: a selector skips the identifiers that start with '_' unless its own
            // pattern starts with '_' (pySigma applies the same rule).
            if (r.matcher(identifier).matches()
                    && (this.pattern.startsWith("_") || !identifier.startsWith("_"))) {
                ConditionItem item =
                        new ConditionIdentifier(List.of(Either.right(identifier)))
                                .postProcess(detections, parent);
                ids.add(
                        Either.left(
                                item instanceof ConditionFieldEqualsValueExpression
                                        ? AnyOneOf.middleVal((ConditionFieldEqualsValueExpression) item)
                                        : (item instanceof ConditionValueExpression
                                                ? AnyOneOf.rightVal((ConditionValueExpression) item)
                                                : AnyOneOf.leftVal(item))));
            }
        }

        ConditionItem conditionItem;
        if (this.condClass.isLeft()) {
            conditionItem = new ConditionAND(false, ids);
        } else {
            conditionItem = new ConditionOR(false, ids);
        }
        return conditionItem;
    }
}
