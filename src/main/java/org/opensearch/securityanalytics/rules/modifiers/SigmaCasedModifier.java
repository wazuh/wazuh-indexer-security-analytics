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
package org.opensearch.securityanalytics.rules.modifiers;

import org.apache.commons.lang3.tuple.Pair;
import org.opensearch.securityanalytics.rules.exceptions.SigmaRegularExpressionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaTypeError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.securityanalytics.rules.objects.SigmaDetectionItem;
import org.opensearch.securityanalytics.rules.types.SigmaBool;
import org.opensearch.securityanalytics.rules.types.SigmaExpansion;
import org.opensearch.securityanalytics.rules.types.SigmaNull;
import org.opensearch.securityanalytics.rules.types.SigmaNumber;
import org.opensearch.securityanalytics.rules.types.SigmaRegularExpression;
import org.opensearch.securityanalytics.rules.types.SigmaString;
import org.opensearch.securityanalytics.rules.types.SigmaType;
import org.opensearch.securityanalytics.rules.utils.Either;

import java.util.List;

/**
 * The Sigma {@code cased} modifier: the value is matched with its case.
 *
 * <p>Strings are matched whatever their case by default, so {@code field|contains|cased: Command}
 * matches {@code Command} and not {@code command}. The modifier applies to strings only, and to the
 * strings the other modifiers of the detection item derive from them, whichever comes first (see
 * {@link SigmaDetectionItem}).
 */
public class SigmaCasedModifier extends SigmaValueModifier {

    public SigmaCasedModifier(
            SigmaDetectionItem detectionItem, List<Class<? extends SigmaModifier>> appliedModifiers) {
        super(detectionItem, appliedModifiers);
    }

    @Override
    public Pair<Class<?>, Class<?>> getTypeHints() {
        return Pair.of(SigmaString.class, null);
    }

    @Override
    public List<SigmaType> apply(Either<SigmaType, List<SigmaType>> val)
            throws SigmaTypeError, SigmaValueError, SigmaRegularExpressionError {
        if (val.isLeft()
                && !(val.getLeft() instanceof SigmaString)
                && !(val.getLeft() instanceof SigmaExpansion)) {
            throw new SigmaTypeError(
                    "The 'cased' modifier applies to strings, not to "
                            + SigmaCasedModifier.describe(val.getLeft()));
        }
        return super.apply(val);
    }

    /**
     * Names a value's type for an error message.
     *
     * @param value a value of a detection item.
     * @return what the value is, as a reader of the rule would call it.
     */
    static String describe(SigmaType value) {
        if (value instanceof SigmaRegularExpression) {
            return "a regular expression ('re' already matches with the case)";
        } else if (value instanceof SigmaNumber) {
            return "a number";
        } else if (value instanceof SigmaBool) {
            return "a boolean";
        } else if (value instanceof SigmaNull) {
            return "null";
        } else if (value instanceof SigmaString) {
            return "a string";
        }
        return "a " + value.getClass().getSimpleName() + " value";
    }

    @Override
    public Either<SigmaType, List<SigmaType>> modify(Either<SigmaType, List<SigmaType>> val) {
        SigmaString value = (SigmaString) val.getLeft();
        value.setCased(true);
        return Either.left(value);
    }
}
