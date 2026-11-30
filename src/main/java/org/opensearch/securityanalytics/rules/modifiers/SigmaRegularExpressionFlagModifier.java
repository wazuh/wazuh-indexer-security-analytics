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
import org.opensearch.securityanalytics.rules.types.SigmaExpansion;
import org.opensearch.securityanalytics.rules.types.SigmaRegularExpression;
import org.opensearch.securityanalytics.rules.types.SigmaType;
import org.opensearch.securityanalytics.rules.utils.Either;

import java.util.List;
import java.util.Locale;

/**
 * A Sigma flag of the {@code re} modifier ({@code |re|i}, {@code |re|m}, {@code |re|s}). A flag
 * applies to a regular expression only, so it must follow {@code re}.
 */
public abstract class SigmaRegularExpressionFlagModifier extends SigmaValueModifier {

    protected SigmaRegularExpressionFlagModifier(
            SigmaDetectionItem detectionItem, List<Class<? extends SigmaModifier>> appliedModifiers) {
        super(detectionItem, appliedModifiers);
    }

    @Override
    public Pair<Class<?>, Class<?>> getTypeHints() {
        return Pair.of(SigmaRegularExpression.class, null);
    }

    @Override
    public List<SigmaType> apply(Either<SigmaType, List<SigmaType>> val)
            throws SigmaTypeError, SigmaValueError, SigmaRegularExpressionError {
        if (val.isLeft()
                && !(val.getLeft() instanceof SigmaRegularExpression)
                && !(val.getLeft() instanceof SigmaExpansion)) {
            throw new SigmaTypeError(
                    String.format(
                            Locale.ROOT,
                            "The '%s' flag applies to a regular expression: write it after 're', as in '|re|%s'",
                            this.flag(),
                            this.flag()));
        }
        return super.apply(val);
    }

    /**
     * The flag as written in a rule.
     *
     * @return the modifier name of the flag.
     */
    protected abstract String flag();

    @Override
    public Either<SigmaType, List<SigmaType>> modify(Either<SigmaType, List<SigmaType>> val)
            throws SigmaRegularExpressionError {
        SigmaRegularExpression regexp = (SigmaRegularExpression) val.getLeft();
        this.applyFlag(regexp);
        return Either.left(regexp);
    }

    /**
     * Applies the flag to the regular expression.
     *
     * @param regexp the regular expression of the detection item.
     * @throws SigmaRegularExpressionError when the backend cannot honour the flag.
     */
    protected abstract void applyFlag(SigmaRegularExpression regexp)
            throws SigmaRegularExpressionError;

    /** {@code |re|i}: the pattern matches whatever the case of the value. */
    public static class IgnoreCase extends SigmaRegularExpressionFlagModifier {
        public IgnoreCase(
                SigmaDetectionItem detectionItem, List<Class<? extends SigmaModifier>> appliedModifiers) {
            super(detectionItem, appliedModifiers);
        }

        @Override
        protected String flag() {
            return "i";
        }

        @Override
        protected void applyFlag(SigmaRegularExpression regexp) {
            regexp.setIgnoreCase(true);
        }
    }

    /**
     * {@code |re|s}: the dot also matches a line break. Lucene's dot already matches any character,
     * so the flag changes nothing.
     */
    public static class DotAll extends SigmaRegularExpressionFlagModifier {
        public DotAll(
                SigmaDetectionItem detectionItem, List<Class<? extends SigmaModifier>> appliedModifiers) {
            super(detectionItem, appliedModifiers);
        }

        @Override
        protected String flag() {
            return "s";
        }

        @Override
        protected void applyFlag(SigmaRegularExpression regexp) {}
    }

    /**
     * {@code |re|m}: the anchors match at every line. Refused: the backend anchors a pattern to the
     * whole value, and Lucene has no per-line anchors to translate it to.
     */
    public static class Multiline extends SigmaRegularExpressionFlagModifier {
        public Multiline(
                SigmaDetectionItem detectionItem, List<Class<? extends SigmaModifier>> appliedModifiers) {
            super(detectionItem, appliedModifiers);
        }

        @Override
        protected String flag() {
            return "m";
        }

        @Override
        protected void applyFlag(SigmaRegularExpression regexp) throws SigmaRegularExpressionError {
            throw new SigmaRegularExpressionError(
                    "The 'm' (multiline) flag of the 're' modifier is not supported: '^' and '$' always "
                            + "anchor the pattern to the whole value");
        }
    }
}
