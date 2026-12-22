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

import org.opensearch.securityanalytics.rules.utils.Either;

import java.util.Objects;

public class SigmaNumber implements SigmaType {

    private Either<Long, Double> numOpt;

    public SigmaNumber(long numOpt1) {
        this.numOpt = Either.left(numOpt1);
    }

    public SigmaNumber(float numOpt2) {
        // Through its decimal text, so that 12.34f stays 12.34 and not 12.34000015258789.
        this.numOpt = Either.right(Double.parseDouble(Float.toString(numOpt2)));
    }

    public SigmaNumber(double numOpt2) {
        this.numOpt = Either.right(numOpt2);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        SigmaNumber that = (SigmaNumber) o;
        if (numOpt.isLeft() != that.numOpt.isLeft()) {
            return false;
        }
        return numOpt.isLeft()
                ? Objects.equals(numOpt.getLeft(), that.numOpt.getLeft())
                : Objects.equals(numOpt.get(), that.numOpt.get());
    }

    @Override
    public int hashCode() {
        return numOpt.isLeft() ? Objects.hashCode(numOpt.getLeft()) : Objects.hashCode(numOpt.get());
    }

    public Either<Long, Double> getNumOpt() {
        return numOpt;
    }

    @Override
    public String toString() {
        return numOpt.isLeft() ? String.valueOf(numOpt.getLeft()) : String.valueOf(numOpt.get());
    }
}
