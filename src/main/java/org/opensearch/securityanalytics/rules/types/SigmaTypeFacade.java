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

import java.util.Locale;

public class SigmaTypeFacade {

    /**
     * The Sigma type of a value of a rule's detection.
     *
     * @param val the value, as the YAML parser read it
     * @return its Sigma type
     * @throws SigmaValueError if no Sigma type can hold the value, such as a number outside the
     *     integer range or with decimals: a rule that drops it would match more than it says
     */
    public static SigmaType sigmaType(Object val) throws SigmaValueError {
        if (val == null) {
            return new SigmaNull();
        } else if (val.getClass().equals(Boolean.class)) {
            return new SigmaBool((Boolean) val);
        } else if (val.getClass().equals(Integer.class)) {
            return new SigmaNumber((Integer) val);
        } else if (val.getClass().equals(Float.class)) {
            return new SigmaNumber((Float) val);
        } else if (val.getClass().equals(String.class)) {
            return new SigmaString((String) val);
        }
        throw new SigmaValueError(
                String.format(
                        Locale.ROOT,
                        "Value [%s] cannot be matched: a rule matches text, true, false, null and whole"
                                + " numbers from %d to %d. Quote the value to match it as text.",
                        val,
                        Integer.MIN_VALUE,
                        Integer.MAX_VALUE));
    }
}
