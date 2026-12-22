/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.rules.modifiers;

import org.apache.commons.lang3.tuple.Pair;
import org.opensearch.securityanalytics.rules.exceptions.SigmaModifierError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.securityanalytics.rules.objects.SigmaDetectionItem;
import org.opensearch.securityanalytics.rules.types.Placeholder;
import org.opensearch.securityanalytics.rules.types.SigmaString;
import org.opensearch.securityanalytics.rules.types.SigmaType;
import org.opensearch.securityanalytics.rules.utils.AnyOneOf;
import org.opensearch.securityanalytics.rules.utils.Either;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

public class SigmaWideModifier extends SigmaValueModifier {

    public SigmaWideModifier(SigmaDetectionItem detectionItem, List<Class<? extends SigmaModifier>> appliedModifiers) {
        super(detectionItem, appliedModifiers);
    }

    /**
     * Refuses a modifier chain in which no {@code base64} or {@code base64offset} comes after the last
     * {@code wide}. For ASCII text, the UTF-16 value that {@code wide} produces holds a null character
     * after each character, so only its Base64 encoding can match.
     *
     * @param modifiers the modifiers of a detection item, in the order they are applied.
     * @throws SigmaModifierError when the last {@code wide} of the chain has no {@code base64} or
     *     {@code base64offset} after it.
     */
    public static void checkFollowedByEncoding(List<Class<? extends SigmaModifier>> modifiers) throws SigmaModifierError {
        boolean encoded = true;
        for (Class<? extends SigmaModifier> modifier: modifiers) {
            if (SigmaWideModifier.class.equals(modifier)) {
                encoded = false;
            } else if (SigmaBase64Modifier.class.equals(modifier) || SigmaBase64OffsetModifier.class.equals(modifier)) {
                encoded = true;
            }
        }
        if (!encoded) {
            throw new SigmaModifierError("Modifier 'wide' must be followed by 'base64' or 'base64offset', because the UTF-16 value it produces contains null bytes");
        }
    }

    @Override
    public Pair<Class<?>, Class<?>> getTypeHints() {
        return Pair.of(SigmaString.class, null);
    }

    @Override
    public Either<SigmaType, List<SigmaType>> modify(Either<SigmaType, List<SigmaType>> val) throws SigmaValueError {
        if (val.isLeft() && val.getLeft() instanceof SigmaString) {
            List<AnyOneOf<String, Character, Placeholder>> r = new ArrayList<>();

            for (AnyOneOf<String, Character, Placeholder> sOptElem: ((SigmaString) val.getLeft()).getsOpt()) {
                if (sOptElem.isLeft()) {
                    try {
                        // The UTF-16 bytes travel as text until base64 or base64offset reads them back, so they
                        // are refused where a lenient decoder would replace them.
                        r.add(AnyOneOf.leftVal(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(sOptElem.getLeft().getBytes(StandardCharsets.UTF_16LE))).toString()));
                    } catch (CharacterCodingException e) {
                        throw new SigmaValueError("Modifier 'wide' cannot encode '" + sOptElem.getLeft() + "': use ASCII text");
                    }
                } else{
                    r.add(sOptElem);
                }
            }

            SigmaString s = new SigmaString("");
            s.setsOpt(r);
            return Either.left(s);
        }
        return null;
    }
}