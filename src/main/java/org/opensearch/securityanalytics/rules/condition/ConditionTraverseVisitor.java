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
import org.opensearch.securityanalytics.rules.objects.SigmaCondition;
import org.opensearch.securityanalytics.rules.utils.AnyOneOf;
import org.opensearch.securityanalytics.rules.utils.Either;

import java.util.List;

public class ConditionTraverseVisitor extends ConditionBaseVisitor<Either<ConditionItem, String>> {

    /**
     * Carries a {@link SigmaConditionError} out of the visitor, whose methods cannot throw checked
     * exceptions. {@link SigmaCondition#parsed()} unwraps it.
     */
    public static final class UncheckedConditionError extends RuntimeException {

        public UncheckedConditionError(SigmaConditionError cause) {
            super(cause.getMessage(), cause);
        }

        @Override
        public synchronized SigmaConditionError getCause() {
            return (SigmaConditionError) super.getCause();
        }
    }

    private final SigmaCondition sigmaCondition;

    public ConditionTraverseVisitor(SigmaCondition sigmaCondition) {
        this.sigmaCondition = sigmaCondition;
    }

    @Override
    public Either<ConditionItem, String> visitStart(ConditionParser.StartContext ctx) {
        return super.visit(ctx.expression());
    }

    @Override
    public Either<ConditionItem, String> visitIdentOrSelectExpression(
            ConditionParser.IdentOrSelectExpressionContext ctx) {
        if (ctx.IDENTIFIER() != null) {
            return Either.right(ctx.IDENTIFIER().getText());
        }
        return Either.right(ctx.SELECTOR().getText());
    }

    @Override
    public Either<ConditionItem, String> visitNotExpression(
            ConditionParser.NotExpressionContext ctx) {
        try {
            Either<ConditionItem, String> exp = visit(ctx.expression());
            ConditionNOT condition =
                    new ConditionNOT(
                            false,
                            List.of(
                                    exp.isLeft()
                                            ? Either.left(AnyOneOf.leftVal(exp.getLeft()))
                                            : Either.right(exp.get())));
            condition.setArgs(sigmaCondition.convertArgs(condition.getArgs()));
            return Either.left(condition);
        } catch (SigmaConditionError ex) {
            throw new UncheckedConditionError(ex);
        }
    }

    @Override
    public Either<ConditionItem, String> visitAndExpression(
            ConditionParser.AndExpressionContext ctx) {
        try {
            Either<ConditionItem, String> left = visit(ctx.left);
            Either<ConditionItem, String> right = visit(ctx.right);
            ConditionAND condition =
                    new ConditionAND(
                            false,
                            List.of(
                                    left.isLeft()
                                            ? Either.left(AnyOneOf.leftVal(left.getLeft()))
                                            : Either.right(left.get()),
                                    right.isLeft()
                                            ? Either.left(AnyOneOf.leftVal(right.getLeft()))
                                            : Either.right(right.get())));
            condition.setArgs(sigmaCondition.convertArgs(condition.getArgs()));
            return Either.left(condition);
        } catch (SigmaConditionError ex) {
            throw new UncheckedConditionError(ex);
        }
    }

    @Override
    public Either<ConditionItem, String> visitOrExpression(ConditionParser.OrExpressionContext ctx) {
        try {
            Either<ConditionItem, String> left = visit(ctx.left);
            Either<ConditionItem, String> right = visit(ctx.right);
            ConditionOR condition =
                    new ConditionOR(
                            false,
                            List.of(
                                    left.isLeft()
                                            ? Either.left(AnyOneOf.leftVal(left.getLeft()))
                                            : Either.right(left.get()),
                                    right.isLeft()
                                            ? Either.left(AnyOneOf.leftVal(right.getLeft()))
                                            : Either.right(right.get())));
            condition.setArgs(sigmaCondition.convertArgs(condition.getArgs()));
            return Either.left(condition);
        } catch (SigmaConditionError ex) {
            throw new UncheckedConditionError(ex);
        }
    }

    @Override
    public Either<ConditionItem, String> visitParenExpression(
            ConditionParser.ParenExpressionContext ctx) {
        return super.visit(ctx.expression());
    }
}
