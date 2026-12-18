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
package org.opensearch.securityanalytics.rules.objects;

import org.antlr.v4.runtime.BaseErrorListener;
import org.antlr.v4.runtime.CharStreams;
import org.antlr.v4.runtime.CommonTokenStream;
import org.antlr.v4.runtime.RecognitionException;
import org.antlr.v4.runtime.Recognizer;
import org.antlr.v4.runtime.misc.ParseCancellationException;

import org.apache.commons.lang3.tuple.Pair;
import org.opensearch.securityanalytics.rules.aggregation.AggregationItem;
import org.opensearch.securityanalytics.rules.aggregation.AggregationTraverseVisitor;
import org.opensearch.securityanalytics.rules.condition.ConditionFieldEqualsValueExpression;
import org.opensearch.securityanalytics.rules.condition.ConditionIdentifier;
import org.opensearch.securityanalytics.rules.condition.ConditionItem;
import org.opensearch.securityanalytics.rules.condition.ConditionLexer;
import org.opensearch.securityanalytics.rules.condition.ConditionParser;
import org.opensearch.securityanalytics.rules.condition.ConditionSelector;
import org.opensearch.securityanalytics.rules.condition.ConditionTraverseVisitor;
import org.opensearch.securityanalytics.rules.condition.ConditionValueExpression;
import org.opensearch.securityanalytics.rules.condition.aggregation.AggregationLexer;
import org.opensearch.securityanalytics.rules.condition.aggregation.AggregationParser;
import org.opensearch.securityanalytics.rules.exceptions.SigmaConditionError;
import org.opensearch.securityanalytics.rules.utils.AnyOneOf;
import org.opensearch.securityanalytics.rules.utils.Either;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class SigmaCondition {

    /**
     * Longest condition accepted, in characters. The longest condition among the Sigma rules this
     * plugin bundles is 542 characters.
     */
    public static final int MAX_CONDITION_LENGTH = 4096;

    /**
     * Deepest parenthesis nesting accepted. ANTLR parses each level by recursion. The bundled Sigma
     * rules nest at most 2 levels.
     */
    public static final int MAX_CONDITION_NESTING = 32;

    /**
     * Most logical operators ({@code and}, {@code or}, {@code not}) accepted in one condition. The
     * parse tree is binary, so a chain of N operators is N levels deep, and the visitor and the query
     * backend recurse once per level: a chain a few hundred operators long overflows a 1 MiB thread
     * stack. The bundled Sigma rules use at most 35.
     */
    public static final int MAX_CONDITION_OPERATORS = 128;

    private final String identifier = "[a-zA-Z0-9-_]+";

    private final List<String> quantifier = List.of("1", "any", "all");

    private final String identifierPattern = "[a-zA-Z0-9*_]+";

    private final List<Either<List<String>, String>> selector =
            List.of(Either.left(quantifier), Either.right("of"), Either.right(identifierPattern));

    /**
     * An {@code and}, {@code or} or {@code not} that is an operator. The word is part of a name when
     * a letter, digit, {@code _}, {@code -} (detection names), {@code *} (selector patterns) or
     * {@code .} (aggregation fields) touches it, as in {@code sel-NOT-admin}, {@code 1 of OR*} or
     * {@code process.OR}, and when it is the pattern of a selector, as in {@code 1 of OR}. {@code \b}
     * only knows the first three.
     */
    private static final Pattern OPERATOR_PATTERN =
            Pattern.compile(
                    "(?<![A-Za-z0-9_.*-])(?<!\\b(?:1|any|all) of )(and|or|not)(?![A-Za-z0-9_.*-])",
                    Pattern.CASE_INSENSITIVE);

    private final List<String> operators = List.of("not ", " and ", " or ");

    private String condition;

    private String aggregation;

    private SigmaDetections detections;

    /** The condition's parse tree, built once by the constructor and visited by every parse. */
    private final ConditionParser.StartContext conditionTree;

    /** The aggregation's parse tree, or {@code null} when the condition has no aggregation. */
    private final AggregationParser.Comparison_exprContext aggregationTree;

    private ConditionTraverseVisitor conditionVisitor;

    /**
     * Fails a parse at its first syntax error, lexical or grammatical. ANTLR's default strategy
     * recovers from errors instead: it inserts missing tokens and drops unexpected ones, so a broken
     * condition yields a tree with empty nodes, or silently loses part of its text. Its default
     * listener only prints the error to standard error.
     */
    private static final class FailFastErrorListener extends BaseErrorListener {

        private static final FailFastErrorListener INSTANCE = new FailFastErrorListener();

        @Override
        public void syntaxError(
                Recognizer<?, ?> recognizer,
                Object offendingSymbol,
                int line,
                int charPositionInLine,
                String msg,
                RecognitionException e) {
            throw new ParseCancellationException(
                    String.format(Locale.ROOT, "line %d:%d %s", line, charPositionInLine, msg));
        }
    }

    /**
     * Normalize operators in the condition string to lowercase to ensure they are correctly
     * recognized by the ANTLR lexer, which defines them as lowercase literals. This allows users to
     * write conditions using uppercase operators (e.g., "AND", "OR", "NOT") without causing parsing
     * errors, while still preserving the case of the operator words that are part of a name (see
     * {@link #OPERATOR_PATTERN}).
     *
     * @param condition the condition string to normalize
     * @return the normalized condition string with operators in lowercase
     */
    private static String normalizeOperators(String condition) {
        Matcher m = OPERATOR_PATTERN.matcher(condition);
        StringBuilder sb = new StringBuilder();
        while (m.find()) {
            m.appendReplacement(sb, m.group().toLowerCase());
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Rejects a condition too large to parse and convert safely. Every stage after this one (the
     * ANTLR parser, the condition visitor, the query backend) recurses once per nesting level and per
     * operator, and a {@link StackOverflowError} escaping them takes the node down. The checks are a
     * single linear pass, so they cost nothing for a condition of legitimate size.
     *
     * @param condition the condition as written in the rule, aggregation included.
     * @throws SigmaConditionError when the condition exceeds one of the limits.
     */
    static void validateSize(String condition) throws SigmaConditionError {
        if (condition.length() > MAX_CONDITION_LENGTH) {
            throw new SigmaConditionError(
                    String.format(
                            Locale.ROOT,
                            "Sigma condition is %d characters long, more than the %d allowed",
                            condition.length(),
                            MAX_CONDITION_LENGTH));
        }
        int depth = 0;
        for (int i = 0; i < condition.length(); i++) {
            char c = condition.charAt(i);
            if (c == '(' && ++depth > MAX_CONDITION_NESTING) {
                throw new SigmaConditionError(
                        String.format(
                                Locale.ROOT,
                                "Sigma condition nests parentheses more than %d levels deep",
                                MAX_CONDITION_NESTING));
            } else if (c == ')' && depth > 0) {
                depth--;
            }
        }
        int operators = 0;
        Matcher m = OPERATOR_PATTERN.matcher(condition);
        while (m.find()) {
            operators++;
        }
        if (operators > MAX_CONDITION_OPERATORS) {
            throw new SigmaConditionError(
                    String.format(
                            Locale.ROOT,
                            "Sigma condition has %d logical operators, more than the %d allowed",
                            operators,
                            MAX_CONDITION_OPERATORS));
        }
    }

    /**
     * Checks the condition's size and syntax, and builds its parse tree.
     *
     * <p>A syntax error is reported here, while the rule is read, so it reaches the caller with the
     * rule's other errors instead of surfacing later, when the rule is converted. Whether the
     * detections the condition names exist is checked by {@link #parsed()}.
     *
     * @param condition the condition as written in the rule, aggregation included.
     * @param detections the rule's detections.
     * @throws SigmaConditionError when the condition is too large, or is not valid Sigma syntax.
     */
    public SigmaCondition(String condition, SigmaDetections detections) throws SigmaConditionError {
        SigmaCondition.validateSize(condition);
        // Split before normalizing, so that an error message quotes the text as written. Any text
        // after a second " | " stays in the aggregation, and so does an empty one: both then fail
        // to parse instead of being dropped.
        String[] written = condition.split(" \\| ", 2);
        this.condition = SigmaCondition.normalizeOperators(written[0]);
        this.aggregation = written.length > 1 ? SigmaCondition.normalizeOperators(written[1]) : "";

        this.detections = detections;
        this.conditionVisitor = new ConditionTraverseVisitor(this);

        this.conditionTree =
                SigmaCondition.parseStrictly(
                        "condition",
                        written[0],
                        () -> {
                            ConditionLexer lexer =
                                    SigmaCondition.failFast(
                                            new ConditionLexer(CharStreams.fromString(this.condition)));
                            return SigmaCondition.failFast(new ConditionParser(new CommonTokenStream(lexer)))
                                    .start();
                        });
        this.aggregationTree =
                written.length == 1
                        ? null
                        : SigmaCondition.parseStrictly(
                                "aggregation",
                                written[1],
                                () -> {
                                    AggregationLexer lexer =
                                            SigmaCondition.failFast(
                                                    new AggregationLexer(CharStreams.fromString(this.aggregation)));
                                    return SigmaCondition.failFast(
                                                    new AggregationParser(new CommonTokenStream(lexer)))
                                            .comparison_expr();
                                });
    }

    /**
     * Makes a lexer or parser stop at its first syntax error.
     *
     * @param recognizer the lexer or parser.
     * @return the same recognizer.
     */
    private static <R extends Recognizer<?, ?>> R failFast(R recognizer) {
        recognizer.removeErrorListeners();
        recognizer.addErrorListener(FailFastErrorListener.INSTANCE);
        return recognizer;
    }

    /**
     * Runs a fail-fast parse and reports its syntax error as a condition error.
     *
     * <p>{@link #validateSize} keeps conditions shallow enough to parse, so a {@link
     * StackOverflowError} is not expected. Should one happen anyway, it is reported as a condition
     * error too: letting it escape would reach OpenSearch's uncaught-error handler, which halts the
     * node.
     *
     * @param part which part of the condition is parsed, for the error message.
     * @param written that part as written in the rule.
     * @param parse the parse.
     * @return the parse tree.
     * @throws SigmaConditionError when the text is not valid syntax.
     */
    private static <T> T parseStrictly(String part, String written, Supplier<T> parse)
            throws SigmaConditionError {
        try {
            return parse.get();
        } catch (ParseCancellationException e) {
            throw new SigmaConditionError(
                    String.format(
                            Locale.ROOT, "Sigma %s '%s' is not valid: %s", part, written, e.getMessage()));
        } catch (StackOverflowError e) {
            throw new SigmaConditionError("Sigma condition is too deeply nested to parse");
        }
    }

    /**
     * Builds the condition items and the aggregation from the trees the constructor parsed. Each call
     * builds new items, so it can be called any number of times.
     *
     * <p>A {@link StackOverflowError} is reported as a condition error too, because letting it escape
     * would halt the node. Building the items works only on new objects, so nothing is left
     * half-updated.
     *
     * @return the parsed condition and, when the condition has one, its aggregation.
     * @throws SigmaConditionError when the condition names a detection the rule does not define, or a
     *     detection cannot be used where it appears.
     */
    public Pair<ConditionItem, AggregationItem> parsed() throws SigmaConditionError {
        try {
            return this.parse();
        } catch (StackOverflowError e) {
            throw new SigmaConditionError("Sigma condition is too deeply nested to parse");
        }
    }

    private Pair<ConditionItem, AggregationItem> parse() throws SigmaConditionError {
        Either<ConditionItem, String> itemOrCondition;
        try {
            itemOrCondition = this.conditionVisitor.visit(this.conditionTree);
        } catch (ConditionTraverseVisitor.UncheckedConditionError e) {
            throw e.getCause();
        }
        ConditionItem parsedConditionItem;
        if (itemOrCondition.isLeft()) {
            parsedConditionItem = itemOrCondition.getLeft();
        } else {
            // A lone identifier or selector, possibly in parentheses: resolve the token itself.
            AnyOneOf<ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression> item =
                    this.parsed(itemOrCondition.get());
            parsedConditionItem =
                    item.isLeft() ? item.getLeft() : (item.isMiddle() ? item.getMiddle() : item.get());
        }

        AggregationItem parsedAggItem = null;
        if (this.aggregationTree != null) {
            AggregationTraverseVisitor aggVisitor = new AggregationTraverseVisitor();
            aggVisitor.visit(this.aggregationTree);
            parsedAggItem = aggVisitor.getAggregationItem();
        }
        return Pair.of(parsedConditionItem, parsedAggItem);
    }

    public List<
                    Either<
                            AnyOneOf<
                                    ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>,
                            String>>
            convertArgs(
                    List<
                                    Either<
                                            AnyOneOf<
                                                    ConditionItem,
                                                    ConditionFieldEqualsValueExpression,
                                                    ConditionValueExpression>,
                                            String>>
                            parsedArgs)
                    throws SigmaConditionError {
        List<
                        Either<
                                AnyOneOf<
                                        ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>,
                                String>>
                newArgs = new ArrayList<>();

        for (Either<
                        AnyOneOf<ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>,
                        String>
                parsedArg : parsedArgs) {
            if (parsedArg.isRight()) {
                AnyOneOf<ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>
                        newItem = parsed(parsedArg.get());
                newArgs.add(Either.left(newItem));
            } else {
                newArgs.add(parsedArg);
            }
        }
        return newArgs;
    }

    private AnyOneOf<ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>
            parsed(String token) throws SigmaConditionError {
        List<String> subTokens = List.of(token.split(" "));
        if (subTokens.size() < 3 && token.matches(identifier)) {
            ConditionIdentifier conditionIdentifier =
                    new ConditionIdentifier(Collections.singletonList(Either.right(token)));
            ConditionItem item = conditionIdentifier.postProcess(detections, null);
            return item instanceof ConditionFieldEqualsValueExpression
                    ? AnyOneOf.middleVal((ConditionFieldEqualsValueExpression) item)
                    : (item instanceof ConditionValueExpression
                            ? AnyOneOf.rightVal((ConditionValueExpression) item)
                            : AnyOneOf.leftVal(item));
        } else if (subTokens.size() == 3
                && quantifier.contains(subTokens.get(0))
                && selector.get(1).get().equals(subTokens.get(1))
                && subTokens.get(2).matches(identifierPattern)) {
            ConditionSelector conditionSelector =
                    new ConditionSelector(subTokens.get(0), subTokens.get(2));
            ConditionItem item = conditionSelector.postProcess(detections, null);
            return item instanceof ConditionFieldEqualsValueExpression
                    ? AnyOneOf.middleVal((ConditionFieldEqualsValueExpression) item)
                    : (item instanceof ConditionValueExpression
                            ? AnyOneOf.rightVal((ConditionValueExpression) item)
                            : AnyOneOf.leftVal(item));
        }
        throw new SigmaConditionError(
                "Sigma condition token '" + token + "' is neither a detection nor a selector");
    }
}
