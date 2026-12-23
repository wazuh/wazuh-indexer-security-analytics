/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.rules.backend;

import org.opensearch.OpenSearchParseException;
import org.opensearch.common.UUIDs;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.common.io.stream.StreamInput;
import org.opensearch.core.common.io.stream.StreamOutput;
import org.opensearch.core.common.io.stream.Writeable;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.core.xcontent.XContentParserUtils;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.ToXContentObject;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.commons.alerting.aggregation.bucketselectorext.BucketSelectorExtAggregationBuilder;
import org.opensearch.script.Script;
import org.opensearch.search.aggregations.AggregationBuilder;
import org.opensearch.search.aggregations.bucket.terms.TermsAggregationBuilder;
import org.opensearch.securityanalytics.rules.aggregation.AggregationItem;
import org.opensearch.securityanalytics.rules.condition.ConditionAND;
import org.opensearch.securityanalytics.rules.condition.ConditionFieldEqualsValueExpression;
import org.opensearch.securityanalytics.rules.condition.ConditionItem;
import org.opensearch.securityanalytics.rules.condition.ConditionNOT;
import org.opensearch.securityanalytics.rules.condition.ConditionOR;
import org.opensearch.securityanalytics.rules.condition.ConditionValueExpression;
import org.opensearch.securityanalytics.rules.condition.ConditionType;
import org.opensearch.securityanalytics.rules.exceptions.SigmaConditionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaValueError;
import org.opensearch.securityanalytics.rules.objects.SigmaRule;
import org.opensearch.securityanalytics.rules.types.SigmaBool;
import org.opensearch.securityanalytics.rules.types.SigmaCIDRExpression;
import org.opensearch.securityanalytics.rules.types.SigmaCompareExpression;
import org.opensearch.securityanalytics.rules.types.SigmaExists;
import org.opensearch.securityanalytics.rules.types.SigmaExpansion;
import org.opensearch.securityanalytics.rules.types.SigmaNumber;
import org.opensearch.securityanalytics.rules.types.SigmaRegularExpression;
import org.opensearch.securityanalytics.rules.types.SigmaString;
import org.opensearch.securityanalytics.rules.utils.AnyOneOf;
import org.opensearch.securityanalytics.rules.utils.Either;
import org.apache.commons.lang3.NotImplementedException;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class OSQueryBackend extends QueryBackend {
    private String tokenSeparator;

    private String orToken;

    private String andToken;

    private String notToken;

    private String existsToken;

    private String escapeChar;

    private String wildcardMulti;

    private String wildcardSingle;

    private String addEscaped;

    private String addReserved;

    private String eqToken;

    private String strQuote;

    private String reQuote;

    private List<String> reEscape;

    private String reEscapeChar;

    private String reExpression;

    private String cidrExpression;

    private String fieldNullExpression;

    private String unboundValueStrExpression;

    private String unboundValueNumExpression;

    private String unboundWildcardExpression;

    private String unboundReExpression;

    /**
     * Length of the longest regexp written into a query of the rule being converted; see {@link
     * #checkRegexLength}.
     */
    private int longestRegexLength = 0;

    private int valExpCount;

    private String aggQuery;

    private String aggCountQuery;

    private String bucketTriggerQuery;

    private String bucketTriggerScript;

    private static final String groupExpression = "(%s)";
    /**
     * Lucene range clause per Sigma comparison operator, as {@code field TO value} templates.
     *
     * <p>Square brackets are inclusive and curly brackets exclusive, so {@code gte} is {@code [v TO
     * *]} and {@code gt} is {@code {v TO *}}. Naming the operator as a bare token instead — what this
     * backend used to emit — produces a free-text search for the operator name, never a comparison.
     */
    private static final Map<String, String> compareOperators = Map.of(
            SigmaCompareExpression.CompareOperators.GT, "%s: {%s TO *}",
            SigmaCompareExpression.CompareOperators.GTE, "%s: [%s TO *]",
            SigmaCompareExpression.CompareOperators.LT, "%s: {* TO %s}",
            SigmaCompareExpression.CompareOperators.LTE, "%s: [* TO %s]"
    );

    private static final List<Class<?>> precedence = Arrays.asList(ConditionNOT.class, ConditionAND.class, ConditionOR.class);

    public OSQueryBackend(Map<String, String> fieldMappings, boolean enableFieldMappings) throws IOException {
        super(fieldMappings, true, enableFieldMappings, true);
        this.tokenSeparator = " ";
        this.orToken = "OR";
        this.andToken = "AND";
        this.notToken = "NOT";
        this.existsToken = "_exists_";
        this.escapeChar = "\\";
        this.wildcardMulti = "*";
        this.wildcardSingle = "?";
        this.addEscaped = "/:\\+-=><!(){}[]^\"~*?";
        this.addReserved = "&& ||";
        this.eqToken = ":";
        this.strQuote = "\"";
        this.reQuote = "";
        this.reEscape = Arrays.asList("\"", "/");
        this.reEscapeChar = "\\";
        this.reExpression = "%s: /%s/";
        this.cidrExpression = "%s: \"%s\"";
        this.fieldNullExpression = "%s: (NOT [* TO *])";
        this.unboundValueStrExpression = "\"%s\"";
        this.unboundValueNumExpression = "\"%s\"";
        this.unboundWildcardExpression = "%s";
        this.unboundReExpression = "/%s/";
        this.valExpCount = 0;
        this.aggQuery = "{\"%s\":{\"terms\":{\"field\":\"%s\"},\"aggs\":{\"%s\":{\"%s\":{\"field\":\"%s\"}}}}}";
        this.aggCountQuery = "{\"%s\":{\"terms\":{\"field\":\"%s\"}}}";
        this.bucketTriggerQuery = "{\"buckets_path\":{\"%s\":\"%s\"},\"parent_bucket_path\":\"%s\",\"script\":{\"source\":\"params.%s %s %s\",\"lang\":\"painless\"}}";
        this.bucketTriggerScript = "params.%s %s %s";
    }

    /**
     * Converts a rule, measuring its regexps from scratch, so that {@link #checkRegexLength} checks
     * this rule alone when the backend converts several.
     */
    @Override
    public List<Object> convertRule(SigmaRule rule) throws SigmaValueError, SigmaConditionError {
        this.longestRegexLength = 0;
        return super.convertRule(rule);
    }

    @Override
    public Object convertConditionAsInExpression(Either<ConditionAND, ConditionOR> condition, boolean isConditionNot, boolean applyDeMorgans) {
        if (condition.isLeft()) {
            return this.convertConditionAnd(condition.getLeft(), isConditionNot, applyDeMorgans);
        }
        return this.convertConditionOr(condition.get(), isConditionNot, applyDeMorgans);
    }

    @Override
    public Object convertConditionAnd(ConditionAND condition, boolean isConditionNot, boolean applyDeMorgans) {
        try {
            StringBuilder queryBuilder = new StringBuilder();
            StringBuilder joiner = new StringBuilder();
            if (this.tokenSeparator.equals(this.andToken)) {
                joiner.append(this.andToken);
            } else {
                joiner.append(this.tokenSeparator).append(this.andToken).append(this.tokenSeparator);
            }

            boolean first = true;
            for (Either<AnyOneOf<ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>, String> arg: condition.getArgs()) {
                Object converted = null;
                if (arg.isLeft()) {
                    if (arg.getLeft().isLeft()) {
                        ConditionType argType = arg.getLeft().getLeft().getClass().equals(ConditionAND.class)? new ConditionType(Either.left(AnyOneOf.leftVal((ConditionAND) arg.getLeft().getLeft()))):
                                (arg.getLeft().getLeft().getClass().equals(ConditionOR.class)? new ConditionType(Either.left(AnyOneOf.middleVal((ConditionOR) arg.getLeft().getLeft()))):
                                        new ConditionType(Either.left(AnyOneOf.rightVal((ConditionNOT) arg.getLeft().getLeft()))));
                        converted = this.convertConditionGroup(argType, isConditionNot,applyDeMorgans );
                    } else if (arg.getLeft().isMiddle()) {
                        converted = this.convertConditionGroup(new ConditionType(Either.right(Either.left(arg.getLeft().getMiddle()))), isConditionNot, applyDeMorgans);
                    } else if (arg.getLeft().isRight()) {
                        converted = this.convertConditionGroup(new ConditionType(Either.right(Either.right(arg.getLeft().get()))), isConditionNot, applyDeMorgans);
                    }

                    if (converted != null) {
                        // if applyDeMorgans is true, then use OR instead of AND
                        if (applyDeMorgans) {
                            joiner.setLength(0); // clear the joiner to convert it to OR
                            if (this.tokenSeparator.equals(this.andToken)) {
                                joiner.append(this.orToken);
                            } else {
                                joiner.append(this.tokenSeparator).append(this.orToken).append(this.tokenSeparator);
                            }
                        }
                        if (!first) {
                            queryBuilder.append(joiner).append(converted);
                        } else {
                            queryBuilder.append(converted);
                            first = false;
                        }
                    }
                }
            }
            return queryBuilder.toString();
        } catch (Exception ex) {
            throw new NotImplementedException("Operator 'and' not supported by the backend");
        }
    }

    @Override
    public Object convertConditionOr(ConditionOR condition, boolean isConditionNot, boolean applyDeMorgans) {
        try {
            StringBuilder queryBuilder = new StringBuilder();
            StringBuilder joiner = new StringBuilder();
            if (this.tokenSeparator.equals(this.orToken)) {
                joiner.append(this.orToken);
            } else {
                joiner.append(this.tokenSeparator).append(this.orToken).append(this.tokenSeparator);
            }

            boolean first = true;
            for (Either<AnyOneOf<ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>, String> arg: condition.getArgs()) {
                Object converted = null;
                if (arg.isLeft()) {
                    if (arg.getLeft().isLeft()) {
                        ConditionType argType = arg.getLeft().getLeft().getClass().equals(ConditionAND.class)? new ConditionType(Either.left(AnyOneOf.leftVal((ConditionAND) arg.getLeft().getLeft()))):
                                (arg.getLeft().getLeft().getClass().equals(ConditionOR.class)? new ConditionType(Either.left(AnyOneOf.middleVal((ConditionOR) arg.getLeft().getLeft()))):
                                        new ConditionType(Either.left(AnyOneOf.rightVal((ConditionNOT) arg.getLeft().getLeft()))));
                        converted = this.convertConditionGroup(argType, isConditionNot, applyDeMorgans);
                    } else if (arg.getLeft().isMiddle()) {
                        converted = this.convertConditionGroup(new ConditionType(Either.right(Either.left(arg.getLeft().getMiddle()))), isConditionNot, applyDeMorgans);
                    } else if (arg.getLeft().isRight()) {
                        converted = this.convertConditionGroup(new ConditionType(Either.right(Either.right(arg.getLeft().get()))), isConditionNot, applyDeMorgans);
                    }

                    if (converted != null) {
                        // if applyDeMorgans is true, then use AND instead of OR
                        if (applyDeMorgans) {
                            joiner.setLength(0); // clear the joiner to convert it to AND
                            if (this.tokenSeparator.equals(this.orToken)) {
                                joiner.append(this.andToken);
                            } else {
                                joiner.append(this.tokenSeparator).append(this.andToken).append(this.tokenSeparator);
                            }
                        }

                        if (!first) {
                            queryBuilder.append(joiner).append(converted);
                        } else {
                            queryBuilder.append(converted);
                            first = false;
                        }
                    }
                }
            }
            return queryBuilder.toString();
        } catch (Exception ex) {
            throw new NotImplementedException("Operator 'or' not supported by the backend");
        }
    }

    @Override
    public Object convertConditionNot(ConditionNOT condition, boolean applyDeMorgans) {
        Either<AnyOneOf<ConditionItem, ConditionFieldEqualsValueExpression, ConditionValueExpression>, String> arg = condition.getArgs().get(0);
        try {
            if (arg.isLeft()) {
                if (arg.getLeft().isLeft()) {
                    ConditionType argType = arg.getLeft().getLeft().getClass().equals(ConditionAND.class) ? new ConditionType(Either.left(AnyOneOf.leftVal((ConditionAND) arg.getLeft().getLeft()))) :
                            (arg.getLeft().getLeft().getClass().equals(ConditionOR.class) ? new ConditionType(Either.left(AnyOneOf.middleVal((ConditionOR) arg.getLeft().getLeft()))) :
                                    new ConditionType(Either.left(AnyOneOf.rightVal((ConditionNOT) arg.getLeft().getLeft()))));
                    return String.format(Locale.getDefault(), groupExpression, this.convertConditionGroup(argType, true, true));
                } else if (arg.getLeft().isMiddle()) {
                    ConditionType argType = new ConditionType(Either.right(Either.left(arg.getLeft().getMiddle())));
                    return String.format(Locale.getDefault(), groupExpression, this.notToken + this.tokenSeparator + this.convertCondition(argType, true, applyDeMorgans).toString());
                } else {
                    ConditionType argType = new ConditionType(Either.right(Either.right(arg.getLeft().get())));
                    return String.format(Locale.getDefault(), groupExpression, this.notToken + this.tokenSeparator + this.convertCondition(argType, true, applyDeMorgans).toString());
                }
            }
        } catch (Exception ex) {
            throw new NotImplementedException("Operator 'not' not supported by the backend");
        }
        return null;
    }

    @Override
    public Object convertConditionFieldEqValStr(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) throws SigmaValueError {
        SigmaString value = (SigmaString) condition.getValue();
        boolean containsWildcard = value.containsWildcard();
        String expr = "%s" + this.eqToken + " " + (containsWildcard? this.reQuote: this.strQuote) + "%s" + (containsWildcard? this.reQuote: this.strQuote);
        String exprWithDeMorgansApplied = this.notToken + " " + "%s" + this.eqToken + " " + (containsWildcard? this.reQuote: this.strQuote) + "%s" + (containsWildcard? this.reQuote: this.strQuote);

        String field = getFinalField(condition.getField());
        ruleQueryFields.put(field, Map.of("type", "text", "analyzer", "rule_analyzer"));
        String convertedExpr = String.format(Locale.getDefault(), expr, field, this.convertValueStr(value));
        if (applyDeMorgans) {
            convertedExpr = String.format(Locale.getDefault(), exprWithDeMorgansApplied, field, this.convertValueStr(value));
        }
        return convertedExpr;
    }

    @Override
    public Object convertConditionFieldEqValNum(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) {
        String field = getFinalField(condition.getField());

        SigmaNumber number = (SigmaNumber) condition.getValue();
        ruleQueryFields.put(field, number.getNumOpt().isLeft()? Collections.singletonMap("type", "integer"): Collections.singletonMap("type", "float"));
        if (applyDeMorgans) {
            return this.notToken + " " +field + this.eqToken + " " + condition.getValue();
        }
        return field + this.eqToken + " " + condition.getValue();
    }

    @Override
    public Object convertConditionFieldEqValBool(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) {
        String field = getFinalField(condition.getField());
        ruleQueryFields.put(field, Collections.singletonMap("type", "boolean"));
        if (applyDeMorgans) {
            return this.notToken + " " + field + this.eqToken + " " + ((SigmaBool) condition.getValue()).isaBoolean();
        }
        return field + this.eqToken + " " + ((SigmaBool) condition.getValue()).isaBoolean();
    }

    @Override
    public Object convertConditionFieldEqValNull(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) {
        String field = getFinalField(condition.getField());
        ruleQueryFields.put(field, Map.of("type", "text", "analyzer", "rule_analyzer"));
        String exprWithDeMorgansApplied = this.notToken + " " + this.fieldNullExpression;
        if (applyDeMorgans) {
            return String.format(Locale.getDefault(), exprWithDeMorgansApplied, field);
        }
        return String.format(Locale.getDefault(), this.fieldNullExpression, field);
    }

    @Override
    public Object convertConditionFieldEqValExists(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) {
        String field = getFinalField(condition.getField());
        ruleQueryFields.put(field, Map.of("type", "text", "analyzer", "rule_analyzer"));
        SigmaExists sigmaExists = (SigmaExists) condition.getValue();
        // Determine final existence requirement, flipping if De Morgan's law is being applied
        boolean fieldShouldExist = applyDeMorgans ? !sigmaExists.exists() : sigmaExists.exists();
        if (fieldShouldExist) {
            return this.existsToken + this.eqToken + " " + field;
        } else {
            return this.notToken + this.tokenSeparator + this.existsToken + this.eqToken + " " + field;
        }
    }

    @Override
    public Object convertConditionFieldEqValRe(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) {
        String field = getFinalField(condition.getField());
        ruleQueryFields.put(field, Map.of("type", "text", "analyzer", "rule_analyzer"));
        String exprWithDeMorgansApplied = this.notToken + " " + this.reExpression;
        if (applyDeMorgans) {
            return String.format(Locale.getDefault(), exprWithDeMorgansApplied, field, recordRegexLength(convertValueRe((SigmaRegularExpression) condition.getValue())));
        }
        return String.format(Locale.getDefault(), this.reExpression, field, recordRegexLength(convertValueRe((SigmaRegularExpression) condition.getValue())));
    }

    @Override
    public Object convertConditionFieldEqValCidr(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) {
        String field = getFinalField(condition.getField());
        ruleQueryFields.put(field, Map.of("type", "text", "analyzer", "rule_analyzer"));
        String exprWithDeMorgansApplied = this.notToken + " " + this.cidrExpression;
        if (applyDeMorgans) {
            return String.format(Locale.getDefault(), exprWithDeMorgansApplied, field, convertValueCidr((SigmaCIDRExpression) condition.getValue()));
        }
        return String.format(Locale.getDefault(), this.cidrExpression, field, convertValueCidr((SigmaCIDRExpression) condition.getValue()));
    }

    @Override
    public Object convertConditionFieldEqValOpVal(ConditionFieldEqualsValueExpression condition, boolean applyDeMorgans) {
        String field = getFinalField(condition.getField());
        // Registering the field is what makes the query index map it at all — without it the range
        // would run against an unmapped field and the rule would be refused. No descriptor is given:
        // every consumer of getQueryFields() reads only the names, and the type of a compared field
        // is whatever the source index declares (a number), not the analyzed text the other
        // converters ask for.
        ruleQueryFields.put(field, Map.of());
        SigmaCompareExpression compare = (SigmaCompareExpression) condition.getValue();
        String rangeExpression = compareOperators.get(compare.getOp());
        String expression = String.format(Locale.getDefault(), rangeExpression, field, compare.getNumber().toString());
        if (applyDeMorgans) {
            return this.notToken + " " + expression;
        }
        return expression;
    }

// TODO: below methods will be supported when Sigma Expand Modifier is supported.
//
/*    @Override
    public Object convertConditionFieldEqValNull(ConditionFieldEqualsValueExpression condition) {
        return null;
    }

    @Override
    public Object convertConditionFieldEqValQueryExpr(ConditionFieldEqualsValueExpression condition) {
        return null;
    }*/

    /**
     * Method used when structure of Sigma Rule does not have a field associated with the condition item and the value
     * is a SigmaString type
     * Ex:
     *  condition: selection_1
     *  selection1:
     *      - keyword1
     */
    @Override
    public Object convertConditionValStr(ConditionValueExpression condition, boolean applyDeMorgans) throws SigmaValueError {
        SigmaString value = (SigmaString) condition.getValue();
        boolean containsWildcard = value.containsWildcard();
        String exprWithDeMorgansApplied = this.notToken + " " + "%s";

        String conditionValStr = String.format(Locale.getDefault(), (containsWildcard? this.unboundWildcardExpression: this.unboundValueStrExpression),
                this.convertValueStr((SigmaString) condition.getValue()));
        if (applyDeMorgans) {
            conditionValStr = String.format(Locale.getDefault(), exprWithDeMorgansApplied, conditionValStr);
        }
        return conditionValStr;
    }

    /**
     * Method used when structure of Sigma Rule does not have a field associated with the condition item and the value
     * is a SigmaNumber type
     */
    @Override
    public Object convertConditionValNum(ConditionValueExpression condition, boolean applyDeMorgans) {
        String exprWithDeMorgansApplied = this.notToken + " " + "%s";
        String conditionValNum = String.format(Locale.getDefault(), String.format(Locale.getDefault(), this.unboundValueNumExpression, condition.getValue().toString()));
        if (applyDeMorgans) {
            conditionValNum = String.format(Locale.getDefault(), exprWithDeMorgansApplied, conditionValNum);
        }
        return conditionValNum;
    }

    /**
     * Method used when structure of Sigma Rule does not have a field associated with the condition item and the value
     * is a SigmaRegularExpression type
     */
    @Override
    public Object convertConditionValRe(ConditionValueExpression condition, boolean applyDeMorgans) {
        String exprWithDeMorgansApplied = this.notToken + " " + "%s";
        String conditionValStr = String.format(Locale.getDefault(), this.unboundReExpression, recordRegexLength(convertValueRe((SigmaRegularExpression) condition.getValue())));
        if (applyDeMorgans) {
            conditionValStr = String.format(Locale.getDefault(), exprWithDeMorgansApplied, conditionValStr);
        }
        return conditionValStr;
    }

// TODO: below methods will be supported when Sigma Expand Modifier is supported.
//
/*    @Override
    public Object convertConditionValQueryExpr(ConditionValueExpression condition) {
        return null;
    }*/

    @Override
    public AggregationQueries convertAggregation(AggregationItem aggregation) {
        String fmtAggQuery;
        String fmtBucketTriggerQuery;
        TermsAggregationBuilder aggBuilder = new TermsAggregationBuilder("result_agg");
        BucketSelectorExtAggregationBuilder condition;
        String bucketTriggerSelectorId = UUIDs.base64UUID();

        if (aggregation.getAggFunction().equals("count") && aggregation.getAggField().equals("*")) {
            String fieldName;
            if (aggregation.getGroupByField() == null) {
                fieldName = "_index";
                fmtAggQuery = String.format(Locale.getDefault(), aggCountQuery, "result_agg", "_index");
            } else {
                String mappedGroupByField = getMappedField(aggregation.getGroupByField());
                fieldName = mappedGroupByField;
                fmtAggQuery = String.format(Locale.getDefault(), aggCountQuery, "result_agg", mappedGroupByField);
            }
            aggBuilder.field(fieldName);
            fmtBucketTriggerQuery = String.format(Locale.getDefault(), bucketTriggerQuery, "_cnt", "_count", "result_agg", "_cnt", aggregation.getCompOperator(), aggregation.getThreshold());

            Script script = new Script(String.format(Locale.getDefault(), bucketTriggerScript, "_cnt", aggregation.getCompOperator(), aggregation.getThreshold()));
            condition = new BucketSelectorExtAggregationBuilder(bucketTriggerSelectorId, Collections.singletonMap("_cnt", "_count"), script, "result_agg", null);
        } else {
            /**
             * removing dots to eliminate dots in aggregation names
             */
            String mappedAggField = getFinalField(aggregation.getAggField());
            String mappedAggFieldUpdated = mappedAggField.replace(".", "_");
            String mappedGroupByField = getMappedField(aggregation.getGroupByField());
            fmtAggQuery = String.format(Locale.getDefault(), aggQuery, "result_agg", mappedGroupByField, mappedAggFieldUpdated, aggregation.getAggFunction().equals("count")? "value_count": aggregation.getAggFunction(), mappedAggField);
            fmtBucketTriggerQuery = String.format(Locale.getDefault(), bucketTriggerQuery, mappedAggFieldUpdated, mappedAggField, "result_agg", mappedAggFieldUpdated, aggregation.getCompOperator(), aggregation.getThreshold());

            // Add subaggregation
            AggregationBuilder subAgg = AggregationBuilders.getAggregationBuilderByFunction(aggregation.getAggFunction(), mappedAggField);
            if (subAgg != null) {
                aggBuilder.field(mappedGroupByField).subAggregation(subAgg);
            }

            Script script = new Script(String.format(Locale.getDefault(), bucketTriggerScript, mappedAggFieldUpdated, aggregation.getCompOperator(), aggregation.getThreshold()));
            condition = new BucketSelectorExtAggregationBuilder(bucketTriggerSelectorId, Collections.singletonMap(mappedAggFieldUpdated, mappedAggFieldUpdated), script, "result_agg", null);
        }

        AggregationQueries aggregationQueries = new AggregationQueries();
        aggregationQueries.setAggQuery(fmtAggQuery);
        aggregationQueries.setBucketTriggerQuery(fmtBucketTriggerQuery);
        aggregationQueries.setAggBuilder(aggBuilder);
        aggregationQueries.setCondition(condition);

        return aggregationQueries;
    }

    private boolean comparePrecedence(ConditionType outer, ConditionType inner) {
        Class<?> outerClass = outer.getClazz();

        Class<?> innerClass = inner.getClazz();
        if ((inner.isEqualsValueExpression() && inner.getEqualsValueExpression().getValue() instanceof SigmaExpansion) ||
                (inner.isValueExpression() && inner.getValueExpression().getValue() instanceof SigmaExpansion)) {
            innerClass = ConditionOR.class;
        }

        int idxInner = precedence.indexOf(innerClass);
        return idxInner <= precedence.indexOf(outerClass);
    }

    private Object convertConditionGroup(ConditionType condition, boolean isConditionNot, boolean applyDeMorgans) throws SigmaValueError {
        return String.format(Locale.getDefault(), groupExpression, this.convertCondition(condition, isConditionNot, applyDeMorgans));
    }

    private Object convertValueStr(SigmaString s) throws SigmaValueError {
        return s.convert(escapeChar, wildcardMulti, wildcardSingle, addEscaped, addReserved, "");
    }

    private Object convertValueRe(SigmaRegularExpression re) {
        return toLuceneRegex(re.getRegexp(), escapeRe(re.getRegexp(), this.reEscape, this.reEscapeChar));
    }

    /**
     * Escapes a Sigma regular expression for a Lucene regexp query written as {@code field: /pattern/}.
     *
     * <p>The query parser hands the text between the slashes to Lucene's {@code RegExp} as it is, so
     * an escape the rule already has ({@code \.}, {@code \d}, {@code \/}, {@code \"}) has to reach
     * Lucene unchanged. Doubling its backslash would turn {@code \.} into a literal backslash followed
     * by any character, and the rule would be accepted and never match.
     *
     * <p>Only a character of {@code escaped} that the rule left unescaped gets a backslash: an
     * unescaped {@code /} would end the regexp early, and an unescaped {@code "} would open a Lucene
     * string literal.
     *
     * <p>Inside a character class, a {@code -} just before the closing {@code ]}, after other
     * members of the class, gets a backslash too. Java reads it as a literal dash, but Lucene reads
     * it as a range up to {@code ]}: {@code [ab-]} would be the range {@code b-]}, which fails, and
     * OpenSearch then matches nothing. A {@code -} that is the only member, as in {@code [-]} or
     * {@code [^-]}, Lucene already reads as a literal, so it is left as it is. A class that holds a
     * {@code [} or {@code &&}, a Java nested class or intersection that Lucene cannot express, and
     * anything after it, are left as they are.
     *
     * @param regex the Sigma pattern as written.
     * @param escaped the characters to escape when the pattern has not escaped them.
     * @param escapeChar the escape character, a backslash.
     * @return the pattern as Lucene's query parser has to receive it.
     */
    static String escapeRe(String regex, List<String> escaped, String escapeChar) {
        StringBuilder out = new StringBuilder(regex.length() + 8);
        boolean inClass = false;
        boolean nested = false;
        int classStart = -1;
        for (int i = 0; i < regex.length(); i++) {
            char c = regex.charAt(i);
            if (c == '\\' && i + 1 < regex.length()) {
                // An escape the rule wrote: keep it and the character it escapes as they are.
                out.append(c).append(regex.charAt(++i));
                continue;
            }
            if (!inClass && c == '[') {
                inClass = true;
                out.append(c);
                if (i + 1 < regex.length() && regex.charAt(i + 1) == '^') {
                    out.append(regex.charAt(++i));
                }
                classStart = i + 1;
                if (i + 1 < regex.length() && regex.charAt(i + 1) == ']') {
                    // A ] that opens the class is a member of it, in Java and in Lucene.
                    out.append(regex.charAt(++i));
                }
                continue;
            }
            if (inClass
                    && (c == '['
                            || (c == '&' && i + 1 < regex.length() && regex.charAt(i + 1) == '&'))) {
                // A Java nested class or intersection: Lucene has neither, so leave the rest alone.
                nested = true;
            } else if (inClass && c == ']') {
                inClass = false;
            } else if (inClass
                    && !nested
                    && c == '-'
                    && i > classStart
                    && i + 1 < regex.length()
                    && regex.charAt(i + 1) == ']') {
                // Java reads a - that closes the class as a literal, Lucene as a range start.
                out.append(escapeChar);
            }
            if (escaped.contains(String.valueOf(c))) {
                out.append(escapeChar);
            }
            out.append(c);
        }
        return out.toString();
    }

    /**
     * Rewrites a Sigma regular expression into one Lucene can match.
     *
     * <p>Sigma's {@code |re} is a search: the pattern matches anywhere in the value unless it is
     * anchored, and {@code ^} and {@code $} are the anchors. Lucene's regexp is the opposite — it is
     * implicitly anchored to the whole term and has no anchor syntax, so it reads {@code ^} and
     * {@code $} as ordinary characters to match. Passed through verbatim, {@code ^Repair} therefore
     * asks for a term that literally starts with a caret and matches nothing.
     *
     * <p>So the anchors are removed and the ends they did not pin are padded with {@code .*}, which
     * expresses the same intent in a whole-term match. The remainder is wrapped in a group first:
     * padding {@code foo|bar} without it would give {@code .*foo|bar.*}, where the alternation
     * swallows the padding and only one branch stays unanchored.
     *
     * <p>Only an anchor at the very start or end of the pattern is recognised, and it is applied to
     * the pattern as a whole. That is exact for a single branch, but a top-level alternation carries
     * its anchor on one branch only: {@code ^a|b} becomes {@code (a|b).*}, which narrows {@code b}
     * from "contains b" to "starts with b". Expressing that faithfully would mean splitting the
     * alternation and padding each branch on its own ({@code (a.*)|(.*b.*)}); this backend does not,
     * so an anchor on one branch is read as anchoring the whole pattern.
     *
     * @param rawPattern the Sigma pattern as written, before escaping.
     * @param escapedPattern the same pattern with this backend's regex escaping applied.
     * @return a pattern with Sigma's anchoring semantics under Lucene's whole-term match.
     */
    private static String toLuceneRegex(String rawPattern, String escapedPattern) {
        // Whether a trailing $ is an anchor depends on the backslashes before it, so the anchors are
        // read off the raw pattern. Escaping only inserts a backslash before an unescaped quote or
        // slash, or before a - inside a character class, never before ^ or $, so an anchor sits at
        // the same end of both strings and can be trimmed off the escaped one.
        boolean anchoredStart = rawPattern.startsWith("^");
        boolean anchoredEnd = endsWithAnchor(rawPattern);
        String regex =
                escapedPattern.substring(
                        anchoredStart ? 1 : 0, escapedPattern.length() - (anchoredEnd ? 1 : 0));
        if (anchoredStart && anchoredEnd) {
            return regex;
        }
        if (regex.isEmpty()) {
            // The pattern was nothing but an anchor, so it says only where the match sits, and a
            // whole-term match has nowhere else to sit: everything matches.
            return ".*";
        }
        return (anchoredStart ? "" : ".*") + "(" + regex + ")" + (anchoredEnd ? "" : ".*");
    }

    /**
     * Tells a trailing {@code $} anchor from an escaped literal dollar sign.
     *
     * <p>{@code a$} is anchored; {@code a\$} matches a dollar sign; {@code a\\$} is an escaped
     * backslash followed by the anchor. What separates them is whether the run of backslashes before
     * the {@code $} is even.
     *
     * @param regex the unescaped pattern to inspect.
     * @return true when the pattern ends in an anchor rather than a literal dollar sign.
     */
    private static boolean endsWithAnchor(String regex) {
        if (!regex.endsWith("$")) {
            return false;
        }
        int backslashes = 0;
        for (int i = regex.length() - 2; i >= 0 && regex.charAt(i) == '\\'; i--) {
            backslashes++;
        }
        return backslashes % 2 == 0;
    }

    /**
     * Notes the length of a regexp this backend wrote into a query, for {@link #checkRegexLength}.
     *
     * @param regex the regexp as it goes between the slashes of the query.
     * @return the same regexp.
     */
    private Object recordRegexLength(Object regex) {
        this.longestRegexLength = Math.max(this.longestRegexLength, regex.toString().length());
        return regex;
    }

    /**
     * Refuses the rule this backend converted last when one of its regexps is too long to index.
     *
     * <p>{@link SigmaRegularExpression} limits a pattern as written to {@link
     * SigmaRegularExpression#MAX_REGEX_LENGTH} characters, but the regexp in the query is longer: a
     * space is written as {@code _ws_}, escaping adds backslashes, and an unanchored pattern is padded
     * with {@code .*(} and {@code ).*}. OpenSearch checks that regexp against the {@code
     * index.max_regex_length} of the index the query is stored in, which defaults to the same number.
     * A detector's query index then refuses the query, and the rule stays listed in the detector
     * without ever matching. A caller that stores the rule calls this after {@link #convertRule}, so
     * that the rule is refused with the reason instead.
     *
     * <p>The conversion itself does not refuse the rule, so logtest and the bundled rule import, which
     * convert with this backend too, behave as before.
     *
     * @throws SigmaValueError when a regexp of the rule converted last is longer than the limit.
     */
    public void checkRegexLength() throws SigmaValueError {
        if (this.longestRegexLength > SigmaRegularExpression.MAX_REGEX_LENGTH) {
            throw new SigmaValueError(
                    String.format(
                            Locale.ROOT,
                            "Regular expression is %d characters long once converted to a query, more than the %d allowed",
                            this.longestRegexLength,
                            SigmaRegularExpression.MAX_REGEX_LENGTH));
        }
    }

    private Object convertValueCidr(SigmaCIDRExpression ip) {
        return ip.convert();
    }

    private String getMappedField(String field) {
        if (this.enableFieldMappings && this.fieldMappings.containsKey(field) && this.fieldMappings.get(field) != null) {
            return this.fieldMappings.get(field);
        }
        return field;
    }

    private String getFinalField(String field) {
        return this.getMappedField(field);
    }

    public static class AggregationQueries implements Writeable, ToXContentObject {
        private static final String AGG_QUERY = "aggQuery";
        private static final String BUCKET_TRIGGER_QUERY = "bucketTriggerQuery";

        public AggregationQueries() {
        }

        public AggregationQueries(StreamInput in) throws IOException {
            this.aggQuery = in.readString();
            this.bucketTriggerQuery = in.readString();
        }

        public static AggregationQueries docParse(XContentParser xcp) throws IOException{
            XContentParserUtils.ensureExpectedToken(XContentParser.Token.START_OBJECT, xcp.nextToken(), xcp);
            return AggregationQueries.parse(xcp);
        }

        public static AggregationQueries parse(XContentParser xcp) throws IOException {
            String aggQuery = null;
            String bucketTriggerQuery = null;

            XContentParserUtils.ensureExpectedToken(XContentParser.Token.START_OBJECT, xcp.currentToken(), xcp);
            while (xcp.nextToken() != XContentParser.Token.END_OBJECT) {
                String fieldName = xcp.currentName();
                xcp.nextToken();

                switch (fieldName) {
                    case AGG_QUERY:
                        aggQuery = xcp.text();
                        break;
                    case BUCKET_TRIGGER_QUERY:
                        bucketTriggerQuery = xcp.text();
                        break;
                    default:
                        xcp.skipChildren();
                }
            }
            AggregationQueries aggregationQueries = new AggregationQueries();
            aggregationQueries.setAggQuery(aggQuery);
            aggregationQueries.setBucketTriggerQuery(bucketTriggerQuery);

            return aggregationQueries;
        }

        private String aggQuery;

        private AggregationBuilder aggBuilder;

        private String bucketTriggerQuery;

        private BucketSelectorExtAggregationBuilder condition;

        public String getAggQuery() {
            return aggQuery;
        }

        public void setAggQuery(String aggQuery) {
            this.aggQuery = aggQuery;
        }

        public AggregationBuilder getAggBuilder() {
            return aggBuilder;
        }

        public void setAggBuilder(AggregationBuilder aggBuilder) {
            this.aggBuilder = aggBuilder;
        }

        public String getBucketTriggerQuery() {
            return bucketTriggerQuery;
        }

        public void setBucketTriggerQuery(String bucketTriggerQuery) {
            this.bucketTriggerQuery = bucketTriggerQuery;
        }

        public BucketSelectorExtAggregationBuilder getCondition() {
            return condition;
        }

        public void setCondition(BucketSelectorExtAggregationBuilder condition) {
            this.condition = condition;
        }

        @Override
        public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
            return createXContentBuilder(builder);
        }

        @Override
        public void writeTo(StreamOutput out) throws IOException {
            out.writeString(aggQuery);
            out.writeString(bucketTriggerQuery);
        }

        private XContentBuilder createXContentBuilder(XContentBuilder builder) throws IOException {
            return builder.startObject().field(AGG_QUERY, aggQuery).field(BUCKET_TRIGGER_QUERY, bucketTriggerQuery).endObject();
        }

        @Override
        public String toString() {
            try {
                return BytesReference.bytes(this.toXContent(XContentFactory.jsonBuilder(), ToXContent.EMPTY_PARAMS)).utf8ToString();
            } catch (IOException ex) {
                throw new OpenSearchParseException("failed to convert source to a json string", new Object[0]);
            }
        }
    }
}
