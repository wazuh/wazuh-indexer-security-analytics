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

import org.opensearch.common.time.DateFormatter;
import org.opensearch.common.time.DateFormatters;
import org.opensearch.securityanalytics.rules.exceptions.CompositeSigmaErrors;
import org.opensearch.securityanalytics.rules.exceptions.SigmaConditionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaDateError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaDetectionError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaIdentifierError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaLevelError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaLogsourceError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaStatusError;
import org.opensearch.securityanalytics.rules.exceptions.SigmaTitleError;

import java.time.DateTimeException;
import java.time.temporal.TemporalAccessor;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;
import org.yaml.snakeyaml.representer.Representer;

public class SigmaRule {

    /** The date formats a rule's {@code date} may use; see {@link #parseDate(Object)}. */
    private static final DateFormatter DATE_FORMATTER =
            DateFormatter.forPattern("strict_date_optional_time||epoch_millis||yyyy/MM/dd");

    private String title;

    private SigmaLogSource logSource;

    private SigmaDetections detection;

    private UUID id;

    private SigmaStatus status;

    private String description;

    private List<String> references;

    private List<SigmaRuleTag> tags;

    private String author;

    private Date date;

    private List<String> fields;

    private List<String> falsePositives;

    private SigmaLevel level;

    private CompositeSigmaErrors errors;

    private SigmaMetadata metadata;

    private SigmaMitre mitre;

    private SigmaCompliance compliance;

    /**
     * Original Sigma rule identifier, preserved when the rule is imported from an upstream Sigma
     * source. Optional and independent from {@link #id}: it identifies the rule in the upstream
     * catalog, while {@code id} identifies it within Wazuh.
     */
    private String sigmaId;

    public SigmaRule(
            String title,
            SigmaLogSource logSource,
            SigmaDetections detection,
            UUID id,
            SigmaStatus status,
            String description,
            List<String> references,
            List<SigmaRuleTag> tags,
            String author,
            Date date,
            List<String> fields,
            List<String> falsePositives,
            SigmaLevel level,
            CompositeSigmaErrors errors) {
        this(
                title,
                logSource,
                detection,
                id,
                status,
                description,
                references,
                tags,
                author,
                date,
                fields,
                falsePositives,
                level,
                errors,
                null,
                null,
                null);
    }

    public SigmaRule(
            String title,
            SigmaLogSource logSource,
            SigmaDetections detection,
            UUID id,
            SigmaStatus status,
            String description,
            List<String> references,
            List<SigmaRuleTag> tags,
            String author,
            Date date,
            List<String> fields,
            List<String> falsePositives,
            SigmaLevel level,
            CompositeSigmaErrors errors,
            SigmaMetadata metadata,
            SigmaMitre mitre,
            SigmaCompliance compliance) {
        this.title = title;
        this.logSource = logSource;
        this.detection = detection;
        this.id = id;
        this.status = status;
        this.description = description;
        this.references = references;
        this.tags = tags;
        this.author = author;
        this.date = date;
        this.fields = fields;
        this.falsePositives = falsePositives;
        this.level = level;

        this.errors = errors;

        this.metadata = metadata;
        this.mitre = mitre;
        this.compliance = compliance;

        if (this.references == null) {
            this.references = new ArrayList<>();
        }
        if (this.tags == null) {
            this.tags = new ArrayList<>();
        }
        if (this.fields == null) {
            this.fields = new ArrayList<>();
        }
        if (this.falsePositives == null) {
            this.falsePositives = new ArrayList<>();
        }
    }

    @SuppressWarnings("unchecked")
    protected static SigmaRule fromDict(Map<String, Object> rule, boolean collectErrors) {
        CompositeSigmaErrors errors = new CompositeSigmaErrors();

        // 1. Parse metadata FIRST to apply the new normalized schema
        SigmaMetadata metadata = null;
        if (rule.containsKey("metadata")) {
            try {
                metadata = SigmaMetadata.fromDict((Map<String, Object>) rule.get("metadata"));
            } catch (Exception ex) {
                errors.addError(new SigmaError("Invalid metadata block: " + ex.getMessage()));
            }
        }

        UUID ruleId;
        if (rule.containsKey("id")) {
            try {
                ruleId = UUID.fromString(rule.get("id").toString());
            } catch (IllegalArgumentException ex) {
                errors.addError(new SigmaIdentifierError("Sigma rule identifier must be an UUID"));
                ruleId = null;
            }
        } else {
            errors.addError(new SigmaIdentifierError("Sigma rule identifier cannot be null"));
            ruleId = null;
        }

        // The optional upstream Sigma identifier. Unlike "id" it is never generated by Wazuh, so an
        // absent value is left null rather than defaulted.
        String sigmaId = rule.get("sigma_id") != null ? rule.get("sigma_id").toString().trim() : null;
        if (sigmaId != null && sigmaId.isEmpty()) {
            sigmaId = null;
        }

        // 2. Extract Title (Metadata takes precedence)
        String title = null;
        if (metadata != null && metadata.getTitle() != null) {
            title = metadata.getTitle();
        } else if (rule.containsKey("title")) {
            title = rule.get("title").toString();
        }

        if (title == null) {
            title = "";
        } else if (!title.matches("^.{1,256}$")) {
            errors.addError(new SigmaTitleError("Sigma rule title can be max 256 characters"));
        }

        SigmaLevel level = null;
        if (rule.get("level") != null) {
            try {
                level = SigmaLevel.valueOf(rule.get("level").toString().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ex) {
                errors.addError(new SigmaLevelError("Value of level not correct"));
            }
        } else {
            errors.addError(new SigmaLevelError("Sigma rule level cannot be null"));
        }

        SigmaStatus status = null;
        if (rule.get("status") != null) {
            try {
                status = SigmaStatus.valueOf(rule.get("status").toString().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ex) {
                errors.addError(new SigmaStatusError("Value of status not correct"));
            }
        } else {
            errors.addError(new SigmaStatusError("Sigma rule status cannot be null"));
        }

        // 3. Extract Date (Metadata takes precedence)
        Date ruleDate = null;
        Object dateObj =
                (metadata != null && metadata.getDate() != null) ? metadata.getDate() : rule.get("date");
        if (dateObj != null) {
            try {
                ruleDate = parseDate(dateObj);
            } catch (IllegalArgumentException | DateTimeException ex) {
                errors.addError(
                        new SigmaDateError(
                                "Rule date "
                                        + dateObj
                                        + " is invalid, must be an ISO 8601 date or date-time, epoch milliseconds or yyyy/mm/dd"));
            }
        }

        SigmaLogSource logSource = null;
        if (rule.containsKey("logsource")) {
            try {
                logSource = SigmaLogSource.fromDict((Map<String, Object>) rule.get("logsource"));
            } catch (SigmaLogsourceError ex) {
                errors.addError(new SigmaLogsourceError("Sigma rule must have a log source"));
            }
        } else {
            errors.addError(new SigmaLogsourceError("Sigma rule must have a log source"));
        }

        SigmaDetections detections = null;
        Object detectionObj = rule.get("detection");
        if (detectionObj instanceof Map) {
            try {
                detections = SigmaDetections.fromDict((Map<String, Object>) detectionObj);
            } catch (SigmaConditionError ex) {
                // Reported as it is: it names what is wrong with the condition, which a "must have
                // a detection" error would hide.
                errors.addError(ex);
            } catch (SigmaError ex) {
                // The reason is kept: on its own the message cannot tell a missing detection from
                // one that is present but refused, such as a regular expression over the size limits.
                errors.addError(
                        new SigmaDetectionError(
                                "Sigma rule must have a detection definitions: " + ex.getMessage()));
            }
        } else if (detectionObj != null) {
            errors.addError(new SigmaDetectionError("Sigma rule detection must be an object"));
        } else {
            errors.addError(new SigmaDetectionError("Sigma rule must have a detection definitions"));
        }

        List<String> ruleTagsStr = SigmaRule.readStringList("tags", rule.get("tags"), errors);
        List<SigmaRuleTag> ruleTags = new ArrayList<>();
        if (ruleTagsStr != null) {
            List<String> tagProblems = new ArrayList<>();
            for (String ruleTag : ruleTagsStr) {
                try {
                    ruleTags.add(SigmaRuleTag.fromStr(ruleTag));
                } catch (SigmaError ex) {
                    tagProblems.add(ex.getMessage());
                }
            }
            // One error for all the tags: the response keys each error by its class, so a second
            // SigmaError would repeat the key.
            if (!tagProblems.isEmpty()) {
                errors.addError(new SigmaError(String.join("; ", tagProblems)));
            }
        }

        List<String> references =
                SigmaRule.readStringList(
                        "references",
                        (metadata != null
                                        && metadata.getReferences() != null
                                        && !metadata.getReferences().isEmpty())
                                ? metadata.getReferences()
                                : rule.get("references"),
                        errors);
        List<String> falsePositives =
                SigmaRule.readStringList("falsepositives", rule.get("falsepositives"), errors);
        references = SigmaRule.withoutNullItems(references);
        falsePositives = SigmaRule.withoutNullItems(falsePositives);
        List<String> fields = null;
        Object fieldsObj = rule.get("fields");
        if (fieldsObj instanceof List) {
            fields = (List<String>) fieldsObj;
        } else if (fieldsObj != null) {
            errors.addError(new SigmaError("Sigma rule fields must be a list"));
        }

        SigmaMitre mitre = null;
        if (rule.containsKey("mitre")) {
            Object mitreObj = rule.get("mitre");
            if (mitreObj == null || mitreObj instanceof Map) {
                try {
                    mitre = SigmaMitre.fromDict((Map<String, Object>) mitreObj);
                } catch (SigmaError ex) {
                    errors.addError(ex);
                }
            } else {
                errors.addError(
                        new SigmaError(
                                "Mitre block must be an object containing 'tactic', 'technique' and/or"
                                        + " 'subtechnique'"));
            }
        }

        SigmaCompliance compliance = null;
        if (rule.containsKey("compliance")) {
            Object compObj = rule.get("compliance");
            if (compObj instanceof Map) {
                try {
                    compliance = SigmaCompliance.fromMap((Map<String, Object>) compObj);
                } catch (SigmaError ex) {
                    errors.addError(ex);
                }
            } else {
                errors.addError(
                        new SigmaError("Compliance block must be an object containing framework lists"));
            }
        }

        if (detectionObj instanceof Map) {
            try {
                WCSFieldValidator.validateDetectionFields((Map<String, Object>) detectionObj);
            } catch (SigmaError ex) {
                errors.addError(ex);
            }
        }

        if (!collectErrors && !errors.getErrors().isEmpty()) {
            throw errors;
        }

        // 4. Extract remaining shared fields (Metadata takes precedence)
        String description =
                (metadata != null && metadata.getDescription() != null)
                        ? metadata.getDescription()
                        : (rule.get("description") != null ? rule.get("description").toString() : null);
        String author =
                (metadata != null && metadata.getAuthor() != null)
                        ? metadata.getAuthor()
                        : (rule.get("author") != null ? rule.get("author").toString() : null);

        SigmaRule parsed =
                new SigmaRule(
                        title,
                        logSource,
                        detections,
                        ruleId,
                        status,
                        description,
                        references,
                        ruleTags,
                        author,
                        ruleDate,
                        fields,
                        falsePositives,
                        level,
                        errors,
                        metadata,
                        mitre,
                        compliance);
        parsed.setSigmaId(sigmaId);
        return parsed;
    }

    /**
     * Reads an optional field of the rule that holds a list of strings. A {@code null} value reads as
     * absent, and so does a value that is not a list of strings, which is also recorded in {@code
     * errors}. {@code null} items are kept: {@link #withoutNullItems(List)} drops them from the lists
     * that the rule document stores.
     *
     * @param field the name of the field, for the error message
     * @param value the raw value of the field
     * @param errors the errors of the rule
     * @return the list, or {@code null} when the value is absent or of the wrong type
     */
    @SuppressWarnings("unchecked")
    private static List<String> readStringList(
            String field, Object value, CompositeSigmaErrors errors) {
        if (value == null) {
            return null;
        }
        if (value instanceof List
                && ((List<Object>) value)
                        .stream().allMatch(item -> item == null || item instanceof String)) {
            return (List<String>) value;
        }
        errors.addError(new SigmaError("Sigma rule " + field + " must be a list of strings"));
        return null;
    }

    /**
     * Copies a list of the rule without its {@code null} items. The rule document stores each item of
     * the references and the false positives as a value, and a {@code null} value cannot be read back
     * from the stored document.
     *
     * @param list the list read from the rule, left unchanged
     * @return a new list without {@code null} items, or {@code null} when {@code list} is {@code
     *     null}
     */
    private static List<String> withoutNullItems(List<String> list) {
        if (list == null) {
            return null;
        }
        List<String> items = new ArrayList<>(list);
        items.removeIf(item -> item == null);
        return items;
    }

    /**
     * Parses the {@code date} of a rule. Accepts what the {@code
     * strict_date_optional_time||epoch_millis} mapping of the content indices accepts (an ISO 8601
     * date or date-time, or epoch milliseconds) plus the {@code yyyy/MM/dd} form of the Sigma
     * specification. A value the YAML loader already resolved to a {@link Date} is used as is.
     *
     * @param dateObj the raw value of the {@code date} field, never {@code null}
     * @return the parsed date
     * @throws IllegalArgumentException if the value does not match any accepted format
     * @throws DateTimeException if the parsed value cannot be converted to an instant
     */
    static Date parseDate(Object dateObj) {
        if (dateObj instanceof Date) {
            return (Date) dateObj;
        }
        TemporalAccessor accessor = DATE_FORMATTER.parse(dateObj.toString().trim());
        return Date.from(DateFormatters.from(accessor).toInstant());
    }

    public static SigmaRule fromYaml(String rule, boolean collectErrors) {
        LoaderOptions loaderOptions = new LoaderOptions();
        loaderOptions.setNestingDepthLimit(10);

        Yaml yaml =
                new Yaml(
                        new SafeConstructor(new LoaderOptions()),
                        new Representer(new DumperOptions()),
                        new DumperOptions(),
                        loaderOptions);
        Map<String, Object> ruleMap = yaml.load(rule);
        return fromDict(ruleMap, collectErrors);
    }

    public String getTitle() {
        return title;
    }

    public SigmaLogSource getLogSource() {
        return logSource;
    }

    public SigmaDetections getDetection() {
        return detection;
    }

    public UUID getId() {
        return id;
    }

    /**
     * Returns the original Sigma rule identifier, or {@code null} when the rule does not declare one.
     * This is the {@code sigma_id} field of the rule body, not the Wazuh {@code id}.
     */
    public String getSigmaId() {
        return sigmaId;
    }

    public void setSigmaId(String sigmaId) {
        this.sigmaId = sigmaId;
    }

    public SigmaStatus getStatus() {
        return status;
    }

    public String getDescription() {
        return description;
    }

    public List<String> getReferences() {
        return references;
    }

    public List<SigmaRuleTag> getTags() {
        return tags;
    }

    public String getAuthor() {
        return author;
    }

    public Date getDate() {
        return date;
    }

    public List<String> getFields() {
        return fields;
    }

    public List<String> getFalsePositives() {
        return falsePositives;
    }

    public SigmaLevel getLevel() {
        return level;
    }

    public CompositeSigmaErrors getErrors() {
        return errors;
    }

    public SigmaMetadata getMetadata() {
        return metadata;
    }

    public SigmaMitre getMitre() {
        return mitre;
    }

    public SigmaCompliance getCompliance() {
        return compliance;
    }
}
