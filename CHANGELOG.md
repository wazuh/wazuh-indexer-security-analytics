## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#396](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/396) | Add the detector, the monitor, the finding ID and the detection time to the enriched findings |

### Changed

| Issue | Comment |
|-------|---------|
| [#393](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/393) | Match rule values whatever their case, and add the `cased` modifier and the `\|re\|i` flag |
| [#1861](https://github.com/wazuh/wazuh-indexer-plugins/issues/1861) | Retry each case update of `PUT /_plugins/_security_analytics/findings/_update` on a version conflict, so a case saved on a state document is not lost to a concurrent manager write |
| [#396](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/396) | Identify a custom rule by its Content Manager ID in the monitors, the findings, the rule search and the rule validation, instead of the internal ID of its copy in each space. The custom detectors are updated when the indexer starts |

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#350](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/350) | Fix Sigma conditions with a `not` inside another `not`, or a `not` over `\|exists: false`, compiling to an unparseable or inverted query |
| [#396](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/396) | Fix the findings keeping the previous metadata of a rule, such as its level, after the rule changed |

## Prior versions
