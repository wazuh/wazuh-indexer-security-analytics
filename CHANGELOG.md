## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Allow user detectors to combine Standard rules in `pre_packaged_rules` with Custom rules in `custom_rules`, and record the integration and space of each rule on the detector |

### Changed

| Issue | Comment |
|-------|---------|
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Count the Custom and Standard rules of a user detector together against `plugins.security_analytics.max_rules_per_detector` |
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Accept updates of a user detector that a rule change left without enabled rules, so it can be stopped and its disabled rules can be deleted. Creating a detector still needs an enabled rule |
| [#393](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/393) | Match rule values whatever their case, and add the `cased` modifier and the `\|re\|i` flag |
| [#1861](https://github.com/wazuh/wazuh-indexer-plugins/issues/1861) | Retry each case update of `PUT /_plugins/_security_analytics/findings/_update` on a version conflict, so a case saved on a state document is not lost to a concurrent manager write |

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#350](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/350) | Fix Sigma conditions with a `not` inside another `not`, or a `not` over `\|exists: false`, compiling to an unparseable or inverted query |

## Prior versions
