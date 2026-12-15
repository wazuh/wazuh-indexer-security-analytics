## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Allow user detectors to combine Standard rules in `pre_packaged_rules` with Custom rules in `custom_rules`, and record the integration and space of each rule on the detector |

### Changed

| Issue | Comment |
|-------|---------|
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Count the Custom and Standard rules of a user detector together against `plugins.security_analytics.max_rules_per_detector` |
| [#351](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/351) | Let a detector whose rules are all disabled be stopped. Starting it still needs an enabled rule |

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#350](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/350) | Fix Sigma conditions with a `not` inside another `not`, or a `not` over `\|exists: false`, compiling to an unparseable or inverted query |

## Prior versions
