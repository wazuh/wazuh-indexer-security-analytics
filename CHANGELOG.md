## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|
| [#1777](https://github.com/wazuh/wazuh-indexer-plugins/issues/1777) | Add the actions that validate a rule without storing it and that rebuild once the detectors of several rules, used by the Content Manager Sigma filters |
| [#1780](https://github.com/wazuh/wazuh-indexer-plugins/issues/1780) | Add the action that reads the compiled queries stored for a rule by its Content Manager id and space, used by the Content Manager effective rule view |

### Changed

| Issue | Comment |
|-------|---------|
| [#1777](https://github.com/wazuh/wazuh-indexer-plugins/issues/1777) | `1 of them`, `all of them` and the other Sigma selectors skip the selections whose name starts with an underscore unless their pattern starts with one, as the Sigma specification prescribes |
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
