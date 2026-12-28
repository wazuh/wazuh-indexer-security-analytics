## [v5.1.0]

### Added

| Issue | Comment |
|-------|---------|

### Changed

| Issue | Comment |
|-------|---------|
| [#393](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/393) | Match rule values whatever their case, and add the `cased` modifier and the `\|re\|i` flag |
| [#1861](https://github.com/wazuh/wazuh-indexer-plugins/issues/1861) | Retry each case update of `PUT /_plugins/_security_analytics/findings/_update` on a version conflict, so a case saved on a state document is not lost to a concurrent manager write |

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#350](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/350) | Fix Sigma conditions with a `not` inside another `not`, or a `not` over `\|exists: false`, compiling to an unparseable or inverted query |
| [#2244](https://github.com/wazuh/wazuh-indexer/issues/2244) | Fix loading the Standard rules taking minutes on slow storage: honor the refresh policy of the request, skip rules that did not change, and write the field mappings in batches |

## Prior versions
