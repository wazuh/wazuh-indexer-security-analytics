## [v5.0.1]

### Added

| Issue | Comment |
|-------|---------|

### Changed

| Issue | Comment |
|-------|---------|
| [#2215](https://github.com/wazuh/wazuh-indexer/issues/2215) | Turn the events write block off by default (`plugins.security_analytics.correlation.events_backpressure.enabled`) |

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#455](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/455) | Fix a custom rule being accepted when its `\|re` pattern converts to a regexp too long for the detector's query index |
| [#434](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/434) | Fix the case management update answering 500 instead of 400 when a finding's `_id` or `_index` is not a string |
| [#433](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/433) | Fix the correlated findings lookup answering 500 instead of 404 for a finding that does not exist |

## Prior versions
