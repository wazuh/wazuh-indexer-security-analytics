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
| [#439](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/439) | Fix rule create and update answering 500 instead of 400 for a tag without a dot or a rule field that is null or of the wrong type |
| [#430](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/430) | Fix the alerts and findings search answering 500 instead of 400 for a negative `size` or `startIndex`, or an invalid `sortOrder` |
| [#434](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/434) | Fix the case management update answering 500 instead of 400 when a finding's `_id` or `_index` is not a string |
| [#433](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/433) | Fix the correlated findings lookup answering 500 instead of 404 for a finding that does not exist |

## Prior versions
