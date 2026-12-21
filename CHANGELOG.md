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
| [#457](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/457) | Fix decimal and 64-bit integer values in a rule detection, such as `gte: 7.5`, being dropped, so that the rule matched more events or was refused as an empty detection, and a value that cannot be read being dropped instead of refused with a 400 that names its detection item |
| [#440](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/440) | Fix rules whose `wide` modifier is not followed by `base64` or `base64offset`, or whose `wide` value holds a character it cannot encode, such as `é`, being accepted, although they can never match, instead of refused with a 400, `base64` and `base64offset` encoding a space as `_ws_`, and wrong modifier chains, such as `cidr` without a field name, answering 500 instead of 400 |
| [#431](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/431) | Fix a rule whose `1 of`, `any of` or `all of` selector matches no detection being stored with an empty or unparseable query instead of answering 400, and operator words inside detection names and selector patterns, such as `sel-NOT-admin` or `1 of OR*`, being lowercased |
| [#438](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/438) | Fix rules that apply `lt`, `lte`, `gt` or `gte` to a non-numeric field, such as `event.code`, being accepted and compared as text instead of refused with a 400 |
| [#437](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/437) | Fix the alerts acknowledgement answering 500 for alert ids the detector does not have and leaving them out of `missing` |
| [#430](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/430) | Fix the alerts and findings search answering 500 instead of 400 for a negative `size` or `startIndex`, or an invalid `sortOrder` |
| [#434](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/434) | Fix the case management update answering 500 instead of 400 when a finding's `_id` or `_index` is not a string |
| [#433](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/433) | Fix the correlated findings lookup answering 500 instead of 404 for a finding that does not exist |

## Prior versions
