## [v5.0.4]

### Added

| Issue | Comment |
|-------|---------|

### Changed

| Issue | Comment |
|-------|---------|

### Removed

| Issue | Comment |
|-------|---------|

### Fixed

| Issue | Comment |
|-------|---------|
| [#455](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/455) | Fix a custom rule being accepted when its `\|re` pattern converts to a regexp too long for the detector's query index |
| [#411](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/411) | Fix Sigma `\|re` patterns with a `-` at the end of a character class, such as `[ab-]`, being accepted and never matching |
| [#448](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/448) | Fix Sigma `\|re` patterns with a backslash escape (`\.`, `\d`) or a `/` being accepted and never matching |
| [#439](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/439) | Fix rule create and update answering 500 instead of 400 for a tag without a dot or a rule field that is null or of the wrong type |
| [#457](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/457) | Fix decimal and 64-bit integer values in a rule detection, such as `gte: 7.5`, being dropped, so that the rule matched more events or was refused as an empty detection, and a value that cannot be read being dropped instead of refused with a 400 that names its detection item |
| [#440](https://github.com/wazuh/wazuh-indexer-security-analytics/issues/440) | Fix rules whose `wide` modifier is not followed by `base64` or `base64offset`, or whose `wide` value holds a character it cannot encode, such as `é`, being accepted, although they can never match, instead of refused with a 400, `base64` and `base64offset` encoding a space as `_ws_`, and wrong modifier chains, such as `cidr` without a field name, answering 500 instead of 400 |

## Prior versions
- [v5.0.0](https://github.com/wazuh/wazuh-indexer-security-analytics/blob/v5.0.0/CHANGELOG.md)
