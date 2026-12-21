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
package com.wazuh.securityanalytics.action;

import org.opensearch.action.ActionType;

/**
 * Action that reads the compiled queries Security Analytics stores for a rule, by its Content
 * Manager id and space. Read-only.
 *
 * @see WGetRuleRequest
 * @see WGetRuleResponse
 */
public class WGetRuleAction extends ActionType<WGetRuleResponse> {

    public static final WGetRuleAction INSTANCE = new WGetRuleAction();
    public static final String NAME = "cluster:admin/wazuh/securityanalytics/rule/get";

    public WGetRuleAction() {
        super(NAME, WGetRuleResponse::new);
    }
}
