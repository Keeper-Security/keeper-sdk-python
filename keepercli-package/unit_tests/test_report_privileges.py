from unittest.mock import MagicMock, patch

import pytest

from keepercli.commands import base
from keepersdk.enterprise import enterprise_types

RUN_REPORTS = enterprise_types.RolePrivilege.RunSecurityReports
RUN_COMPLIANCE = enterprise_types.RolePrivilege.RunComplianceReports


def _context(granted):
    context = MagicMock()
    context.auth.auth_context.username = 'u@example.com'
    return context, patch.object(base.role_privilege_check, 'has_role_privilege',
                                 side_effect=lambda data, user, priv: priv in granted)


def test_compliance_reports_need_both_privileges():
    for granted in ([], [RUN_REPORTS], [RUN_COMPLIANCE]):
        context, patcher = _context(granted)
        with patcher, pytest.raises(base.CommandError):
            base.require_compliance_report_privilege(context)


def test_missing_message_names_the_missing_privilege():
    context, patcher = _context([RUN_COMPLIANCE])
    with patcher, pytest.raises(base.CommandError, match='RUN_REPORTS'):
        base.require_compliance_report_privilege(context)
    context, patcher = _context([RUN_REPORTS])
    with patcher, pytest.raises(base.CommandError, match='RUN_COMPLIANCE_REPORTS'):
        base.require_compliance_report_privilege(context)


def test_both_privileges_allow_compliance_reports():
    context, patcher = _context([RUN_REPORTS, RUN_COMPLIANCE])
    with patcher:
        base.require_compliance_report_privilege(context)


def test_report_privilege_needs_only_run_reports():
    context, patcher = _context([RUN_REPORTS])
    with patcher:
        base.require_report_privilege(context)


def test_compliance_command_needs_only_run_compliance_reports():
    context, patcher = _context([RUN_COMPLIANCE])
    with patcher:
        base.require_compliance_only_privilege(context)
    context, patcher = _context([RUN_REPORTS])
    with patcher, pytest.raises(base.CommandError, match='RUN_COMPLIANCE_REPORTS'):
        base.require_compliance_only_privilege(context)
