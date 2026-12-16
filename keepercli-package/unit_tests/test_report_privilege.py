"""CLI privilege wrappers: errors and the independence of the compliance privilege."""
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from keepercli.commands import base

USER = 'admin@example.com'


def _context(enterprise=True):
    return SimpleNamespace(auth=SimpleNamespace(auth_context=SimpleNamespace(username=USER)),
                           enterprise_data=object() if enterprise else None)


def _grants(*granted):
    return lambda data, username, privilege: privilege in granted


def test_non_admin_is_told_to_use_an_admin_account():
    with pytest.raises(base.CommandError, match='enterprise admin'):
        base.require_report_privilege(_context(enterprise=False))


def test_report_privilege_holder_may_run_reports():
    privilege = base.enterprise_types.RolePrivilege.RunSecurityReports
    with patch.object(base.role_privilege_check, 'has_role_privilege', _grants(privilege)):
        base.require_report_privilege(_context())


def test_missing_report_privilege_names_it():
    with patch.object(base.role_privilege_check, 'has_role_privilege', _grants()):
        with pytest.raises(base.CommandError, match='RUN_REPORTS'):
            base.require_report_privilege(_context())


def test_compliance_only_user_may_run_compliance_but_not_reports():
    compliance = base.enterprise_types.RolePrivilege.RunComplianceReports
    with patch.object(base.role_privilege_check, 'has_role_privilege', _grants(compliance)):
        base.require_compliance_report_privilege(_context())
        with pytest.raises(base.CommandError, match='RUN_REPORTS'):
            base.require_report_privilege(_context())


def test_reports_privilege_alone_is_not_enough_for_compliance():
    reports = base.enterprise_types.RolePrivilege.RunSecurityReports
    with patch.object(base.role_privilege_check, 'has_role_privilege', _grants(reports)):
        with pytest.raises(base.CommandError, match='RUN_COMPLIANCE_REPORTS'):
            base.require_compliance_report_privilege(_context())
