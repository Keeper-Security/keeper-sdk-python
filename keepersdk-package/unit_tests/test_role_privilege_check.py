import unittest
from unittest.mock import MagicMock

from keepersdk.enterprise import enterprise_types, role_privilege_check

RUN_REPORTS = enterprise_types.RolePrivilege.RunSecurityReports
RUN_COMPLIANCE = enterprise_types.RolePrivilege.RunComplianceReports


def _enterprise(users=(), role_users=(), team_users=(), role_teams=(), managed_nodes=(), role_privileges=()):
    data = MagicMock()
    data.users.get_all_entities.return_value = list(users)
    data.role_users.get_links_by_object.side_effect = \
        lambda uid: [x for x in role_users if x.enterprise_user_id == uid]
    data.team_users.get_links_by_object.side_effect = \
        lambda uid: [x for x in team_users if x.enterprise_user_id == uid]
    data.role_teams.get_links_by_object.side_effect = \
        lambda team_uid: [x for x in role_teams if x.team_uid == team_uid]
    data.managed_nodes.get_links_by_subject.side_effect = \
        lambda rid: [x for x in managed_nodes if x.role_id == rid]
    data.role_privileges.get_links_by_subject.side_effect = \
        lambda rid: [x for x in role_privileges if x.role_id == rid]
    return data


def _user(uid=1, username='Admin@Example.com'):
    return enterprise_types.User(enterprise_user_id=uid, username=username, node_id=1, status='active')


def _privileges(role_id=10, node_id=100, **flags):
    return enterprise_types.RolePrivileges(role_id=role_id, managed_node_id=node_id, **flags)


def _node(role_id=10, node_id=100):
    return enterprise_types.ManagedNode(role_id=role_id, managed_node_id=node_id)


class HasRolePrivilegeTests(unittest.TestCase):
    def test_direct_role_with_privilege_on_managed_node(self):
        data = _enterprise(users=[_user()], role_users=[enterprise_types.RoleUser(role_id=10, enterprise_user_id=1)],
                           managed_nodes=[_node()], role_privileges=[_privileges(run_reports=True)])
        self.assertTrue(role_privilege_check.has_role_privilege(data, 'admin@example.com', RUN_REPORTS))

    def test_privilege_inherited_through_team_uses_the_team_index(self):
        data = _enterprise(users=[_user()],
                           team_users=[enterprise_types.TeamUser(team_uid='T1', enterprise_user_id=1)],
                           role_teams=[enterprise_types.RoleTeam(role_id=10, team_uid='T1'),
                                       enterprise_types.RoleTeam(role_id=99, team_uid='OTHER')],
                           managed_nodes=[_node()], role_privileges=[_privileges(run_compliance_report=True)])
        self.assertTrue(role_privilege_check.has_role_privilege(data, 'admin@example.com', RUN_COMPLIANCE))
        data.role_teams.get_all_links.assert_not_called()

    def test_privilege_not_on_a_managed_node_does_not_count(self):
        data = _enterprise(users=[_user()], role_users=[enterprise_types.RoleUser(role_id=10, enterprise_user_id=1)],
                           managed_nodes=[_node(node_id=100)], role_privileges=[_privileges(node_id=200, run_reports=True)])
        self.assertFalse(role_privilege_check.has_role_privilege(data, 'admin@example.com', RUN_REPORTS))

    def test_each_privilege_is_checked_independently(self):
        data = _enterprise(users=[_user()], role_users=[enterprise_types.RoleUser(role_id=10, enterprise_user_id=1)],
                           managed_nodes=[_node()], role_privileges=[_privileges(run_compliance_report=True)])
        self.assertTrue(role_privilege_check.has_role_privilege(data, 'admin@example.com', RUN_COMPLIANCE))
        self.assertFalse(role_privilege_check.has_role_privilege(data, 'admin@example.com', RUN_REPORTS))

    def test_unknown_or_empty_user_has_no_privilege(self):
        data = _enterprise(users=[_user()])
        self.assertFalse(role_privilege_check.has_role_privilege(data, 'someone@else.com', RUN_REPORTS))
        self.assertFalse(role_privilege_check.has_role_privilege(data, '', RUN_REPORTS))

    def test_unsupported_privilege_raises_instead_of_denying_silently(self):
        with self.assertRaises(ValueError):
            role_privilege_check.has_role_privilege(_enterprise(users=[_user()]), 'admin@example.com',
                                                    enterprise_types.RolePrivilege.ManageUsers)
