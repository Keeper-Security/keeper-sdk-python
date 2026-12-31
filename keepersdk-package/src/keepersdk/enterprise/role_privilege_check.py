"""Effective role privileges of an enterprise user (direct or inherited through teams)."""

from typing import Dict, Optional, Set

from . import enterprise_types


# RolePrivileges attribute that carries each supported privilege.
_PRIVILEGE_ATTRIBUTES: Dict[enterprise_types.RolePrivilege, str] = {
    enterprise_types.RolePrivilege.RunSecurityReports: 'run_reports',
    enterprise_types.RolePrivilege.RunComplianceReports: 'run_compliance_report',
}


def _find_enterprise_user_id(enterprise_data: enterprise_types.IEnterpriseData,
                             username: str) -> Optional[int]:
    # Users are keyed by id only, so finding one by name needs a single pass.
    wanted = username.casefold()
    for user in enterprise_data.users.get_all_entities():
        if (user.username or '').casefold() == wanted:
            return user.enterprise_user_id
    return None


def _assigned_role_ids(enterprise_data: enterprise_types.IEnterpriseData, user_id: int) -> Set[int]:
    role_ids = {link.role_id for link in enterprise_data.role_users.get_links_by_object(user_id)}
    for team_link in enterprise_data.team_users.get_links_by_object(user_id):
        role_ids.update(link.role_id for link in enterprise_data.role_teams.get_links_by_object(team_link.team_uid))
    return role_ids


def has_role_privilege(enterprise_data: enterprise_types.IEnterpriseData,
                       username: str,
                       privilege: enterprise_types.RolePrivilege) -> bool:
    """Return whether ``username`` holds ``privilege`` through an assigned role.

    A role is assigned directly or inherited from a team. The privilege only
    counts when it is enabled on a node that the role manages.

    Raises ``ValueError`` for a privilege this check does not support, so an
    unsupported value is never reported as "not granted".
    """
    attribute = _PRIVILEGE_ATTRIBUTES.get(privilege)
    if attribute is None:
        raise ValueError(f'Unsupported role privilege: {privilege}')
    if not username:
        return False

    user_id = _find_enterprise_user_id(enterprise_data, username)
    if user_id is None:
        return False

    for role_id in _assigned_role_ids(enterprise_data, user_id):
        managed_node_ids = {link.managed_node_id
                            for link in enterprise_data.managed_nodes.get_links_by_subject(role_id)}
        for role_privilege in enterprise_data.role_privileges.get_links_by_subject(role_id):
            if role_privilege.managed_node_id in managed_node_ids and getattr(role_privilege, attribute):
                return True
    return False
