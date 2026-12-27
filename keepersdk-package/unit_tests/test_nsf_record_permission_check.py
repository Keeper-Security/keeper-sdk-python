from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from keepersdk import utils
from keepersdk.vault import nsf_common

ACCOUNT_UID = b'a' * 16
ACCOUNT_B64 = utils.base64_url_encode(ACCOUNT_UID)


def _vault(rows):
    vault = MagicMock()
    vault.keeper_auth.auth_context.account_uid = ACCOUNT_UID
    vault.keeper_auth.auth_context.username = 'shared@example.com'
    vault.nsf_data.storage.record_accesses.get_links_by_subject.return_value = rows
    return vault


def _row(uid=ACCOUNT_B64, **kw):
    base = dict(access_type_uid=uid, owner=False, inherited=True, denied_access=False,
                can_update_access=False, can_change_ownership=False, can_delete=False,
                can_edit=False, can_view=False, can_view_title=False, can_list_access=False)
    base.update(kw)
    return SimpleNamespace(**base)


def test_cached_can_view_is_honoured():
    vault = _vault([_row(can_view=True, can_edit=True)])
    nsf_common.require_nsf_record_permission(vault, 'r', 'can_view', 'no view')
    nsf_common.require_nsf_record_permission(vault, 'r', 'can_edit', 'no edit')


def test_missing_permission_is_denied():
    vault = _vault([_row(can_view=True)])
    with pytest.raises(ValueError, match='no edit'):
        nsf_common.require_nsf_record_permission(vault, 'r', 'can_edit', 'no edit')


def test_denied_row_blocks_access():
    vault = _vault([_row(can_view=True, denied_access=True)])
    with pytest.raises(ValueError, match='no view'):
        nsf_common.require_nsf_record_permission(vault, 'r', 'can_view', 'no view')


def test_user_absent_from_cache_falls_back_to_server():
    vault = _vault([_row(uid='someone-else', owner=True)])
    server = {'record_accesses': [{'access_type_uid': ACCOUNT_B64, 'can_view': True, 'can_edit': True}]}
    with patch('keepersdk.vault.nsf_management.get_nsf_record_accesses', return_value=server):
        nsf_common.require_nsf_record_permission(vault, 'r', 'can_view', 'no view')


def test_user_absent_everywhere_is_denied():
    vault = _vault([_row(uid='someone-else', owner=True)])
    with patch('keepersdk.vault.nsf_management.get_nsf_record_accesses',
               return_value={'record_accesses': []}):
        with pytest.raises(ValueError, match='no view'):
            nsf_common.require_nsf_record_permission(vault, 'r', 'can_view', 'no view')
