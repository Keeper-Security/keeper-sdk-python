from unittest.mock import MagicMock

import pytest

from keepersdk import errors
from keepersdk.enterprise import compliance


def _generator():
    gen = compliance.ComplianceReportGenerator.__new__(compliance.ComplianceReportGenerator)
    gen._auth = MagicMock()
    gen._progress_callback = None
    gen._compliance_storage = None
    gen._vault_storage = None
    gen._config = compliance.ComplianceReportConfig(shared=True)
    gen._records = {'r': MagicMock(record_uid_bytes=b'x' * 16)}
    gen._enterprise_data = MagicMock()
    gen._enterprise_data.users.get_all_entities.return_value = []
    gen._is_compliance_cache_fresh = lambda: False
    return gen


def test_full_fetch_access_denied_is_raised_not_swallowed():
    gen = _generator()
    gen._auth.execute_auth_rest.side_effect = errors.KeeperApiError(
        'access_denied', 'no run compliance reports privilege for node 1')
    with pytest.raises(errors.AccessDeniedError, match='required privilege'):
        gen._fetch_full_compliance_data()


def test_access_denied_detected_from_message_text():
    assert compliance._is_access_denied(Exception('x access_denied y'))
    assert not compliance._is_access_denied(Exception('timeout'))
