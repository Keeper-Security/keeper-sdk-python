from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from keepersdk.vault import nsf_common


def _vault(forbid_rsa, rsa, ec):
    vault = MagicMock()
    vault.keeper_auth.auth_context.forbid_rsa = forbid_rsa
    vault.keeper_auth.get_user_keys.return_value = SimpleNamespace(rsa=rsa, ec=ec)
    return vault


def _load(vault):
    with patch.object(nsf_common.crypto, 'load_rsa_public_key', return_value='RSA'), \
            patch.object(nsf_common.crypto, 'load_ec_public_key', return_value='EC'):
        return nsf_common.load_user_public_key(vault, 'u@example.com')


def test_rsa_preferred_when_allowed():
    assert _load(_vault(False, b'r', b'e')) == ('RSA', False)


def test_ecc_used_when_rsa_forbidden_and_user_has_both():
    assert _load(_vault(True, b'r', b'e')) == ('EC', True)


def test_ecc_only_user():
    assert _load(_vault(False, None, b'e')) == ('EC', True)
    assert _load(_vault(True, None, b'e')) == ('EC', True)


def test_rsa_only_user_is_rejected_when_rsa_forbidden():
    with pytest.raises(ValueError, match='RSA'):
        _load(_vault(True, b'r', None))
