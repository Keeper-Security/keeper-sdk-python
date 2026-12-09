from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from keepersdk.authentication import keeper_auth
from keepersdk.proto import APIRequest_pb2


class FakeAuth:
    def __init__(self, response=None, error=None):
        self.auth_context = SimpleNamespace(
            username='user@example.com',
            passkey_login_available=True,
        )
        self.response = response
        self.error = error
        self.calls = []

    def execute_auth_rest(self, endpoint, request, *, response_type=None):
        self.calls.append((endpoint, request, response_type))
        if self.error:
            raise self.error
        return self.response


def test_active_passkeys_register_device_data_key_and_enable_next_login():
    response = APIRequest_pb2.PasskeyListResponse()
    response.passkeyInfo.add(credentialId=b'account-passkey')
    auth = FakeAuth(response)

    with patch.object(keeper_auth, 'register_data_key_for_device', return_value=True) as register:
        result = keeper_auth.sync_passkey_login_status(auth)

    assert result is True
    assert auth.auth_context.passkey_login_available is True
    assert auth.calls[0][0] == 'authentication/passkey/get_available_keys'
    assert isinstance(auth.calls[0][1], APIRequest_pb2.PasskeyListRequest)
    register.assert_called_once_with(auth)


def test_existing_device_data_key_is_idempotent_success():
    response = APIRequest_pb2.PasskeyListResponse()
    response.passkeyInfo.add(credentialId=b'account-passkey')
    auth = FakeAuth(response)

    with patch.object(keeper_auth, 'register_data_key_for_device', return_value=False):
        assert keeper_auth.sync_passkey_login_status(auth) is True
    assert auth.auth_context.passkey_login_available is True


def test_no_active_passkeys_clear_availability_without_registering_key():
    auth = FakeAuth(APIRequest_pb2.PasskeyListResponse())
    with patch.object(keeper_auth, 'register_data_key_for_device') as register:
        assert keeper_auth.sync_passkey_login_status(auth) is False
    assert auth.auth_context.passkey_login_available is False
    register.assert_not_called()


def test_transient_failure_leaves_availability_unknown_for_retry():
    auth = FakeAuth(error=RuntimeError('temporary server failure'))
    assert keeper_auth.sync_passkey_login_status(auth) is None
    assert auth.auth_context.passkey_login_available is None


def test_post_login_runs_activation_for_unrestricted_sessions_only():
    auth = keeper_auth.KeeperAuth(MagicMock(), keeper_auth.AuthContext())
    summary = MagicMock()
    summary.license.enterpriseId = 0
    summary.clientKey = b''
    summary.keysInfo.encryptedPrivateKey = b''
    summary.keysInfo.encryptedEccPrivateKey = b''
    summary.keysInfo.eccPublicKey = b''
    summary.isEnterpriseAdmin = False
    auth.auth_context.session_token_restriction = keeper_auth.SessionTokenRestriction.Unrestricted

    with patch.object(keeper_auth, 'load_account_summary', return_value=summary), \
            patch.object(keeper_auth, 'MessageToDict', return_value={}), \
            patch.object(keeper_auth, 'sync_passkey_login_status') as sync:
        auth.post_login()
    sync.assert_called_once_with(auth)

    auth.auth_context.session_token_restriction = keeper_auth.SessionTokenRestriction.AccountExpired
    with patch.object(keeper_auth, 'load_account_summary', return_value=summary), \
            patch.object(keeper_auth, 'MessageToDict', return_value={}), \
            patch.object(keeper_auth, 'sync_passkey_login_status') as sync:
        auth.post_login()
    sync.assert_not_called()
