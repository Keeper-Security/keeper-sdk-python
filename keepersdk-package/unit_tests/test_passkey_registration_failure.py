import unittest
from types import SimpleNamespace
from unittest.mock import patch

from keepersdk.authentication import keeper_auth
from keepersdk.proto import APIRequest_pb2


class _Auth:
    def __init__(self):
        self.auth_context = SimpleNamespace(username='user@example.com', passkey_login_available=None)

    def execute_auth_rest(self, endpoint, request, *, response_type=None):
        response = APIRequest_pb2.PasskeyListResponse()
        response.passkeyInfo.add(credentialId=b'account-passkey')
        return response


class ActiveKeyRegistrationFailureTests(unittest.TestCase):
    def test_failed_device_registration_reports_unknown_status(self):
        auth = _Auth()
        with patch.object(keeper_auth, 'register_data_key_for_device', side_effect=RuntimeError('register failed')):
            result = keeper_auth.sync_passkey_login_status(auth)
        self.assertIsNone(result)
        self.assertIsNone(auth.auth_context.passkey_login_available)
