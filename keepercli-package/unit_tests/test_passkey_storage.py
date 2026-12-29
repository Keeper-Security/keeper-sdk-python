import plistlib
import threading
from unittest.mock import patch

import pytest

from keepercli.biometric.platforms.macos.handler import MacOSStorageHandler
from keepercli.biometric.platforms import security_key


@pytest.fixture
def storage(tmp_path):
    with patch.object(MacOSStorageHandler, '_get_prefs_path', return_value=str(tmp_path / 'p.plist')):
        yield MacOSStorageHandler()


def test_cached_flag_is_not_a_local_credential(storage):
    assert storage.store_biometric_flag('u')
    assert storage.get_passkey_login_flag('u') is True
    assert storage.get_biometric_flag('u') is False  # no local credential ID


def test_credential_id_counts_for_both(storage):
    storage.store_credential_id('u', 'cred')
    assert storage.get_biometric_flag('u') and storage.get_passkey_login_flag('u')
    storage.store_biometric_flag('u')  # must not clobber the credential ID
    assert storage.get_credential_id('u') == 'cred'


def test_corrupt_plist_is_not_overwritten(storage):
    with open(storage.prefs_path, 'wb') as f:
        f.write(b'not a plist')
    assert storage.store_biometric_flag('u') is False
    with open(storage.prefs_path, 'rb') as f:
        assert f.read() == b'not a plist'


def test_concurrent_writes_do_not_lose_updates(storage):
    threads = [threading.Thread(target=storage.store_credential_id, args=(f'u{i}', 'c')) for i in range(20)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    with open(storage.prefs_path, 'rb') as f:
        assert len(plistlib.load(f)) == 20


def test_pin_prompt_skipped_when_cancelled():
    event = threading.Event()
    event.set()
    interaction = security_key.SecurityKeyInteraction(event)
    with patch.object(security_key.getpass, 'getpass') as gp:
        with pytest.raises(Exception, match='cancelled'):
            interaction.request_pin(None, 'rp')
    gp.assert_not_called()


def test_abandoned_devices_are_not_closed():
    class Dev:
        closed = False
        def close(self): self.closed = True
    dev = Dev()
    with patch.object(security_key.CtapHidDevice, 'list_devices', return_value=[dev]):
        with security_key.get_security_key_devices() as devices:
            devices.abandoned = True
    assert not dev.closed
    with patch.object(security_key.CtapHidDevice, 'list_devices', return_value=[dev]):
        with security_key.get_security_key_devices():
            pass
    assert dev.closed
