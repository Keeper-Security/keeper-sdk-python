import getpass
from typing import Any, Iterable, Optional
from contextlib import contextmanager

from fido2.client import Fido2Client, UserInteraction
from fido2.hid import CtapHidDevice


class SecurityKeyInteraction(UserInteraction):
    """User verification prompts for a roaming FIDO2 authenticator."""

    def prompt_up(self):
        print('Touch your security key to continue...')

    def request_pin(self, permissions, rp_id):
        return getpass.getpass('Enter Security Key PIN: ')

    def request_uv(self, permissions, rp_id):
        print('Complete user verification on your security key...')
        return True


@contextmanager
def get_security_key_devices():
    """Enumerate and reliably close USB HID FIDO authenticators."""
    devices = list(CtapHidDevice.list_devices())
    try:
        yield devices
    finally:
        for device in devices:
            device.close()


def create_security_key_client(data_collector, devices):
    """Create a WebAuthn client for a selected USB FIDO2 key."""
    if not devices:
        raise Exception('No USB FIDO2 security key detected. Connect your key and try again.')
    device = devices[0]
    if len(devices) > 1:
        for index, key in enumerate(devices, 1):
            descriptor = key.descriptor
            print(f'{index}: {descriptor.product_name or "FIDO2 security key"} '
                  f'({descriptor.serial_number or index})')
        selection = input('Select security key number: ')
        if not selection.isdigit() or not 1 <= int(selection) <= len(devices):
            raise Exception('Invalid security key selection')
        device = devices[int(selection) - 1]
    return Fido2Client(device, client_data_collector=data_collector,
                       user_interaction=SecurityKeyInteraction())


def ensure_fido2(client) -> None:
    """Reject U2F-only keys: passkey login needs a CTAP2 authenticator."""
    if not any(str(version).startswith('FIDO_2') for version in client.info.versions):
        raise Exception('Passkey login requires a FIDO2 security key, not a U2F-only key')


def allows_security_key(allow_credentials: Optional[Iterable[Any]]) -> bool:
    """True when the allow list is empty or names a non-internal transport (or none)."""
    if not allow_credentials:
        return True
    return any(not credential.transports or
               any(str(transport) != 'internal' for transport in credential.transports)
               for credential in allow_credentials)
