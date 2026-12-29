import getpass
import logging
import threading
from typing import Any, Iterable, Optional
from contextlib import contextmanager

from fido2.client import Fido2Client, UserInteraction
from fido2.hid import CtapHidDevice


# Serializes PIN prompts so concurrent authenticator threads never compete for the terminal.
_PIN_PROMPT_LOCK = threading.Lock()


class SecurityKeyInteraction(UserInteraction):
    """User verification prompts for a roaming FIDO2 authenticator."""

    def __init__(self, cancel_event: Optional[threading.Event] = None):
        self.cancel_event = cancel_event

    def prompt_up(self):
        logging.info('Touch your security key to continue...')

    def request_pin(self, permissions, rp_id):
        with _PIN_PROMPT_LOCK:
            # Another authenticator may have won while this thread waited for the lock.
            if self.cancel_event is not None and self.cancel_event.is_set():
                raise Exception('Passkey authentication cancelled')
            return getpass.getpass('Enter Security Key PIN: ')

    def request_uv(self, permissions, rp_id):
        logging.info('Complete user verification on your security key...')
        return True


class SecurityKeyDevices(list):
    """Device list; set ``abandoned`` when a worker thread may still be using the devices."""
    abandoned = False


@contextmanager
def get_security_key_devices():
    """Enumerate and close USB HID FIDO authenticators (unless a worker still holds them)."""
    devices = SecurityKeyDevices(CtapHidDevice.list_devices())
    try:
        yield devices
    finally:
        # Closing a device under a live thread would break its in-flight operation;
        # abandoned devices are released when the process exits.
        if not devices.abandoned:
            for device in devices:
                device.close()


def create_security_key_client(data_collector, devices, cancel_event=None):
    """Create a WebAuthn client for a selected USB FIDO2 key."""
    if not devices:
        raise Exception('No USB FIDO2 security key detected. Connect your key and try again.')
    device = devices[0]
    if len(devices) > 1:
        for index, key in enumerate(devices, 1):
            descriptor = key.descriptor
            logging.info('%s: %s (%s)', index,
                         descriptor.product_name or 'FIDO2 security key',
                         descriptor.serial_number or index)
        selection = input('Select security key number: ')
        if not selection.isdigit() or not 1 <= int(selection) <= len(devices):
            raise Exception('Invalid security key selection')
        device = devices[int(selection) - 1]
    return Fido2Client(device, client_data_collector=data_collector,
                       user_interaction=SecurityKeyInteraction(cancel_event))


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
