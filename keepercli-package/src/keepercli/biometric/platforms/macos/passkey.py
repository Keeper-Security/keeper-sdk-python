import logging
import queue
import threading
import time
from dataclasses import replace

from fido2.webauthn import AuthenticatorAttachment

from keepersdk import utils
from ..security_key import get_security_key_devices, create_security_key_client
from .webauthn import MacOSTouchIDWebAuthnClient
from ...utils.constants import DEFAULT_BIOMETRIC_TIMEOUT

# Total time allowed for losing authenticator threads to notice cancellation.
# Threads are daemons, so one that does not stop in time is abandoned.
THREAD_CLEANUP_SECONDS = 2.0


class MacOSPasskeyWebAuthnClient:
    """Route WebAuthn operations to Touch ID or a roaming USB security key."""

    def __init__(self, data_collector, keychain_manager, touch_id_capabilities):
        self.data_collector = data_collector
        self.keychain_manager = keychain_manager
        self.touch_id_capabilities = touch_id_capabilities
        self.touch_id_client = MacOSTouchIDWebAuthnClient(data_collector, keychain_manager)

    def _select_client(self, allow_platform, allow_security_key, devices):
        if allow_platform and devices:
            from ....prompt_utils import user_choice
            choice = user_choice('Use Touch ID or a security key?', 'ts', default='t')
            if choice.lower() == 's':
                return create_security_key_client(self.data_collector, devices)
        elif allow_security_key and not allow_platform:
            return create_security_key_client(self.data_collector, devices)
        if not allow_platform:
            raise Exception('No supported passkey authenticator is available')
        return self.touch_id_client

    def _perform(self, operation, options, allow_platform, allow_security_key):
        if not allow_security_key:
            return getattr(self._select_client(allow_platform, False, []), operation)(options)
        with get_security_key_devices() as devices:
            client = self._select_client(allow_platform, allow_security_key, devices)
            return getattr(client, operation)(options)

    def make_credential(self, options):
        selection = options.authenticator_selection
        attachment = selection.authenticator_attachment if selection else None
        allow_platform = attachment != AuthenticatorAttachment.CROSS_PLATFORM
        if allow_platform and attachment is None:
            allow_platform, _ = self.touch_id_capabilities()
        return self._perform('make_credential', options, allow_platform,
                             attachment != AuthenticatorAttachment.PLATFORM)

    def get_assertion(self, options):
        allow_platform = any(
            self.keychain_manager.credential_exists(
                utils.base64_url_encode(credential.id), options.rp_id,
                options.timeout / 1000 if options.timeout else None)
            for credential in options.allow_credentials or [])
        allow_security_key = not options.allow_credentials or any(
            not credential.transports or any(
                transport != 'internal' for transport in credential.transports)
            for credential in options.allow_credentials)
        if not allow_security_key:
            if not allow_platform:
                raise Exception('No supported passkey authenticator is available')
            return self.touch_id_client.get_assertion(options)
        with get_security_key_devices() as devices:
            if allow_platform and not devices:
                return self.touch_id_client.get_assertion(options)
            if not allow_platform and len(devices) <= 1:
                return create_security_key_client(self.data_collector, devices).get_assertion(options)
            return self._authenticate_with_either(options, allow_platform, devices)

    def _authenticate_with_either(self, options, allow_platform, devices):
        """Race complete assertions from Touch ID and each key; the first verified one wins."""
        timeout = options.timeout / 1000 if options.timeout else DEFAULT_BIOMETRIC_TIMEOUT
        deadline = time.monotonic() + timeout
        results = queue.Queue()
        count = len(devices) + int(allow_platform)
        cancelled = [threading.Event() for _ in range(count)]
        lock = threading.Lock()
        selected = None

        def claim(index):
            nonlocal selected
            with lock:
                if cancelled[index].is_set() or selected not in (None, index):
                    raise Exception('Passkey authentication cancelled')
                selected = index
                for other, event in enumerate(cancelled):
                    if other != index:
                        event.set()

        def touch_id(index):
            try:
                response = self.touch_id_client.get_assertion(
                    options, event=cancelled[index], on_verified=lambda: claim(index))
                results.put(('touch_id', index, response))
            except Exception as error:
                results.put(('error', index, error))

        def security_key(index, device):
            try:
                client = create_security_key_client(self.data_collector, [device])
                if not any(version.startswith('FIDO_2') for version in client.info.versions):
                    raise Exception('Passkey login requires a FIDO2 security key, not a U2F-only key')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('Passkey authentication timed out')
                # Claim only after this key's assertion has verified (credential match
                # and PIN/UV included), so a bare touch never cancels Touch ID.
                assertion = client.get_assertion(
                    replace(options, timeout=max(1, int(remaining * 1000))),
                    event=cancelled[index])
                claim(index)
                results.put(('security_key', index, assertion))
            except Exception as error:
                results.put(('error', index, error))

        threads = []
        if allow_platform:
            threads.append(threading.Thread(target=touch_id, args=(0,), daemon=True))
        for offset, device in enumerate(devices, int(allow_platform)):
            threads.append(threading.Thread(target=security_key, args=(offset, device), daemon=True))

        print('Use Touch ID or touch your security key to authenticate...')
        errors = []
        winner = None
        try:
            for thread in threads:
                thread.start()
            for _ in threads:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('Passkey authentication timed out')
                try:
                    kind, index, value = results.get(timeout=remaining)
                except queue.Empty:
                    raise TimeoutError('Passkey authentication timed out')
                if kind != 'error':
                    winner = (kind, value)
                    break
                errors.append((index, value))
            if winner is None:
                error = next((error for index, error in errors if index == selected),
                             errors[0][1] if errors else TimeoutError('Passkey authentication timed out'))
                raise error
        finally:
            for event in cancelled:
                event.set()
            cleanup_deadline = time.monotonic() + THREAD_CLEANUP_SECONDS
            for thread in threads:
                if thread.ident is not None:
                    thread.join(timeout=max(0.0, cleanup_deadline - time.monotonic()))
                    if thread.is_alive():
                        logging.debug('Passkey worker did not stop within %.1fs; abandoning it',
                                      THREAD_CLEANUP_SECONDS)

        _, value = winner
        return value
