#  _  __
# | |/ /___ ___ _ __  ___ _ _ ®
# | ' </ -_) -_) '_ \/ -_) '_|
# |_|\_\___\___| .__/\___|_|
#              |_|
#
# Keeper Commander
# Copyright 2025 Keeper Security Inc.
# Contact: ops@keepersecurity.com
#

import logging
import os
import subprocess
import getpass
from contextlib import contextmanager
from typing import Dict, Any, Tuple, Optional

from fido2.webauthn import AuthenticatorAttachment, PublicKeyCredentialCreationOptions, PublicKeyCredentialRequestOptions

from .base import StorageHandler
from .security_key import (
    allows_security_key,
    create_security_key_client,
    ensure_fido2,
    get_security_key_devices,
)
from ..utils.constants import (
    ERROR_MESSAGES,
    WINDOWS_REGISTRY_PATH
)
from ..utils.error_handler import BiometricErrorHandler
from .base import BasePlatformHandler
import asyncio
from winrt.windows.security.credentials.ui import (
    UserConsentVerifier,
    UserConsentVerifierAvailability,
)


class WindowsStorageHandler(StorageHandler):
    """Windows Registry storage handler"""

    def __init__(self):
        self.key_path = WINDOWS_REGISTRY_PATH

    def _get_registry_key(self) -> Optional[Any]:
        """Get Windows registry key"""
        try:
            import winreg
            try:
                return winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.key_path, 0, winreg.KEY_ALL_ACCESS)
            except FileNotFoundError:
                return winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.key_path)
        except ImportError:
            return None

    @contextmanager
    def registry_key(self) -> Any:
        """Context manager for registry key handling"""
        import winreg
        key = None
        try:
            key = self._get_registry_key()
            if key is None:
                raise ImportError("winreg module not available")
            yield key
        finally:
            if key:
                winreg.CloseKey(key)

    def get_biometric_flag(self, username: str) -> bool:
        """True if a local credential ID exists for the user."""
        return self.get_credential_id(username) is not None

    def get_passkey_login_flag(self, username: str) -> bool:
        """True for a cached account passkey flag or a local credential ID."""
        try:
            import winreg
            with self.registry_key() as key:
                value, reg_type = winreg.QueryValueEx(key, username)
                return bool(value) and reg_type in (winreg.REG_SZ, winreg.REG_DWORD)
        except (FileNotFoundError, OSError):
            return False
        except Exception as e:
            logging.warning("Failed to retrieve biometric flag for %s: %s", username, str(e))
            BiometricErrorHandler.create_storage_error("retrieve biometric flag", "Windows registry", e)
            return False

    def store_biometric_flag(self, username: str) -> bool:
        """Store account passkey availability without replacing a legacy credential ID."""
        if self.get_passkey_login_flag(username):
            return True
        try:
            import winreg
            with self.registry_key() as key:
                winreg.SetValueEx(key, username, 0, winreg.REG_DWORD, 1)
            return True
        except Exception as e:
            logging.warning("Failed to store biometric flag for %s: %s", username, str(e))
            BiometricErrorHandler.create_storage_error("store biometric flag", "Windows registry", e)
            return False

    def delete_biometric_flag(self, username: str) -> bool:
        """Delete biometric flag from Windows registry - removes credential ID"""
        return self.delete_credential_id(username)

    def store_credential_id(self, username: str, credential_id: str) -> bool:
        """Store credential ID for user in Windows registry (also serves as biometric flag)"""
        try:
            import winreg
            with self.registry_key() as key:
                winreg.SetValueEx(key, username, 0, winreg.REG_SZ, credential_id)
                logging.debug("Stored credential ID for user: %s", username)
                return True
        except Exception as e:
            logging.warning("Failed to store credential ID for %s: %s", username, str(e))
            BiometricErrorHandler.create_storage_error("store credential ID", "Windows registry", e)
            return False

    def get_credential_id(self, username: str) -> Optional[str]:
        """Get stored credential ID for user from Windows registry"""
        try:
            import winreg
            with self.registry_key() as key:
                try:
                    value, reg_type = winreg.QueryValueEx(key, username)
                    if reg_type == winreg.REG_SZ and value:
                        logging.debug("Retrieved credential ID for user: %s", username)
                        return str(value)
                    else:
                        return None
                except FileNotFoundError:
                    logging.debug("No stored credential ID found for user: %s", username)
                    return None
        except Exception as e:
            logging.warning("Failed to retrieve credential ID for %s: %s", username, str(e))
            BiometricErrorHandler.create_storage_error("get credential ID", "Windows registry", e)
            return None

    def delete_credential_id(self, username: str) -> bool:
        """Delete stored credential ID for user from Windows registry"""
        try:
            import winreg
            with self.registry_key() as key:
                try:
                    winreg.DeleteValue(key, username)
                    logging.debug("Deleted stored credential ID for user: %s", username)
                    return True
                except FileNotFoundError:
                    logging.debug("Credential ID for user %s was already deleted", username)
                    return True
        except Exception as e:
            logging.warning("Failed to delete credential ID for %s: %s", username, str(e))
            BiometricErrorHandler.create_storage_error("delete credential ID", "Windows registry", e)
            return False


class WindowsPasskeyWebAuthnClient:
    """Route USB FIDO2 requests to the security-key client; Windows Hello handles the rest.

    Cross-platform registrations, and assertions whose allow list names a
    non-internal transport while a key is present, go to the key. Discoverable
    logins and internal-only credentials stay on the Windows WebAuthn client.
    """

    def __init__(self, data_collector, windows_client):
        self.data_collector = data_collector
        self.windows_client = windows_client

    def _security_key_client(self, devices):
        client = create_security_key_client(self.data_collector, list(devices))
        ensure_fido2(client)
        return client

    def make_credential(self, options):
        selection = options.authenticator_selection
        attachment = selection.authenticator_attachment if selection else None
        if attachment == AuthenticatorAttachment.CROSS_PLATFORM:
            with get_security_key_devices() as devices:
                return self._security_key_client(devices).make_credential(options)
        return self.windows_client.make_credential(options)

    def get_assertion(self, options):
        if options.allow_credentials and allows_security_key(options.allow_credentials):
            with get_security_key_devices() as devices:
                if devices:
                    return self._security_key_client(devices).get_assertion(options)
        return self.windows_client.get_assertion(options)


class WindowsHandler(BasePlatformHandler):
    """Windows-specific biometric handler"""

    def _create_storage_handler(self) -> StorageHandler:
        return WindowsStorageHandler()

    def _get_platform_name(self) -> str:
        return "Windows Hello"

    def _get_current_user_sid(self) -> Optional[str]:
        """Get current user SID using PowerShell and WMI"""
        try:
            cmd = ['powershell', '-Command', 
                   f"(Get-WmiObject -Class Win32_UserAccount -Filter \"Name='{getpass.getuser()}'\").SID"]
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout.strip()
        except subprocess.CalledProcessError:
            try:
                cmd = ['whoami', '/user', '/fo', 'csv']
                result = subprocess.run(cmd, capture_output=True, text=True, check=True)
                lines = result.stdout.strip().split('\n')
                if len(lines) > 1:
                    sid_line = lines[1].split(',')
                    if len(sid_line) > 1:
                        return sid_line[1].strip('"')
            except subprocess.CalledProcessError:
                pass
            
            return None
        

    async def _check_biometrics(self) -> bool:
        """Check if biometrics (face/fingerprint) are enrolled using Windows Runtime API"""
        try:
            availability = await UserConsentVerifier.check_availability_async()

            if availability == UserConsentVerifierAvailability.AVAILABLE:
                return True
            else:
                return False
        except Exception as e:
            logging.debug("Failed to check biometrics availability: %s", str(e))
            return False

    def detect_capabilities(self) -> Tuple[bool, str]:
        """Detect Windows Hello or an attached USB FIDO2 security key."""
        if os.name != 'nt':
            return False, "Not running on Windows"

        try:
            with get_security_key_devices() as devices:
                if devices:
                    return True, "USB FIDO2 security key is available"
        except Exception as e:
            logging.debug("Security key detection failed: %s", str(e))

        try:
            # Run the async biometrics check
            has_biometrics = asyncio.run(self._check_biometrics())
            
            if has_biometrics:
                return True, "Windows Hello available: Biometrics"
            else:
                return False, ERROR_MESSAGES['windows_hello_not_setup']

        except Exception as e:
            logging.warning("Error detecting Windows Hello: %s", str(e))
            return False, f"Error detecting Windows Hello: {str(e)}"

    def create_webauthn_client(self, data_collector):
        """Create a client that routes USB FIDO2 keys and Windows Hello."""
        try:
            from fido2.client.windows import WindowsClient
            windows_client = WindowsClient(client_data_collector=data_collector)
        except ImportError:
            raise Exception('Windows Hello client not available. Install fido2[pcsc]')
        return WindowsPasskeyWebAuthnClient(data_collector, windows_client)

    def handle_credential_creation(self, creation_options: Dict[str, Any]) -> Dict[str, Any]:
        """Handle Windows-specific credential creation"""
        return self._prepare_credential_creation_options(creation_options)

    def handle_authentication_options(self, pk_options: Dict[str, Any]) -> Dict[str, Any]:
        """Handle Windows-specific authentication options"""
        return self._prepare_authentication_options(pk_options)

    def perform_authentication(self, client, options: PublicKeyCredentialRequestOptions):
        """Perform Windows Hello authentication"""
        try:
            return client.get_assertion(options)
        except Exception as e:
            raise self._handle_authentication_error(e, self._get_platform_name())

    def perform_credential_creation(self, client, options: PublicKeyCredentialCreationOptions):
        """Perform Windows Hello credential creation"""
        try:
            return client.make_credential(options)
        except Exception as e:
            raise self._handle_credential_creation_error(e, self._get_platform_name()) 
