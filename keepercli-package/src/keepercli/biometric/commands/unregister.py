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
import argparse
import platform
import subprocess
from typing import Optional

from ..commands.base import BiometricArgparseCommand
from ..utils.constants import (
    SUCCESS_MESSAGES, MACOS_KEYCHAIN_SERVICE_PREFIX,
    STATUS_SUCCESS, STATUS_NOT_FOUND, STATUS_ERROR, PLATFORM_DARWIN, PLATFORM_WINDOWS
)
from ...params import KeeperParams
from keepersdk.vault import vault_online


class BiometricUnregisterCommand(BiometricArgparseCommand):
    """Unregister biometric authentication"""
    def __init__(self):
        parser = argparse.ArgumentParser(prog='biometric unregister', description='Disable biometric authentication for this user')
        parser.add_argument('--confirm', dest='confirm', action='store_true',
                       help='Skip confirmation prompt')
        super().__init__(parser)

    def execute(self, context: KeeperParams, **kwargs):
        """Disable biometric authentication for the current user"""
        def _unregister():
            username = context.auth.auth_context.username
            if not self._check_biometric_flag(username):
                logging.info(f"Biometric authentication is already disabled for user '{username}'.")
                return

            if not kwargs.get('confirm') and not self._get_user_confirmation(username):
                logging.info("Operation cancelled by user")
                return

            rp_id = self._get_rp_id_from_server(context)

            self._disable_server_passkeys(context)

            cleanup_success = self._cleanup_local_credentials(rp_id)
            delete_success = self._delete_biometric_flag(username)  

            verification_success = not self._check_biometric_flag(username)
            
            if delete_success and not verification_success:
                delete_success = self._delete_biometric_flag(username)
                verification_success = not self._check_biometric_flag(username)

            self._report_unregister_results(username, delete_success and verification_success, cleanup_success)

        return self._execute_with_error_handling('disable biometric authentication', _unregister)

    def _get_user_confirmation(self, username: str) -> bool:
        """Get user confirmation for unregistering biometric authentication"""
        confirm = input(f"Are you sure you want to disable biometric authentication for user '{username}'? (y/n): ")
        return confirm.lower() == 'y'

    def _get_rp_id_from_server(self, context: KeeperParams) -> Optional[str]:
        """Get RP ID from server authentication options"""
        try:
            auth_options = self.client.generate_authentication_options(context, 'login')
            
            request_options = auth_options['request_options']
            pk_options = request_options.get('publicKeyCredentialRequestOptions', request_options)
            rp_id = pk_options.get('rpId')
            
            if not rp_id:
                logging.warning("Could not get RP ID from server - using limited cleanup")
                return None
                
            return rp_id
        except Exception as e:
            logging.warning(f"Could not get RP ID from server ({str(e)}) - using limited cleanup")
            return None

    def _disable_server_passkeys(self, context: KeeperParams):
        """Disable the specific passkey stored for this device"""
        try:
            stored_credential_id = self._get_stored_credential_id(context.auth.auth_context.username)
            
            if stored_credential_id:
                passkey_result = self._disable_specific_passkey(context.vault, stored_credential_id)
                self._process_specific_passkey_result(passkey_result)
            else:
                logging.warning("No stored credential ID found for this device.")
                logging.info("This could mean:")
                logging.info("  - The credential was already removed")
                logging.info("  - Registration was incomplete")
                logging.info("")
                logging.info("No passkeys will be disabled on the server.")
                        
        except Exception as e:
            logging.error(f"Failed to disable passkey on server: {str(e)}")

    def _get_stored_credential_id(self, username: str) -> Optional[str]:
        """Get the stored credential ID for this device"""
        try:
            platform_handler = self.client.platform_handler
            if platform_handler and hasattr(platform_handler, 'storage_handler'):
                storage_handler = getattr(platform_handler, 'storage_handler')
                if storage_handler and hasattr(storage_handler, 'get_credential_id'):
                    return storage_handler.get_credential_id(username)
        except Exception as e:
            logging.warning(f"Could not retrieve stored credential ID: {str(e)}")
        return None

    def _disable_specific_passkey(self, vault: vault_online.VaultOnline, credential_id: str):
        """Disable a specific passkey by credential ID"""
        try:
            available_credentials = self.client.get_available_credentials(vault)
            
            target_passkey = None
            for credential in available_credentials:
                stored_cred_id_bytes = credential.get('credential_id')
                if isinstance(stored_cred_id_bytes, bytes):
                    from keepersdk import utils
                    stored_cred_id_b64 = utils.base64_url_encode(stored_cred_id_bytes)
                    if stored_cred_id_b64 == credential_id or credential_id == stored_cred_id_bytes:
                        target_passkey = credential
                        break
                elif credential_id == stored_cred_id_bytes:
                    target_passkey = credential
                    break
            
            if target_passkey:
                result = self.client.disable_passkey(vault, target_passkey['id'], target_passkey['credential_id'])
                return result
            else:
                return {'status': STATUS_NOT_FOUND, 'message': f'Passkey with credential ID {credential_id} not found on server'}
                
        except Exception as e:
            return {'status': STATUS_ERROR, 'message': f'Error disabling specific passkey: {str(e)}'}

    def _process_specific_passkey_result(self, passkey_result):
        """Process and display results for a specific passkey disable operation"""
        if isinstance(passkey_result, dict):
            status = passkey_result.get('status')
            message = passkey_result.get('message', 'Unknown result')
            
            if status == STATUS_NOT_FOUND:
                pass
            elif status == STATUS_SUCCESS:
                pass
            else:
                logging.error(f"Failed to disable passkey: {message}")
        else:
            logging.error(f"Unexpected result when disabling passkey: {passkey_result}")

    def _cleanup_local_credentials(self, rp_id: Optional[str] = None) -> bool:
        """Clean up local biometric credentials (platform-specific)"""
        try:
            system = platform.system()
            
            if system == PLATFORM_DARWIN:  # macOS
                return self._cleanup_macos_keychain_credentials(rp_id)
            elif system == PLATFORM_WINDOWS:  # Windows
                return self._cleanup_windows_credentials()
            else:
                return True
        except Exception as e:
            logging.warning(f"Could not clean up local credentials: {str(e)}")
            return False

    def _cleanup_macos_keychain_credentials(self, rp_id: Optional[str] = None) -> bool:
        """Clean up macOS keychain credentials for biometric authentication"""
        try:
            services_to_clean = ["Keeper Biometric Authentication"]
            
            if rp_id:
                services_to_clean.append(f"{MACOS_KEYCHAIN_SERVICE_PREFIX} - {rp_id}")
            else:
                logging.info("RP ID not available - performing limited cleanup")
            
            deleted_count = 0
            for service_name in services_to_clean:
                try:
                    result = subprocess.run([
                        'security', 'find-internet-password',
                        '-s', service_name,
                        '-g'
                    ], capture_output=True, text=True, timeout=10)
                    
                    if result.returncode == 0:
                        delete_result = subprocess.run([
                            'security', 'delete-internet-password',
                            '-s', service_name
                        ], capture_output=True, text=True, timeout=10)
                        
                        if delete_result.returncode == 0:
                            deleted_count += 1
                except Exception:
                    continue
            
            return True  
        except Exception:
            return False

    def _cleanup_windows_credentials(self) -> bool:
        """Clean up Windows credentials for biometric authentication"""
        try:
            return True
        except Exception:
            return False

    def _report_unregister_results(self, username: str, delete_success: bool, cleanup_success: bool):
        """Report the results of the unregister operation"""
        if delete_success:
            logging.info(SUCCESS_MESSAGES['unregistration_complete'] + f" for user '{username}'.")
            if cleanup_success:
                logging.info("Default authentication will be used for future logins.")
        else:
            logging.error(f"Failed to remove biometric authentication for user '{username}'. Please try again.")
