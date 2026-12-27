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

from ..commands.base import BiometricArgparseCommand
from ...params import KeeperParams
from ...prompt_utils import user_choice
from ..utils.constants import get_status_message


class BiometricUpdateNameCommand(BiometricArgparseCommand):
    """Update friendly name of a biometric passkey"""
    def __init__(self):
        parser = argparse.ArgumentParser(prog='biometric update-name', description='Update friendly name of a biometric passkey')
        super().__init__(parser)

    def execute(self, context: KeeperParams, **kwargs):
        """Execute biometric update-name command"""
        def _update_name():
            vault = context.vault
            all_credentials = self._get_available_credentials_or_error(vault)
            available_credentials = [cred for cred in all_credentials if cred.get('name') and cred['name'].strip()]
            
            if not available_credentials:
                logging.info("No biometric credentials with friendly names found.")
                logging.info("Use 'biometric register' to create a new credential with a friendly name.")
                return
                
            logging.info(f"Found {len(available_credentials)} biometric credential(s) with friendly names")

            selected_index = self._interactive_credential_selection(available_credentials)

            target_credential = available_credentials[selected_index]

            friendly_name = self._interactive_name_input(target_credential)

            if len(friendly_name) > 32:
                raise Exception("Friendly name must be 32 characters or less")

            if not self._confirm_update(target_credential, friendly_name):
                logging.info("Update cancelled by user")
                return

            result = self.client.update_passkey_name(vault, target_credential['id'], target_credential['credential_id'], friendly_name)
            
            self._report_update_results(result, target_credential, friendly_name)

        return self._execute_with_error_handling('update passkey friendly name', _update_name)

    def _interactive_credential_selection(self, available_credentials):
        """Interactive selection of credential to update"""
        if len(available_credentials) == 1:
            credential = available_credentials[0]
            logging.info(f"Found single credential: {credential['name']}")
            answer = user_choice('Use this credential?', 'yn', 'y')
            if answer.lower() == 'y':
                return 0  # Return index instead of ID
            else:
                raise Exception("Operation cancelled by user")
        
        logging.info("Available Biometric Credentials:")
        logging.info("-" * 50)
        
        for i, credential in enumerate(available_credentials, 1):
            created_date = self._format_timestamp(credential.get('created'))
            last_used = self._format_timestamp(credential.get('last_used'))
            
            logging.info(f"{i:2}. {credential['name']}")
            logging.info(f"    Created: {created_date}")
            logging.info(f"    Last Used: {last_used}")
            logging.info('')
        
        while True:
            try:
                choice = input(f"Select credential number (1-{len(available_credentials)}): ")
                if choice.lower() in ['q', 'quit', 'exit']:
                    raise Exception("Operation cancelled by user")
                
                selection = int(choice) - 1
                if 0 <= selection < len(available_credentials):
                    selected_credential = available_credentials[selection]
                    logging.info(f"Selected: {selected_credential['name']}")
                    return selection  # Return index instead of ID
                else:
                    logging.warning(f"Invalid selection. Please choose 1-{len(available_credentials)}.")
            except ValueError:
                logging.warning("Invalid input. Please enter a number.")
            except KeyboardInterrupt:
                raise Exception("Operation cancelled by user")

    def _interactive_name_input(self, credential):
        """Interactive input for new friendly name"""
        logging.info(f"Current Name: {credential['name']}")
        logging.info("Enter a new friendly name (max 32 characters):")
        
        while True:
            try:
                new_name = input("New name: ").strip()
                
                if not new_name:
                    logging.warning("Name cannot be empty. Please try again.")
                    continue
                
                if len(new_name) > 32:
                    logging.warning(f"Name too long ({len(new_name)} chars). Maximum 32 characters allowed.")
                    continue
                
                if new_name == credential['name']:
                    logging.warning("Name is the same as current name. Please enter a different name.")
                    continue
                
                return new_name
                
            except KeyboardInterrupt:
                raise Exception("Operation cancelled by user")

    def _confirm_update(self, credential, new_name):
        """Confirm the update operation"""
        logging.info("Update Summary:")
        logging.info("-" * 20)
        logging.info(f"Current Name:  {credential['name']}")
        logging.info(f"New Name:      {new_name}")
        logging.info('')
        
        answer = user_choice('Proceed with update?', 'yn', 'y')
        return answer.lower() == 'y'

    def _report_update_results(self, result, credential, new_name):
        """Report the update results to the user"""
        logging.info("Passkey Update Results:")
        logging.info("=" * 30)
        status_code = result['status']
        status_text = get_status_message(status_code)
        logging.info(f"Status: {status_text}")
        logging.info(f"Old Name: {credential['name']}")
        logging.info(f"New Name: {new_name}")
        logging.info(f"Message: {result['message']}")
        logging.info("=" * 30)
