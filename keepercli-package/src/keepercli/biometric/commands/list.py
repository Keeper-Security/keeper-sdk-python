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

from ..utils.aaguid import get_provider_name_from_aaguid
from ..commands.base import BiometricArgparseCommand
from ...params import KeeperParams


class BiometricListCommand(BiometricArgparseCommand):
    """List biometric authentication methods"""
    def __init__(self):
        parser = argparse.ArgumentParser(prog='biometric list', description='List biometric authentication methods')
        super().__init__(parser)

    # def get_parser(self):
    #     return self.parser

    def execute(self, context: KeeperParams, **kwargs):
        """List registered biometric methods"""
        def _list():
            passkeys = self.client.get_available_credentials(vault=context.vault)
            self._display_credentials(passkeys)

        return self._execute_with_error_handling('list biometric methods', _list)

    def _display_credentials(self, passkeys):
        """Display credentials in table format"""
        if not passkeys:
            logging.info("No biometric authentication methods found.")
        else:
            logging.info("Registered Biometric Authentication Methods:")
            logging.info("-" * 70)
            for passkey in passkeys:
                created_date = self._format_timestamp(passkey.get('created'))
                last_used_date = self._format_timestamp(passkey.get('last_used'))
                
                display_name = passkey['name']
                # If name is empty, use provider name from AAGUID
                if not display_name:
                    aaguid = passkey.get('aaguid')
                    provider_name = get_provider_name_from_aaguid(aaguid)
                    display_name = provider_name
                
                logging.info(f"Name: {display_name}")
                logging.info(f"Created: {created_date}")
                logging.info(f"Last Used: {last_used_date}")
                logging.info("-" * 70)