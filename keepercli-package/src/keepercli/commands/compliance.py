"""Compliance command for Keeper CLI."""

import argparse
import os
import sys
import threading
import time
from typing import Any, Optional

from keepersdk.enterprise import compliance
from keepersdk.plugins.sox import compliance_storage as cs

from . import base
from ..helpers import report_utils
from ..params import KeeperParams
from .. import api

logger = api.get_logger()


class ProgressSpinner:
    """Animated spinner for progress display."""
    
    def __init__(self):
        self._spinner_chars = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']
        self._current = 0
        self._running = False
        self._thread = None
        self._message = ''
        self._lock = threading.Lock()
    
    def start(self, message: str = '') -> None:
        self._message = message
        self._running = True
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()
    
    def update(self, message: str) -> None:
        with self._lock:
            self._message = message
    
    def stop(self, final_message: str = '') -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=0.5)
        sys.stdout.write('\r' + ' ' * 80 + '\r')
        if final_message:
            sys.stdout.write(final_message + '\n')
        sys.stdout.flush()
    
    def _spin(self) -> None:
        while self._running:
            with self._lock:
                char = self._spinner_chars[self._current % len(self._spinner_chars)]
                sys.stdout.write(f'\r{char} {self._message}')
                sys.stdout.flush()
            self._current += 1
            time.sleep(0.1)


def get_compliance_storage(context: KeeperParams) -> Optional[cs.SqliteComplianceStorage]:
    """Open the compliance cache next to this CLI's configuration file."""
    if not context.auth or not context.auth.auth_context:
        return None
    enterprise_id = context.auth.auth_context.enterprise_id
    if not enterprise_id:
        return None
    config_path = context.keeper_config.config_filename or os.path.expanduser('~/.keeper/config.json')
    return cs.open_compliance_storage(config_path, enterprise_id)


def add_common_arguments(parser: argparse.ArgumentParser):
    """Add common arguments shared by all compliance subcommands."""
    rebuild_group = parser.add_mutually_exclusive_group()
    rebuild_group.add_argument('--rebuild', '-r', action='store_true',
                              help='rebuild local data from source')
    rebuild_group.add_argument('--no-rebuild', '-nr', action='store_true',
                              help='prevent remote data fetching if local cache present')
    parser.add_argument('--no-cache', '-nc', action='store_true',
                       help='remove any local non-memory storage of data after report is generated')
    parser.add_argument('--node', action='store',
                       help='ID or name of node (defaults to root node)')
    parser.add_argument('--regex', action='store_true',
                       help='Allow use of regular expressions in search criteria')
    parser.add_argument('pattern', type=str, nargs='*',
                       help='Search string / pattern to filter results by. Multiple values allowed.')


def create_progress_callback(spinner: ProgressSpinner):
    """Create a progress callback function for the spinner."""
    def callback(msg):
        if msg:
            spinner.update(msg)
        else:
            spinner.stop()
    return callback


def run_report(context: KeeperParams, report: str, config: compliance.ComplianceReportConfig,
               kwargs: dict, **dump_options) -> Any:
    """Run a compliance report through the SDK and print it."""
    output_format = kwargs.get('format', 'table')
    output_file = kwargs.get('output')
    storage = get_compliance_storage(context)
    spinner = ProgressSpinner()
    spinner.start('Loading...')
    try:
        result = compliance.run_compliance_report(
            context.enterprise_data, context.auth, report, config,
            access_report_type=kwargs.get('report_type') or compliance.REPORT_TYPE_HISTORY,
            patterns=kwargs.get('pattern'),
            use_regex=kwargs.get('regex') is True,
            blank_duplicate_uids=(output_format == 'table'),
            vault_data=context.vault.vault_data if context.vault else None,
            compliance_storage=storage,
            progress_callback=create_progress_callback(spinner))
    finally:
        spinner.stop()
        if storage is not None and storage.close_connection:
            storage.close_connection()

    if config.node_id:
        logger.info(f'Output is limited to "{kwargs.get("node")}" node')
    headers = result.headers if output_format == 'json' else [report_utils.field_to_title(h) for h in result.headers]
    output = report_utils.dump_report_data(
        result.rows, headers, fmt=output_format, filename=output_file, title=result.title, **dump_options)
    if output_file:
        logger.info(f'Report saved to: {os.path.abspath(output_file)}')
    return output


def common_config_options(context: KeeperParams, kwargs: dict) -> dict:
    """ComplianceReportConfig options shared by every compliance command."""
    return dict(
        node_id=compliance.resolve_node_id(context.enterprise_data, kwargs.get('node')),
        rebuild=kwargs.get('rebuild', False),
        no_rebuild=kwargs.get('no_rebuild', False),
        no_cache=kwargs.get('no_cache', False))


class ComplianceCommand(base.GroupCommand):
    """Group command for all compliance reporting functions."""
    
    def __init__(self):
        super().__init__('Compliance Reporting for auditing')
        self.register_command(ComplianceReportCommand(), 'report', 'r')
        self.register_command(ComplianceTeamReportCommand(), 'team-report', 'tr')
        self.register_command(ComplianceRecordAccessReportCommand(), 'record-access-report', 'rar')
        self.register_command(ComplianceSummaryReportCommand(), 'summary-report', 'sr')
        self.register_command(ComplianceSharedFolderReportCommand(), 'shared-folder-report', 'sfr')
        self.default_verb = 'report'


class ComplianceReportCommand(base.ArgparseCommand):
    """Command to generate default compliance report."""
    
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='compliance report',
            description='Run a compliance report.',
            parents=[base.report_output_parser]
        )
        add_common_arguments(parser)
        ComplianceReportCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser):
        """Add compliance report specific arguments."""
        parser.add_argument('--username', '-u', action='append',
                           help='user(s) whose records are to be included in report')
        parser.add_argument('--job-title', '-jt', action='append',
                           help='job title(s) of users whose records are to be included in report')
        parser.add_argument('--team', action='append',
                           help='name or UID of team(s) whose members\' records are to be included in report')
        parser.add_argument('--record', action='append',
                           help='UID or title of record(s) to include in report')
        parser.add_argument('--url', action='append',
                           help='URL of record(s) to include in report')
        parser.add_argument('--shared', action='store_true',
                           help='show shared records only')
        deleted_status_group = parser.add_mutually_exclusive_group()
        deleted_status_group.add_argument('--deleted-items', action='store_true',
                                         help='show deleted records only')
        deleted_status_group.add_argument('--active-items', action='store_true',
                                         help='show active records only')
        parser.add_argument('--aging', action='store_true',
                           help='include record-aging data')
    
    def execute(self, context: KeeperParams, **kwargs) -> Any:
        base.require_login(context)
        base.require_enterprise_admin(context)

        config = compliance.ComplianceReportConfig(
            username=kwargs.get('username'),
            job_title=kwargs.get('job_title'),
            team=kwargs.get('team'),
            record=kwargs.get('record'),
            url=kwargs.get('url'),
            shared=kwargs.get('shared', False),
            deleted_items=kwargs.get('deleted_items', False),
            active_items=kwargs.get('active_items', False),
            aging=kwargs.get('aging', False),
            **common_config_options(context, kwargs))
        return run_report(context, compliance.REPORT_TYPE_DEFAULT, config, kwargs)


class ComplianceTeamReportCommand(base.ArgparseCommand):
    """Command to generate team access report."""
    
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='compliance team-report',
            description='Run a report showing which shared folders enterprise teams have access to',
            parents=[base.report_output_parser]
        )
        add_common_arguments(parser)
        ComplianceTeamReportCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser):
        """Add team report specific arguments."""
        parser.add_argument('-tu', '--show-team-users', action='store_true',
                           help='show all members of each team')
        parser.add_argument('--team', action='append',
                           help='name or UID of team(s) to include')
        parser.add_argument('--resolve-teams', action='store_true',
                           help='match folders where team members have individual access')
    
    def execute(self, context: KeeperParams, **kwargs) -> Any:
        base.require_login(context)
        base.require_enterprise_admin(context)

        config = compliance.ComplianceReportConfig(
            shared=True,
            show_team_users=kwargs.get('show_team_users', False),
            team=kwargs.get('team'),
            resolve_teams=kwargs.get('resolve_teams', False),
            **common_config_options(context, kwargs))
        return run_report(context, compliance.REPORT_TYPE_TEAM, config, kwargs)


class ComplianceRecordAccessReportCommand(base.ArgparseCommand):
    """Command to generate record access history report."""
    
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='compliance record-access-report',
            description='Run a report showing all records a user has accessed or can access',
            parents=[base.report_output_parser]
        )
        add_common_arguments(parser)
        ComplianceRecordAccessReportCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser):
        """Add record access report specific arguments."""
        parser.add_argument('--email', '-e', action='append', type=str,
                           help='username(s) or ID(s), use "@all" for all users')
        parser.add_argument('--report-type', action='store', choices=['history', 'vault'], default='history',
                           help='type of record-access data: "history" or "vault"')
        parser.add_argument('--aging', action='store_true',
                           help='include record-aging data')
    
    def execute(self, context: KeeperParams, **kwargs) -> Any:
        base.require_login(context)
        base.require_enterprise_admin(context)

        config = compliance.ComplianceReportConfig(
            username=kwargs.get('email') or None,
            aging=kwargs.get('aging', False),
            **common_config_options(context, kwargs))
        return run_report(context, compliance.REPORT_TYPE_RECORD_ACCESS, config, kwargs,
                          group_by=0, column_width=30, sort_by=0)


class ComplianceSummaryReportCommand(base.ArgparseCommand):
    """Command to generate summary compliance report."""
    
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='compliance summary-report',
            description='Run a summary compliance report',
            parents=[base.report_output_parser]
        )
        add_common_arguments(parser)
        super().__init__(parser)
    
    def execute(self, context: KeeperParams, **kwargs) -> Any:
        base.require_login(context)
        base.require_enterprise_admin(context)

        config = compliance.ComplianceReportConfig(**common_config_options(context, kwargs))
        return run_report(context, compliance.REPORT_TYPE_SUMMARY, config, kwargs)


class ComplianceSharedFolderReportCommand(base.ArgparseCommand):
    """Command to generate shared folder access report."""
    
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='compliance shared-folder-report',
            description='Run an enterprise-wide shared-folder report',
            parents=[base.report_output_parser]
        )
        add_common_arguments(parser)
        ComplianceSharedFolderReportCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser):
        """Add shared folder report specific arguments."""
        parser.add_argument('-tu', '--show-team-users', action='store_true',
                           help='show all members of each team')
        parser.add_argument('--team', action='append',
                           help='name or UID of team(s) to include')
        parser.add_argument('--resolve-teams', action='store_true',
                           help='match folders where team members have individual access')
    
    def execute(self, context: KeeperParams, **kwargs) -> Any:
        base.require_login(context)
        base.require_enterprise_admin(context)

        config = compliance.ComplianceReportConfig(
            shared=True,
            show_team_users=kwargs.get('show_team_users', False),
            team=kwargs.get('team'),
            resolve_teams=kwargs.get('resolve_teams', False),
            **common_config_options(context, kwargs))
        return run_report(context, compliance.REPORT_TYPE_SHARED_FOLDER, config, kwargs)
