import argparse
from typing import Any

from keepersdk.enterprise import audit_report

from . import base
from .compliance import get_compliance_storage
from .. import prompt_utils
from ..helpers import report_utils
from ..params import KeeperParams


class EnterpriseAuditReport(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(prog='audit-report', parents=[base.report_output_parser], description='Run an audit trail report.')
        EnterpriseAuditReport.add_arguments_to_parser(parser)
        super().__init__(parser)

    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser):
        parser.add_argument('--syntax-help', dest='syntax_help', action='store_true', help='display help')
        parser.add_argument('--report-type', dest='report_type', action='store',
                            choices=['raw', 'dim', 'hour', 'day', 'week', 'month', 'span'],
                            help='report type')
        parser.add_argument('--report-format', dest='report_format', action='store', default='message',
                            choices=['message', 'fields'], help='output format (raw reports only)')
        parser.add_argument('--column', dest='columns', action='append',
                            help='Can be repeated. (ignored for raw reports)')
        parser.add_argument('--aggregate', dest='aggregates', action='append',
                            choices=['occurrences', 'first_created', 'last_created'],
                            help='aggregated value. Can be repeated. (ignored for raw reports)')
        parser.add_argument('--timezone', dest='timezone', action='store',
                            help='return results for specific timezone')
        parser.add_argument('--limit', dest='limit', type=int, action='store',
                            help='maximum number of returned rows (set to -1 to get all rows for raw report-type)')
        parser.add_argument('--order', dest='order', action='store', choices=['desc', 'asc'],
                            help='sort order')
        parser.add_argument('--created', dest='created', action='store',
                            help='Filter: Created date. Predefined filters: '
                                 'today, yesterday, last_7_days, last_30_days, month_to_date, last_month, year_to_date, last_year')
        parser.add_argument('--event-type', dest='event_type', action='append',
                            help='Filter: Audit Event Type')
        parser.add_argument('--username', dest='username', action='append',
                            help='Filter: Username of event originator')
        parser.add_argument('--to-username', dest='to_username', action='append',
                            help='Filter: Username of event target')
        parser.add_argument('--ip-address', dest='ip_address', action='append',
                            help='Filter: IP Address(es)')
        parser.add_argument('--record-uid', dest='record_uid', action='append',
                            help='Filter: Record UID')
        parser.add_argument('--shared-folder-uid', dest='shared_folder_uid', action='append',
                            help='Filter: Shared Folder UID')
        parser.add_argument('--geo-location', dest='geo_location', action='store',
                            help='Filter: Geo location')
        parser.add_argument('--device-type', dest='device_type', action='store',
                            help='Filter: Device type')
        parser.add_argument('--max-record-details', dest='max_record_details', action='store_true',
                            help='allow retrieval of additional record-detail data if not in cache')
        parser.add_argument('--regex', action='store_true', help='use regular expressions as row filter')
        parser.add_argument('--match-all', dest='match_all', action='store_true',
                            help='require all patterns to match (AND logic) instead of any pattern (OR logic)')
        parser.add_argument('pattern', nargs='*', type=str,
                            help='limit results to rows that contain the specified string(s)/pattern(s). '
                                 'Supports pattern prefixes: "regex:" for individual regex, "exact:" for exact '
                                 'match, "not:" for negation. Default uses OR logic; use --match-all for AND logic')

    def execute(self, context: KeeperParams, **kwargs) -> Any:
        base.require_login(context)
        base.require_enterprise_admin(context)

        auth = context.auth
        assert auth is not None
        report_type = kwargs.get('report_type')
        if kwargs.get('syntax_help') is True or not report_type:
            prompt_utils.output_text(audit_report_description)
            if not report_type:
                table = [list(x) for x in audit_report.get_audit_event_types(auth)]
                prompt_utils.output_text('\nThe following are possible event type id and event type name values\n')
                report_utils.dump_report_data(table, headers=['Event ID', 'Event Name'])
            return

        options = audit_report.AuditReportOptions(
            report_type=report_type,
            report_format=kwargs.get('report_format') or 'message',
            columns=kwargs.get('columns'),
            aggregates=kwargs.get('aggregates'),
            timezone=kwargs.get('timezone'),
            limit=kwargs.get('limit'),
            order=kwargs.get('order'),
            created=kwargs.get('created'),
            event_type=kwargs.get('event_type'),
            username=kwargs.get('username'),
            to_username=kwargs.get('to_username'),
            record_uid=kwargs.get('record_uid'),
            shared_folder_uid=kwargs.get('shared_folder_uid'),
            geo_location=kwargs.get('geo_location'),
            ip_address=kwargs.get('ip_address'),
            device_type=kwargs.get('device_type'),
            max_record_details=kwargs.get('max_record_details') is True,
            patterns=kwargs.get('pattern'),
            use_regex=kwargs.get('regex') is True,
            match_all=kwargs.get('match_all') is True)

        storage = get_compliance_storage(context) if options.max_record_details else None
        try:
            result = audit_report.generate_audit_report(
                auth, context.enterprise_data, options,
                vault_data=context.vault.vault_data if context.vault else None,
                compliance_storage=storage)
        except (audit_report.AuditReportError, ValueError) as e:
            # Invalid options or filter values.
            raise base.CommandError(str(e))
        finally:
            if storage is not None and storage.close_connection:
                storage.close_connection()

        fmt = kwargs.get('format')
        fields = result.fields if fmt == 'json' else [report_utils.field_to_title(x) for x in result.fields]
        return report_utils.dump_report_data(result.rows, fields, fmt=fmt, filename=kwargs.get('output'))


audit_report_description = '''
Audit Report Command Syntax Description:

Event properties
  id                    event ID
  created               event time
  username              user that created audit event
  to_username           user that is audit event target
  from_username         user that is audit event source
  ip_address            IP address
  audit_event_type      Audit event type
  keeper_version        Keeper application version
  channel               2FA channel
  status                Keeper API result_code
  record_uid            Record UID
  record_title          Record title
  record_url            Record URL
  shared_folder_uid     Shared Folder UID
  shared_folder_title   Shared Folder title
  node                  Node ID (enterprise events only)
  node_title            Node title (enterprise events only)
  team_uid              Team UID (enterprise events only)
  team_title            Team title (enterprise events only)
  role_id               Role ID (enterprise events only)
  role_title            Role title (enterprise events only)

--report-type:
            raw         Returns individual events. All event properties are returned.
                        Valid parameters: filters. Ignored parameters: columns, aggregates

  span hour day	        Aggregates audit event by created date. Span drops date aggregation
     week month         Valid parameters: filters, columns, aggregates

            dim         Returns event property description or distinct values.
                        Valid columns: 
                        audit_event_type, keeper_version, device_type, ip_address, geo_location, 
                        username
                        Ignored parameters: filters, aggregates

--columns:              Defines break down report properties.
                        can be any event property except: id, created

--aggregate:            Defines the aggregate value:
     occurrences        number of events. COUNT(*)
   first_created        starting date. MIN(created)
    last_created        ending date. MAX(created)

--limit:                Limits the number of returned records

--order:                "desc" or "asc"
                        raw report type: created
                        aggregate reports: first aggregate

Filters                 Supported: '=', '>', '<', '>=', '<=', 'IN(<>,<>,<>)'. Default '='
--created               Predefined ranges: today, yesterday, last_7_days, last_30_days, month_to_date, last_month, year_to_date, last_year
                        Range 'BETWEEN <> AND <>'
                        where value is UTC date or epoch time in seconds
--username              User email
--to-username           Target user email
--record-uid            Record UID
--shared-folder-uid     Shared Folder UID
--event-type            Audit Event Type.  Value is event type id or event type name
                        audit-report --report-type=dim --columns=audit_event_type
--geo-location          Geo location 
                        Example: "El Dorado Hills, California, US", "CH", "Munich,Bayern,DE"
                        audit-report --report-type=dim --columns=geo_location
--ip-address            IP Address
--device-type           Keeper device/application and optional version
                        Example: "Commander", "Web App, 16.3.4"    
                        audit-report --report-type=dim --columns=device_type                     
'''
