import argparse
import json
from typing import Any, Dict, List, Mapping, Optional, Union

from keepersdk.vault import (nsf_folder_conversion, nsf_folder_records, nsf_management,
                             nsf_sharing, vault_record, nsf_common)
from keepersdk.vault.share_management_utils import parse_nsf_share_expiration
from keepersdk.vault.nsf_management import (
    NsfError,
    NsfListRow,
    NsfRecordAddSpec,
    NsfRemovePreviewItem,
    NsfRemoveResult,
)

from . import base
from .record_edit import RecordEditMixin, record_fields_description, ParsedFieldValue
from .. import api, prompt_utils
from ..helpers import report_utils
from ..params import KeeperParams

logger = api.get_logger()

_MASKED_TYPES = frozenset({'password', 'secret', 'pinCode', 'pin_code'})


def _field_values(field: Dict[str, Any]) -> List[Any]:
    """Return a record field's ``value`` as a list."""
    values = field.get('value', [])
    if not isinstance(values, list):
        values = [values]
    return values


def _has_password_value(fields: List[Any]) -> bool:
    """True when any ``password`` field in the record has a non-empty value."""
    return any(isinstance(f, dict) and f.get('type') == 'password' and any(_field_values(f))
               for f in fields)


def _mask_sensitive_fields(fields: List[Any], *, unmask: bool) -> List[Any]:
    """Return a copy of record fields with sensitive values replaced unless ``unmask``."""
    if unmask or not fields:
        return list(fields)
    masked_fields: List[Any] = []
    for f in fields:
        if not isinstance(f, dict):
            masked_fields.append(f)
            continue
        ftype = str(f.get('type', ''))
        if ftype not in _MASKED_TYPES:
            masked_fields.append(f)
            continue
        entry = dict(f)
        entry['value'] = [
            '********' if (val or val == 0) else val
            for val in _field_values(entry)
        ]
        masked_fields.append(entry)
    return masked_fields


def _require_vault(context: KeeperParams):
    base.require_login(context)
    if context.vault is None:
        raise base.CommandError('Vault is not initialized. Login to initialize the vault.')
    return context.vault


def _wrap_nsf(command: str, fn):
    try:
        return fn()
    except NsfError as e:
        raise base.CommandError(str(e)) from e


def _typed_record_to_data(
        record: vault_record.TypedRecord,
        title: str,
        notes: Optional[str]) -> Dict[str, Any]:
    data: Dict[str, Any] = {
        'type': record.record_type,
        'title': title,
        'fields': [
            {'type': f.type, 'label': f.label or '', 'value': list(f.value)}
            for f in record.fields
        ],
    }
    if record.custom:
        data['custom'] = [
            {'type': f.type, 'label': f.label or '', 'value': list(f.value)}
            for f in record.custom
        ]
    if notes:
        data['notes'] = notes
    return data


def _legacy_record_to_data(
        record: vault_record.PasswordRecord,
        title: str,
        notes: Optional[str]) -> Dict[str, Any]:
    data: Dict[str, Any] = {'type': record.get_record_type(), 'title': title, 'fields': []}
    for ftype, val in (
            ('login', record.login),
            ('password', record.password),
            ('url', record.link),
            ('oneTimeCode', record.totp),
    ):
        if val:
            data['fields'].append({'type': ftype, 'value': [val]})
    for cf in record.custom or []:
        data['fields'].append({
            'type': 'text',
            'label': cf.name if hasattr(cf, 'name') else '',
            'value': [cf.value if hasattr(cf, 'value') else str(cf)],
        })
    if notes:
        data['notes'] = notes
    return data


def _access_role_label(access: Dict[str, Any]) -> str:
    if access.get('owner'):
        return 'owner'
    if access.get('can_edit'):
        return 'editor'
    if access.get('can_view') or access.get('can_view_title'):
        return 'viewer'
    return str(access.get('access_type') or '')


class _NsfRecordDataMixin(RecordEditMixin):
    """Build encrypted record JSON payloads for nsf-record-add / nsf-record-update."""

    def build_nsf_record_data(
            self,
            context: KeeperParams,
            record_type: str,
            title: str,
            notes: Optional[str],
            record_fields: List[ParsedFieldValue]) -> Dict[str, Any]:
        notes = self.validate_notes(notes or '')
        if record_type in ('legacy', 'general'):
            record = vault_record.PasswordRecord()
            self.assign_legacy_fields(record, record_fields)
            record.title = title
            record.notes = notes
            return _legacy_record_to_data(record, title, notes)

        rt = context.vault.vault_data.get_record_type_by_name(record_type)
        if not rt:
            raise base.CommandError(f'Record type "{record_type}" cannot be found.')

        record = vault_record.TypedRecord()
        record.record_type = record_type
        for rf in rt.fields:
            ref = rf.type
            if not ref:
                continue
            field = vault_record.TypedField.create_field(ref, rf.label)
            if rf.required is True:
                field.required = True
            record.fields.append(field)
        self.assign_typed_fields(record, record_fields)
        record.title = title
        record.notes = notes
        return _typed_record_to_data(record, title, notes)


def _build_batch_record_data(
        mixin: _NsfRecordDataMixin,
        context: KeeperParams,
        record_type: str,
        title: str,
        notes: Optional[str],
        raw_fields: Union[Mapping[str, Any], List[str], None],
) -> Optional[Dict[str, Any]]:
    if raw_fields is None:
        return None
    if isinstance(raw_fields, Mapping):
        return None
    record_fields: List[ParsedFieldValue] = []
    for field in raw_fields:
        if not isinstance(field, str):
            raise base.CommandError('Batch record fields must be strings or a field object')
        parsed = RecordEditMixin.parse_field(field)
        if parsed.type == 'file':
            raise base.CommandError(
                'File attachments are not supported in nsf-record-add batch mode')
        record_fields.append(parsed)
    return mixin.build_nsf_record_data(context, record_type, title, notes, record_fields)


def _load_nsf_record_add_batch_specs(
        mixin: _NsfRecordDataMixin,
        context: KeeperParams,
        batch_path: str,
) -> List[NsfRecordAddSpec]:
    try:
        with open(batch_path, 'r', encoding='utf-8') as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise base.CommandError(f'Unable to read batch file: {exc}') from exc
    except json.JSONDecodeError as exc:
        raise base.CommandError(f'Invalid JSON in batch file: {exc}') from exc

    if not isinstance(payload, list):
        raise base.CommandError('Batch file must contain a JSON array of record definitions')
    if not payload:
        raise base.CommandError('Batch file must contain at least one record definition')

    specs: List[NsfRecordAddSpec] = []
    for index, entry in enumerate(payload, start=1):
        if not isinstance(entry, dict):
            raise base.CommandError(f'Batch record #{index} must be a JSON object')
        title = entry.get('title')
        record_type = entry.get('record_type') or entry.get('type')
        if not title:
            raise base.CommandError(f'Batch record #{index} is missing title')
        if not record_type:
            raise base.CommandError(f'Batch record #{index} is missing record_type')

        notes = entry.get('notes')
        raw_fields = entry.get('fields')
        record_data = entry.get('record_data')
        field_map = raw_fields if isinstance(raw_fields, Mapping) else None
        if record_data is None and isinstance(raw_fields, list):
            record_data = _build_batch_record_data(
                mixin, context, record_type, title, notes, raw_fields)
        specs.append(NsfRecordAddSpec(
            title=title,
            record_type=record_type,
            folder_uid=entry.get('folder_uid') or entry.get('folder'),
            fields=field_map,
            notes=notes,
            record_data=record_data,
        ))
    return specs


class NsfListCommand(base.ArgparseCommand):
    
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-list',
            description='List NSF folders and records',
        )
        NsfListCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('--folders', action='store_true', help='Show only folders')
        parser.add_argument('--records', action='store_true', help='Show only records')
        parser.add_argument(
            '--format', dest='format', choices=['table', 'csv', 'json'], default='table',
        )
        parser.add_argument(
            '--output', dest='output', type=str,
            help='Path to output file (ignored for table format)',
        )

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        show_folders = kwargs.get('folders', False)
        show_records = kwargs.get('records', False)
        fmt = kwargs.get('format', 'table')
        if not show_folders and not show_records:
            show_folders = show_records = True

        def _run():
            return nsf_management.list_nsf_items(
                vault,
                include_folders=show_folders,
                include_records=show_records,
            )

        rows_data: List[NsfListRow] = _wrap_nsf('nsf-list', _run)
        if not rows_data:
            if show_folders and show_records:
                logger.info('No NSF folders or records found. Run sync-down first.')
            elif show_folders:
                logger.info('No NSF folders found.')
            else:
                logger.info('No NSF records found.')
            return

        table = []
        if fmt in ('json', 'csv'):
            headers = ['Item Type', 'UID', 'Title', 'Type', 'Description', 'Parent/Folder']
            for r in rows_data:
                table.append([r.item_type, r.uid, r.title, r.record_type, r.description, r.parent_or_folder])
        else:
            headers = ['Item Type', 'UID', 'Title', 'Type', 'Description']
            for r in rows_data:
                table.append([r.item_type, r.uid, r.title, r.record_type, r.description])
        if fmt != 'json':
            headers = [report_utils.field_to_title(x) for x in headers]
        return report_utils.dump_report_data(
            table, headers, fmt=fmt, filename=kwargs.get('output'),
            row_number=True, column_width=40,
        )


class NsfGetCommand(base.ArgparseCommand):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-get',
            description='Get details of an NSF record or folder by UID or title',
        )
        NsfGetCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('uid', type=str, help='Record UID, folder UID, or title')
        parser.add_argument(
            '--format', dest='format', choices=['detail', 'json'], default='detail',
            help='Output format: detail (default) or json',
        )
        parser.add_argument(
            '--verbose', '-v', dest='verbose', action='store_true',
            help='Show full permission breakdown for each accessor',
        )
        parser.add_argument(
            '--unmask', dest='unmask', action='store_true',
            help='Reveal masked field values (passwords, secrets)',
        )
        parser.add_argument(
            '--show-inherited', dest='show_inherited', action='store_true',
            help='Include inherited permission entries in the accessor list',
        )
        parser.add_argument(
            '--show-denied', dest='show_denied', action='store_true',
            help='Include denied-access permission entries in the accessor list',
        )

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        uid = (kwargs.get('uid') or '').strip()
        if not uid:
            raise base.CommandError('UID parameter is required')

        fmt = kwargs.get('format') or 'detail'
        verbose = kwargs.get('verbose', False)
        unmask = kwargs.get('unmask', False)
        show_inherited = kwargs.get('show_inherited', False)
        show_denied = kwargs.get('show_denied', False)

        def _run():
            return nsf_management.get_nsf_item(vault, uid, show_inherited=show_inherited, show_denied=show_denied)

        detail = _wrap_nsf('nsf-get', _run)
        if detail.get('item_type') == 'folder':
            if fmt == 'json':
                self._print_folder_json(detail, verbose, show_inherited, show_denied)
            else:
                self._print_folder_detail(detail, verbose, show_inherited, show_denied)
            return

        if unmask:
            logger.warning(
                'nsf-get: --unmask was requested for record %s; '
                'sensitive values are printed to stdout only.',
                detail.get('record_uid', uid),
            )
        if fmt == 'json':
            self._print_record_json(vault, detail, verbose, unmask, show_inherited, show_denied)
        else:
            self._print_record_detail(detail, verbose, unmask, show_inherited, show_denied)

        record_uid = detail.get('record_uid')
        caep = vault.client_audit_event_plugin()
        if caep and record_uid:
            caep.schedule_audit_event('open_record', record_uid=record_uid)
            if unmask and _has_password_value(detail.get('fields') or []):
                caep.schedule_audit_event('revealed_password', record_uid=record_uid)

    @staticmethod
    def _print_folder_detail(
            detail: Dict[str, Any],
            verbose: bool,
            show_inherited: bool,
            show_denied: bool) -> None:
        logger.info('')
        logger.info('{0:>25s}: {1}'.format('NSF Folder UID', detail.get('nsf_folder_uid', '')))
        logger.info('{0:>25s}: {1}'.format('Name', detail.get('name', '')))
        if detail.get('parent_uid'):
            parent_display = detail.get('parent_uid', '')
            if detail.get('parent_name'):
                parent_display = f"{detail['parent_name']} ({detail['parent_uid']})"
            logger.info('{0:>25s}: {1}'.format('Parent', parent_display))
        NsfGetCommand._print_folder_access(
            detail.get('access') or {},
            verbose,
            owner_username=detail.get('owner_username'),
            owner_account_uid=detail.get('owner_account_uid'),
            show_inherited=show_inherited,
            show_denied=show_denied,
        )

    @staticmethod
    def _print_folder_json(
            detail: Dict[str, Any],
            verbose: bool,
            show_inherited: bool,
            show_denied: bool) -> None:
        fo = {
            'nsf_folder_uid': detail.get('nsf_folder_uid'),
            'name': detail.get('name'),
        }
        if detail.get('parent_uid'):
            fo['parent_uid'] = detail.get('parent_uid')
            if detail.get('parent_name'):
                fo['parent_name'] = detail.get('parent_name')
        if detail.get('owner_username'):
            fo['owner'] = detail['owner_username']
        access = detail.get('access') or {}
        for fr in access.get('results') or []:
            if not fr.get('success'):
                continue
            accessors = [
                a for a in (fr.get('accessors') or [])
                if (show_inherited or not a.get('inherited'))
                and (show_denied or not a.get('denied_access'))
            ]
            if accessors:
                owner_username = detail.get('owner_username')
                owner_account_uid = detail.get('owner_account_uid')
                if verbose:
                    fo['accessors'] = accessors
                else:
                    fo['accessors'] = [
                        {
                            'username': a.get('username'),
                            'role': nsf_common.folder_access_role_label(
                                a, owner_username, owner_account_uid),
                            'inherited': bool(a.get('inherited')),
                            'denied_access': bool(a.get('denied_access')),
                        }
                        for a in accessors
                    ]
        logger.info(json.dumps(fo, indent=2))

    @staticmethod
    def _print_folder_access(
            access: Dict[str, Any],
            verbose: bool,
            owner_username: Optional[str] = None,
            owner_account_uid: Optional[str] = None,
            show_inherited: bool = False,
            show_denied: bool = False) -> None:
        for fr in access.get('results') or []:
            if not fr.get('success'):
                err = fr.get('error') or {}
                logger.warning('  Access error: %s — %s', err.get('status'), err.get('message'))
                continue
            accessors = [
                a for a in (fr.get('accessors') or [])
                if (show_inherited or not a.get('inherited'))
                and (show_denied or not a.get('denied_access'))
            ]
            if not accessors:
                continue
            logger.info('')
            logger.info('{0:>25s}:'.format('Folder Access'))
            for a in accessors:
                label = a.get('username', '') or a.get('accessor_uid', '')
                role = nsf_common.folder_access_role_label(
                    a, owner_username, owner_account_uid)
                logger.info('{0:>25s}: {1}'.format(label, role))
                if a.get('inherited'):
                    logger.info('{0:>25s}: Yes'.format('Inherited'))
                if a.get('denied_access'):
                    logger.info('{0:>25s}: Yes'.format('Denied Access'))
                if verbose and a.get('permissions'):
                    logger.info('{0:>25s}: {1}'.format('', json.dumps(a.get('permissions', {}))))

    def _print_record_detail(
            self,
            detail: Dict[str, Any],
            verbose: bool,
            unmask: bool,
            show_inherited: bool,
            show_denied: bool) -> None:
        record_uid = detail.get('record_uid', '')
        logger.info('')
        logger.info('{0:>20s}: {1}'.format('UID', record_uid))
        logger.info('{0:>20s}: {1}'.format('Type', detail.get('type') or ''))
        if detail.get('title'):
            logger.info('{0:>20s}: {1}'.format('Title', detail['title']))
        if detail.get('folder'):
            logger.info('{0:>20s}: {1}'.format('Folder', detail['folder']))

        fields = _mask_sensitive_fields(detail.get('fields') or [], unmask=unmask)
        for label, key in (('Login', 'login'), ('Password', 'password'), ('URL', 'url')):
            val = self._extract_field_value(fields, key)
            if val:
                logger.info('{0:>20s}: {1}'.format(label, val))

        shown = {'login', 'password', 'url'}
        for f in fields:
            if not isinstance(f, dict):
                continue
            ftype = f.get('type', '')
            if ftype in shown:
                continue
            label = f.get('label') or ftype.replace('_', ' ').title()
            values = f.get('value', [])
            if not isinstance(values, list):
                values = [values]
            for val in values:
                if not val and val != 0:
                    continue
                if isinstance(val, dict):
                    dval = ', '.join(f'{k}: {v}' for k, v in val.items() if v)
                else:
                    dval = str(val)
                logger.info('{0:>20s}: {1}'.format(label, dval))

        notes = detail.get('notes') or ''
        if notes:
            for i, line in enumerate(notes.split('\n')):
                logger.info('{0:>21s} {1}'.format('Notes:' if i == 0 else '', line.strip()))

        self._print_record_permissions(
            detail.get('record_accesses') or [], verbose, show_inherited, show_denied)

    def _print_record_json(
            self,
            vault,
            detail: Dict[str, Any],
            verbose: bool,
            unmask: bool,
            show_inherited: bool,
            show_denied: bool) -> None:
        ro: Dict[str, Any] = {
            'record_uid': detail.get('record_uid'),
            'title': detail.get('title'),
            'type': detail.get('type'),
            'version': detail.get('version'),
            'revision': detail.get('revision'),
        }
        if detail.get('folder'):
            ro['folder'] = detail['folder']
        if detail.get('fields'):
            ro['fields'] = _mask_sensitive_fields(detail['fields'], unmask=unmask)
        if detail.get('notes'):
            ro['notes'] = detail['notes']

        accesses = [
            a for a in (detail.get('record_accesses') or [])
            if (show_inherited or not a.get('inherited'))
            and (show_denied or not a.get('denied_access'))
        ]
        if accesses:
            ro['user_permissions'] = [
                {
                    'username': a.get('accessor_name') or a.get('access_type_uid', ''),
                    'owner': a.get('owner', False),
                    'editable': a.get('can_edit', False),
                    'role': nsf_common.access_role_label(a),
                    'inherited': bool(a.get('inherited')),
                    'denied_access': bool(a.get('denied_access')),
                    **({flag: a.get(flag) for flag in (
                        'can_view_title', 'can_edit', 'can_view', 'can_list_access',
                        'can_update_access', 'can_delete',
                    )} if verbose else {}),
                }
                for a in accesses
            ]
        logger.info(json.dumps(ro, indent=2))

    @staticmethod
    def _extract_field_value(fields: List[Any], field_type: str) -> str:
        for f in fields:
            if not isinstance(f, dict) or f.get('type', '') != field_type:
                continue
            values = f.get('value', [])
            if not isinstance(values, list):
                values = [values]
            for val in values:
                if val:
                    if isinstance(val, dict):
                        return ', '.join(f'{k}: {v}' for k, v in val.items() if v)
                    return str(val)
        return ''

    @staticmethod
    def _print_record_permissions(
            accesses: List[Dict[str, Any]],
            verbose: bool,
            show_inherited: bool = False,
            show_denied: bool = False) -> None:
        accesses = [
            a for a in accesses
            if (show_inherited or not a.get('inherited'))
            and (show_denied or not a.get('denied_access'))
        ]
        if not accesses:
            return
        logger.info('')
        logger.info('User Permissions:')
        for a in accesses:
            accessor = a.get('accessor_name') or a.get('access_type_uid', '')
            logger.info('')
            logger.info('  User: ' + accessor)
            if a.get('owner'):
                logger.info('  Owner: Yes')
            else:
                logger.info('  Role: ' + nsf_common.access_role_label(a))
            can_edit = a.get('can_edit', False)
            can_share = a.get('can_approve_access', False) or a.get('can_update_access', False)
            logger.info('  Shareable: ' + ('Yes' if can_share else 'No'))
            logger.info('  Read-Only: ' + ('Yes' if not can_edit else 'No'))
            if a.get('inherited'):
                logger.info('  Inherited: Yes')
            if a.get('denied_access'):
                logger.info('  Denied Access: Yes')
            if verbose:
                logger.info(f'  {"Permission":<20}  Value')
                logger.info(f'  {"-"*20}  -----')
                for flag in (
                        'can_view_title', 'can_edit', 'can_view', 'can_list_access',
                        'can_update_access', 'can_delete', 'can_change_ownership',
                ):
                    logger.info(f'  {flag:<20}  {"Y" if a.get(flag) else "N"}')


class NsfRecordAddCommand(base.ArgparseCommand, _NsfRecordDataMixin):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-record-add',
            description='Add a record to NSF',
        )
        NsfRecordAddCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('--syntax-help', dest='syntax_help', action='store_true',
                        help='Display help on field parameters.')
        parser.add_argument('-f', '--force', dest='force', action='store_true', help='ignore warnings')
        parser.add_argument('-t', '--title', dest='title', type=str, help='record title')
        parser.add_argument('-rt', '--record-type', dest='record_type', type=str, help='record type')
        parser.add_argument('-n', '--notes', dest='notes', type=str, help='record notes')
        parser.add_argument('--folder', dest='folder_uid', metavar='FOLDER', type=str,
                        help='folder name or UID to store record')
        parser.add_argument(
            '--batch-file', dest='batch_file', metavar='FILE', type=str,
            help='JSON file containing up to 1000 NSF records per API batch',
        )
        parser.add_argument('fields', nargs='*', type=str,
                        help='load record type data from strings with dot notation')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        if kwargs.get('syntax_help'):
            prompt_utils.output_text(record_fields_description)
            return

        batch_file = kwargs.get('batch_file')
        if batch_file:
            return self._execute_batch(context, vault, batch_file, kwargs.get('force') is True)

        title = kwargs.get('title')
        if not title:
            raise base.CommandError('Title parameter is required.')
        record_type = kwargs.get('record_type')
        if not record_type:
            raise base.CommandError('Record type parameter is required.')

        record_fields: List[ParsedFieldValue] = []
        add_attachments: List[ParsedFieldValue] = []
        for field in kwargs.get('fields', []):
            parsed = RecordEditMixin.parse_field(field)
            if parsed.type == 'file':
                add_attachments.append(parsed)
            else:
                record_fields.append(parsed)

        self.warnings.clear()
        data = self.build_nsf_record_data(
            context, record_type, title, kwargs.get('notes'), record_fields)

        if self.warnings:
            for w in self.warnings:
                logger.warning(w)
            if not kwargs.get('force'):
                return

        if add_attachments:
            logger.warning(
                'File attachments are not yet supported in nsf-record-add. '
                'Use record-add for attachment support.')
            if not kwargs.get('force'):
                return

        folder_uid = kwargs.get('folder_uid')
        if folder_uid:
            resolved = nsf_management.resolve_nsf_folder_uid(vault, folder_uid)
            if resolved is None or resolved == '':
                raise base.CommandError(f'No such NSF folder: {folder_uid}')
            folder_uid = resolved

        def _run():
            return nsf_management.create_nsf_record(
                vault,
                title=title,
                record_type=record_type,
                folder_uid=folder_uid,
                record_data=data,
            )

        result = _wrap_nsf('nsf-record-add', _run)
        logger.info('NSF record created: %s', result.record_uid)
        return result.record_uid

    def _execute_batch(
            self,
            context: KeeperParams,
            vault,
            batch_file: str,
            force: bool) -> List[str]:
        specs = _load_nsf_record_add_batch_specs(self, context, batch_file)
        if self.warnings:
            for w in self.warnings:
                logger.warning(w)
            if not force:
                return []

        def _run():
            return nsf_management.create_nsf_records(vault, specs)

        results = _wrap_nsf('nsf-record-add', _run)
        created: List[str] = []
        failed = 0
        for result in results:
            if result.success:
                created.append(result.record_uid)
                logger.info('NSF record created: %s (%s)', result.record_uid, result.status)
            else:
                failed += 1
                logger.warning(
                    'NSF record add failed: %s (%s)',
                    result.record_uid,
                    result.message or result.status,
                )
        logger.info(
            'NSF batch add complete: %d created, %d failed, %d total',
            len(created),
            failed,
            len(results),
        )
        if failed and not created:
            raise base.CommandError('All NSF records in the batch failed to create')
        return created


class NsfRecordUpdateCommand(base.ArgparseCommand, _NsfRecordDataMixin):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-record-update',
            description='Update an NSF record',
        )
        NsfRecordUpdateCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('--syntax-help', dest='syntax_help', action='store_true',
                        help='Display help on field parameters.')
        parser.add_argument('-f', '--force', dest='force', action='store_true', help='ignore warnings')
        parser.add_argument('-t', '--title', dest='title', type=str, help='modify record title')
        parser.add_argument('-rt', '--record-type', dest='record_type', type=str, help='record type')
        parser.add_argument('-n', '--notes', dest='notes', type=str, help='modify record notes')
        parser.add_argument('-r', '--record', dest='record_uids', metavar='RECORD', type=str,
                        action='append', help='record UID or title')
        parser.add_argument('fields', nargs='*', type=str,
                        help='load record type data from strings with dot notation')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        if kwargs.get('syntax_help'):
            prompt_utils.output_text(record_fields_description)
            return

        record_uids = kwargs.get('record_uids') or []
        if not record_uids:
            raise base.CommandError('Record UID is required (use -r or --record)')

        record_type = kwargs.get('record_type')
        if record_type and record_type not in ('legacy', 'general'):
            rt = vault.vault_data.get_record_type_by_name(record_type)
            if not rt:
                raise base.CommandError(f'Record type "{record_type}" cannot be found.')

        fields: Dict[str, Any] = {}
        for spec in [f.strip() for f in kwargs.get('fields', []) if f.strip()]:
            try:
                parsed = RecordEditMixin.parse_field(spec)
                if parsed.type in fields:
                    existing = fields[parsed.type]
                    fields[parsed.type] = (
                        ([existing] if not isinstance(existing, list) else existing) + [parsed.value]
                    )
                else:
                    fields[parsed.type] = parsed.value
            except ValueError as e:
                raise base.CommandError(f'Invalid field specification: {e}') from e

        title = kwargs.get('title')
        notes = kwargs.get('notes')

        for identifier in record_uids:
            def _run(uid=identifier):
                return nsf_management.update_nsf_record(
                    vault,
                    uid,
                    title=title,
                    record_type=record_type,
                    fields=fields or None,
                    notes=notes,
                )

            result = _wrap_nsf('nsf-record-update', _run)
            logger.info('NSF record updated: %s (%s)', result.record_uid, result.status)


def _record_title_from_vault(vault, record_uid: str) -> str:
    entry = vault.nsf_data.get_record(record_uid) if vault.nsf_data else None
    if entry and entry.decrypted_data:
        try:
            payload = json.loads(entry.decrypted_data)
            if isinstance(payload, dict) and payload.get('title'):
                return str(payload['title'])
        except json.JSONDecodeError:
            pass
    return record_uid


def _folder_name_from_vault(vault, folder_uid: str) -> str:
    if vault.nsf_data:
        folder = vault.nsf_data.get_folder(folder_uid)
        if folder and folder.name:
            return folder.name
    return folder_uid


def _print_remove_preview_items(
        vault,
        items: List[NsfRemovePreviewItem],
        *,
        item_label: str,
        operation: str,
        name_fn,
        quiet: bool = False) -> bool:
    """Print preview lines. Returns True if any error."""
    any_error = False
    for pr in items:
        name = name_fn(vault, pr.item_uid)
        if pr.error:
            any_error = True
            logger.error(
                f"  {name} [{pr.item_uid}]: "
                f"{pr.error.get('code', '')} — {pr.error.get('message', '')}"
            )
        else:
            action = 'permanently deleted' if operation == 'delete-permanent' else operation
            logger.info(f"\nThe following {item_label} will be {action}:")
            logger.info(f"  {name} [{pr.item_uid}]")
            if pr.impact and not quiet:
                parts = []
                for key, label in (
                        ('folders_count', 'sub-folder(s)'),
                        ('records_count', 'record(s)'),
                        ('affected_users_count', 'user(s)'),
                        ('affected_teams_count', 'team(s)'),
                ):
                    count = pr.impact.get(key, 0)
                    if count:
                        parts.append(f"{count} {label}")
                if parts:
                    logger.info(f"  This will affect: {', '.join(parts)}")
                for w in pr.impact.get('warnings') or []:
                    logger.info(f"  Warning: {w}")
    return any_error


def _confirm_removal(prompt: str, force: bool) -> bool:
    if force:
        return True
    return prompt_utils.user_choice(prompt, 'yn', default='n') in ('y', 'yes')




class NsfConvertCommand(base.ArgparseCommand):
    """Permanently convert classic records to the NSF permission model."""

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-convert',
            description='Permanently convert owned classic records to NSF records.',
        )
        parser.add_argument(
            'records', nargs='+',
            help='Classic record UID(s) to convert (batches of up to 100 are sent automatically)',
        )
        parser.add_argument(
            '--folder', dest='folder',
            help='Existing NSF destination folder UID/name; omitted means NSF root',
        )
        parser.add_argument(
            '-f', '--force', dest='force', action='store_true',
            help='Skip permanent-conversion confirmation',
        )
        super().__init__(parser)

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        record_uids = kwargs.get('records') or []
        folder = kwargs.get('folder')
        # Validate the destination before asking for confirmation.
        destination_uid = _wrap_nsf(
            'nsf-convert', lambda: nsf_management.resolve_nsf_conversion_destination(vault, folder))
        if not kwargs.get('force'):
            logger.warning(
                'WARNING: Conversion is permanent. Classic shared-folder membership '
                'and additional classic folder placements are not retained.')
            if destination_uid and destination_uid != folder:
                logger.info('Destination: %s (%s)', folder, destination_uid)
            else:
                logger.info('Destination: %s', destination_uid or 'NSF root')
            for uid in record_uids:
                logger.info('  %s', uid)
            if not _confirm_removal('Continue with permanent conversion?', False):
                logger.info('Conversion cancelled.')
                return

        results = _wrap_nsf(
            'nsf-convert',
            lambda: nsf_management.convert_classic_records_to_nsf(
                vault, record_uids, folder_identifier=destination_uid or None))
        for result in results:
            if result.success:
                logger.info("Classic record '%s' converted to an NSF record.", result.record_uid)
            elif result.outcome_uncertain:
                logger.warning(
                    "Conversion outcome for '%s' is uncertain: %s (status: %s). "
                    "Refresh the vault and verify the record before retrying.",
                    result.record_uid, result.message, result.status)
            elif result.skipped:
                logger.warning("Classic record '%s' skipped: %s", result.record_uid, result.message)
            else:
                logger.error(
                    "Classic record '%s' was not converted: %s (status: %s)",
                    result.record_uid, result.message, result.status)
        for result in results:
            if result.refresh_warning:
                logger.warning('%s', result.refresh_warning)
                break
        logger.info(
            'Conversion complete: %d confirmed converted, %d uncertain, %d failed, %d skipped.',
            sum(1 for r in results if r.success),
            sum(1 for r in results if r.outcome_uncertain),
            sum(1 for r in results if not r.success and not r.outcome_uncertain and not r.skipped),
            sum(1 for r in results if r.skipped),
        )


class NsfConvertFolderCommand(base.ArgparseCommand):
    """Convert a Classic folder tree to NSF folders."""

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-convert-folder',
            description='Convert a Classic folder tree and its records to NSF folders.',
        )
        parser.add_argument(
            'source', nargs='+', help='Classic folder UID, unique name, or full path (names may contain spaces)')
        parser.add_argument(
            '--folder', help='Existing NSF destination folder UID or unique name; omitted means NSF root')
        parser.add_argument(
            '--dry-run', action='store_true', help='Show the conversion plan without changing the vault')
        parser.add_argument(
            '--retry', action='store_true',
            help='Offer matching NSF folders from an earlier partial conversion')
        parser.add_argument(
            '-f', '--force', action='store_true',
            help='Skip conversion and source-deletion confirmations')
        super().__init__(parser)

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        if kwargs.get('retry') and kwargs.get('force'):
            raise base.CommandError('--retry cannot be combined with --force.')
        vault.sync_down()
        source = _wrap_nsf(
            'nsf-convert-folder',
            lambda: nsf_folder_conversion.resolve_classic_folder_reference(
                vault, ' '.join(kwargs['source']) if isinstance(kwargs['source'], list) else kwargs['source']))
        destination_uid = _wrap_nsf(
            'nsf-convert-folder',
            lambda: nsf_folder_conversion.resolve_nsf_folder_reference(vault, kwargs.get('folder')))
        plan = _wrap_nsf(
            'nsf-convert-folder',
            lambda: nsf_folder_conversion.plan_classic_folder_to_nsf(
                vault, source.folder_uid, destination_uid or None, retry=kwargs.get('retry', False)))

        logger.info('Classic-to-NSF folder conversion preview')
        logger.warning(
            'Record conversion is permanent. The Classic source tree is deleted only after full verification.')
        logger.info('Source: %s (%s)', nsf_folder_conversion.sanitize_for_display(source.name), source.folder_uid)
        destination_path = nsf_folder_conversion.get_nsf_folder_path(vault, plan.destination_uid)
        destination_label = (f'{destination_path} ({plan.destination_uid})'
                             if plan.destination_uid else 'NSF root')
        logger.info('Destination: %s', destination_label)
        if plan.destination_access:
            logger.warning('Destination access that converted items may inherit:')
            for access in plan.destination_access:
                accessor = access.get('username') or access.get('accessor_uid') or ''
                logger.info('  %s: %s — %s%s', access.get('access_type', '').removeprefix('AT_').lower(),
                            nsf_folder_conversion.sanitize_for_display(accessor), access.get('role', ''),
                            ' (inherited)' if access.get('inherited') else ' (direct)')
        logger.info('Folders: %d; records: %d; PAM records skipped: %d',
                    len(plan.folders), len(plan.record_uids), len(plan.skipped_pam_record_uids))
        for entry in plan.folders:
            parent = entry.target_parent_source_uid or plan.destination_uid or 'NSF root'
            logger.info('  %s (%s) -> parent %s; depth %d; records %d',
                        nsf_folder_conversion.sanitize_for_display(entry.name), entry.source_uid,
                        parent, entry.target_depth, len(entry.record_uids))
        if plan.skipped_pam_record_uids:
            logger.warning('PAM records will remain in the Classic source: %s',
                           ', '.join(plan.skipped_pam_record_uids))
        if kwargs.get('dry_run'):
            return

        if plan.retry:
            used = set()
            for entry in plan.folders:
                candidates = [uid for uid in nsf_folder_conversion.get_classic_folder_retry_candidates(
                    vault, plan, entry.source_uid) if uid not in used]
                if not candidates:
                    continue
                logger.info('Matching NSF folders for %s (%s):', entry.name, entry.source_uid)
                for index, uid in enumerate(candidates, 1):
                    folder = vault.nsf_data.get_folder(uid)
                    logger.info('  %d. %s (%s)', index,
                                nsf_folder_conversion.get_nsf_folder_path(vault, uid) or folder.name, uid)
                answer = input('Enter number, 0 to create new, or q to cancel: ').strip()
                if answer.casefold() == 'q':
                    logger.info('Conversion cancelled.')
                    return
                if answer == '0':
                    continue
                if not answer.isdigit() or int(answer) < 1 or int(answer) > len(candidates):
                    raise base.CommandError('Invalid retry selection; conversion cancelled.')
                entry.reuse_folder_uid = candidates[int(answer) - 1]
                used.add(entry.reuse_folder_uid)

        if not kwargs.get('force') and not prompt_utils.user_choice(
                'Proceed with Classic folder conversion?', 'yn', default='n') in ('y', 'yes'):
            logger.info('Conversion cancelled.')
            return
        plan = _wrap_nsf(
            'nsf-convert-folder',
            lambda: nsf_folder_conversion.convert_classic_folder_to_nsf(vault, plan))
        if not plan.complete:
            logger.warning('Conversion is incomplete. The Classic source was retained; no rollback was attempted.')
            logger.info('Records confirmed in NSF: %d', len(plan.confirmed_record_uids))
            for uid in plan.confirmed_record_uids:
                logger.info('  %s', uid)
            logger.info('Records still in Classic: %d', len(plan.classic_record_uids))
            for uid in plan.classic_record_uids:
                logger.info('  %s', uid)
            logger.info('Records with unconfirmed conversion result: %d', len(plan.unconfirmed_record_uids))
            for uid in plan.unconfirmed_record_uids:
                logger.info('  %s', uid)
            for issue in plan.issues:
                logger.warning('  - %s', issue)
            return

        logger.info('Conversion complete: %d record(s) converted, %d folder(s) created, %d folder(s) reused.',
                    plan.converted_records, len(plan.folders) - plan.reused_folders, plan.reused_folders)
        if plan.skipped_pam_record_uids:
            logger.info('Classic source retained because PAM records were skipped.')
            return
        if not kwargs.get('force') and not prompt_utils.user_choice(
                'Conversion succeeded. Delete the Classic source tree?', 'yn', default='n') in ('y', 'yes'):
            logger.info('Classic source retained.')
            return
        plan = _wrap_nsf('nsf-convert-folder',
                         lambda: nsf_folder_conversion.delete_classic_folder_after_nsf_conversion(vault, plan))
        logger.info('Classic source tree deleted.' if plan.source_deleted else
                    'WARNING: Classic source tree could not be confirmed deleted.')

class NsfRecordDetailsCommand(base.ArgparseCommand):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-record-details',
            description='Get NSF record metadata (title, type, revision) using v3 API',
        )
        NsfRecordDetailsCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('record_uids', nargs='+', type=str,
                        help='Record UIDs or titles')
        parser.add_argument(
            '--format', dest='format', choices=['table', 'json'], default='table',
            help='Output format (default: table)',
        )

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        identifiers = kwargs.get('record_uids') or []
        fmt = kwargs.get('format', 'table')

        def _run():
            return nsf_management.get_nsf_record_details(vault, identifiers)

        result = _wrap_nsf('nsf-record-details', _run)
        if fmt == 'json':
            logger.info(json.dumps(result, indent=2))
            return

        for record in result.get('data', []):
            logger.info('Record UID: %s', record['record_uid'])
            logger.info('  Title: %s', record['title'])
            logger.info('  Type: %s', record.get('type', 'Unknown'))
            logger.info('  Version: %s', record.get('version', 0))
            logger.info('  Revision: %s', record.get('revision', 0))
            logger.info('')
        forbidden = result.get('forbidden_records') or []
        if forbidden:
            logger.warning('Forbidden records: %d', len(forbidden))
            for uid in forbidden:
                logger.warning('  %s', uid)
        logger.info('Total records retrieved: %d', len(result.get('data', [])))


class NsfMkdirCommand(base.ArgparseCommand):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-mkdir',
            description='Create a new NSF folder using v3 API',
        )
        NsfMkdirCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('folder', type=str,
                        help='Folder name (use "//" to embed a literal "/" in the name)')
        parser.add_argument('--color', type=str,
                        choices=['none', 'red', 'orange', 'yellow', 'green', 'blue', 'gray'],
                        help='Folder color')
        parser.add_argument('--no-inherit', dest='no_inherit_permissions', action='store_true',
                        help='Do not inherit parent folder permissions')

    @staticmethod
    def _parse_path(folder_path: str) -> List[str]:
        """Split *folder_path* into segment names (``//`` → literal ``/`` in a name)."""
        sentinel = '\x00'
        collapsed = folder_path.replace('//', sentinel)
        raw_segments = collapsed.split('/')
        segments = []
        for raw in raw_segments:
            name = raw.replace(sentinel, '/').strip()
            if name:
                segments.append(name)
        if not segments:
            raise base.CommandError('Invalid folder name')
        return segments

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        folder_path = (kwargs.get('folder') or '').strip()
        if not folder_path:
            raise base.CommandError('Folder name is required')

        color = kwargs.get('color')
        inherit_permissions = not kwargs.get('no_inherit_permissions', False)

        parent_uid = None
        current_folder = context.current_folder
        if current_folder and nsf_management.is_nsf_folder(vault, current_folder):
            parent_uid = current_folder

        segments = self._parse_path(folder_path)
        last_idx = len(segments) - 1
        created_uid: Optional[str] = None

        for idx, segment in enumerate(segments):
            is_leaf = idx == last_idx
            existing = nsf_management.find_nsf_child_folder(vault, segment, parent_uid)
            if existing:
                if is_leaf:
                    logger.warning('nsf-mkdir: Folder "%s" already exists', segment)
                    return existing
                parent_uid = existing
                continue

            seg_color = color if is_leaf else None
            seg_inherit = inherit_permissions if is_leaf else True

            def _run(name=segment, parent=parent_uid, seg_color=seg_color, seg_inherit=seg_inherit):
                return nsf_management.create_nsf_folder(
                    vault,
                    name,
                    parent_uid=parent,
                    color=seg_color,
                    inherit_permissions=seg_inherit,
                )

            result = _wrap_nsf('nsf-mkdir', _run)
            created_uid = result.folder_uid
            parent_uid = created_uid

        if created_uid:
            logger.info('NSF folder created: %s', created_uid)
        return created_uid


class NsfRndirCommand(base.ArgparseCommand):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-rndir',
            description='Rename or recolor an NSF folder',
        )
        NsfRndirCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('-n', '--name', dest='folder_name', action='store', metavar='NAME',
                        help='folder new name')
        parser.add_argument('--color', type=str,
                        choices=['none', 'red', 'orange', 'yellow', 'green', 'blue', 'gray'],
                        help='folder color')
        parser.add_argument('-q', '--quiet', dest='quiet', action='store_true',
                        help='suppress success message')
        parser.add_argument('folder', nargs='?', type=str, help='folder path or UID')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        folder_arg = kwargs.get('folder')
        if not folder_arg:
            raise base.CommandError('Enter the path or UID of existing folder.')

        new_name = kwargs.get('folder_name')
        color = kwargs.get('color')
        if new_name is not None:
            new_name = new_name.strip()
            if not new_name:
                raise base.CommandError('Folder name cannot be empty')
        if new_name is None and color is None:
            raise base.CommandError('New folder name and/or color parameters are required.')
        
        display = _folder_name_from_vault(vault, folder_arg)

        def _run():
            return nsf_management.update_nsf_folder(
                vault, folder_arg, folder_name=new_name, color=color)

        result = _wrap_nsf('nsf-rndir', _run)
        if not kwargs.get('quiet'):
            if new_name:
                logger.info('Folder "%s" has been renamed to "%s"', display, new_name)
            elif color:
                logger.info('Folder "%s" color has been updated', display)
            else:
                logger.info('Folder "%s" has been updated', display)


class NsfMvCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-move',
            description='Move an NSF record or folder to another NSF folder',
        )
        NsfMvCommand.add_arguments_to_parser(parser)
        super().__init__(parser)

    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            'source',
            type=str,
            help='NSF record UID/title or folder UID/name to move',
        )
        parser.add_argument(
            'destination',
            type=str,
            help='Destination NSF folder UID/name, or root / My Drive',
        )

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        source = (kwargs.get('source') or '').strip()
        destination = (kwargs.get('destination') or '').strip()

        if not source:
            raise base.CommandError('Source record/folder is required')
        if not destination:
            raise base.CommandError('Destination folder is required')

        folder_uid = nsf_management.resolve_nsf_folder_uid(vault, source)
        record_uid = nsf_management.resolve_nsf_record_uid(vault, source)
        if folder_uid and record_uid:
            raise base.CommandError(
                f'Source "{source}" matches both an NSF folder and record. '
                'Use the UID directly to disambiguate.'
            )
        if folder_uid:
            item_type = 'folder'
        elif record_uid:
            item_type = 'record'
        else:
            raise base.CommandError(f'NSF record or folder not found: {source}')

        if item_type == 'folder':
            result = _wrap_nsf(
                'nsf-move',
                lambda: nsf_management.move_nsf_folder(
                    vault,
                    source,
                    destination,
                ),
            )
            logger.info(
                "Moved NSF folder '%s' to '%s'",
                result.item_uid,
                result.destination_folder_uid,
            )
            return result

        result = _wrap_nsf(
            'nsf-move',
            lambda: nsf_management.move_nsf_record(
                vault,
                source,
                destination,
            ),
        )
        logger.info(
            "Moved NSF record '%s' from '%s' to '%s'",
            result.item_uid,
            result.source_folder_uid,
            result.destination_folder_uid,
        )
        return result


class NsfRmCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-rm',
            description='Remove NSF record(s). Supports owner-trash, folder-trash, or unlink.',
        )
        NsfRmCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('records', nargs='+', metavar='RECORD',
                        help='Record UID(s) or title(s) to remove (max 500)')
        parser.add_argument('--folder', dest='folder_uid', metavar='FOLDER',
                        help='Folder UID or name for operation context')
        parser.add_argument('--operation', '-o', dest='operation',
                        choices=['owner-trash', 'folder-trash', 'unlink'], default='owner-trash',
                        help='Removal operation (default: owner-trash)')
        _confirm = parser.add_mutually_exclusive_group()
        _confirm.add_argument('--force', '-f', action='store_true',
                        help='Skip confirmation after preview')
        _confirm.add_argument('--dry-run', dest='dry_run', action='store_true',
                        help='Preview only; do not delete')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        record_args = kwargs.get('records') or []
        operation = kwargs.get('operation', 'owner-trash')
        folder_arg = kwargs.get('folder_uid')
        force = kwargs.get('force', False)
        dry_run = kwargs.get('dry_run', False)

        if not record_args:
            raise base.CommandError('At least one record UID or title is required')
        if operation == 'unlink' and not folder_arg:
            raise base.CommandError('--folder is required when --operation is "unlink"')
        record_limit = 500
        if len(record_args) > record_limit:
            raise base.CommandError('Maximum 500 records per invocation')

        def _build():
            return nsf_management.build_nsf_record_removals(
                vault, record_args,
                operation_type=operation,
                folder_uid=folder_arg,
            )

        removals = _wrap_nsf('nsf-rm', _build)
        self._preview_and_confirm(vault, removals, operation, force, dry_run)

    def _preview_and_confirm(
            self,
            vault,
            removals: List[Dict[str, str]],
            operation: str,
            force: bool,
            dry_run: bool) -> None:
        def _preview():
            return nsf_management.remove_nsf_records(vault, removals, dry_run=True)

        preview: NsfRemoveResult = _wrap_nsf('nsf-rm', _preview)
        any_error = _print_remove_preview_items(
            vault, preview.preview_results,
            item_label='record', operation=operation,
            name_fn=_record_title_from_vault,
        )
        if any_error:
            logger.info('\nOne or more records could not be previewed. Aborting.')
            return
        if dry_run:
            logger.info('\n[Dry-run] No records were deleted.')
            return
        if not _confirm_removal('Do you want to proceed with deletion?', force):
            return

        def _confirm():
            return nsf_management.remove_nsf_records(vault, removals, dry_run=False)

        result = _wrap_nsf('nsf-rm', _confirm)
        if result.confirmed:
            logger.info('Record removal completed.')
        else:
            logger.warning('Record removal was not confirmed by the server.')


class NsfRmdirCommand(base.ArgparseCommand):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-rmdir',
            description='Remove NSF folder(s) and their contents',
        )
        NsfRmdirCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('folders', nargs='+', metavar='FOLDER',
                        help='Folder UID(s) or name(s) to remove (max 100)')
        parser.add_argument('--operation', '-o', dest='operation',
                        choices=['folder-trash', 'delete-permanent'], default='folder-trash',
                        help='Removal operation (default: folder-trash)')
        parser.add_argument('-q', '--quiet', dest='quiet', action='store_true',
                        help='Suppress per-folder impact detail')
        _confirm = parser.add_mutually_exclusive_group()
        _confirm.add_argument('--force', '-f', action='store_true',
                        help='Skip confirmation after preview')
        _confirm.add_argument('--dry-run', dest='dry_run', action='store_true',
                        help='Preview only; do not delete')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        folder_args = kwargs.get('folders') or []
        operation = kwargs.get('operation', 'folder-trash')
        force = kwargs.get('force', False)
        dry_run = kwargs.get('dry_run', False)
        quiet = kwargs.get('quiet', False)

        if not folder_args:
            raise base.CommandError('Enter the name or UID of at least one folder.')
        folder_limit = 100
        if len(folder_args) > folder_limit:
            raise base.CommandError('Maximum 100 folders per invocation')

        removals: List[Dict[str, str]] = []
        for identifier in folder_args:
            folder_uid = nsf_management.resolve_nsf_folder_uid(vault, identifier)
            if not folder_uid:
                raise base.CommandError(f'Folder "{identifier}" not found')
            removals.append({'folder_uid': folder_uid, 'operation_type': operation})

        if operation == 'delete-permanent' and not force and not dry_run:
            logger.info(
                '\n  *** WARNING ***\n'
                '  --operation delete-permanent is IRREVERSIBLE.\n'
                '  All sub-folders and records inside will be permanently destroyed.\n')

        self._preview_and_confirm(vault, removals, operation, force, dry_run, quiet)

    def _preview_and_confirm(
            self,
            vault,
            removals: List[Dict[str, str]],
            operation: str,
            force: bool,
            dry_run: bool,
            quiet: bool) -> None:
        def _preview():
            return nsf_management.remove_nsf_folders(vault, removals, dry_run=True)

        preview: NsfRemoveResult = _wrap_nsf('nsf-rmdir', _preview)
        any_error = _print_remove_preview_items(
            vault, preview.preview_results,
            item_label='folder', operation=operation,
            name_fn=_folder_name_from_vault,
            quiet=quiet,
        )
        if any_error:
            prefix = '[Dry-run] ' if dry_run else ''
            logger.info(f"\n{prefix}The following folder(s) cannot be removed:")
            logger.info('\nAborting — fix the errors above before retrying.')
            return
        if dry_run:
            logger.info('\n[Dry-run] No folders were deleted.')
            return
        prompt = (
            'Do you want to permanently delete the folder(s) and all their contents?'
            if operation == 'delete-permanent'
            else 'Do you want to proceed with the folder deletion?'
        )
        if not _confirm_removal(prompt, force):
            return

        def _confirm():
            return nsf_management.remove_nsf_folders(vault, removals, dry_run=False)

        result = _wrap_nsf('nsf-rmdir', _confirm)
        if result.confirmed:
            logger.info('Folder removal completed.')
        else:
            logger.warning('Folder removal was not confirmed by the server.')


class NsfLnCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-ln',
            description='Link an NSF record into a folder (RECORD FOLDER)',
        )
        NsfLnCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('src', type=str, help='record UID or title')
        parser.add_argument('dst', type=str, help='destination folder UID or name')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        src, dst = kwargs.get('src'), kwargs.get('dst')
        if not src or not dst:
            raise base.CommandError('Both record and folder arguments are required')

        def _run():
            return nsf_folder_records.link_nsf_record_to_folder(vault, src, dst)

        result = _wrap_nsf('nsf-ln', _run)
        logger.info('Record %s linked to folder %s', result.record_uid, result.folder_uid)


class NsfShareFolderCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-share-folder',
            description='Change sharing permissions of an NSF folder',
        )
        NsfShareFolderCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('-a', '--action', dest='action', choices=['grant', 'remove'],
                        default='grant', help='grant (default) or remove access')
        parser.add_argument('-e', '--email', dest='user', action='append', metavar='USER',
                        help='email, team name/UID, or @existing for all folder accessors')
        parser.add_argument('-r', '--role', dest='role',
                        choices=['viewer', 'share-manager', 'content-manager', 'content-share-manager', 'full-manager'],
                        default='viewer',
                    )
        parser.add_argument('folder', nargs='+', type=str, help='folder UID or name')
        _expire = parser.add_mutually_exclusive_group()
        _expire.add_argument('--expire-at', dest='expire_at', metavar='TIMESTAMP')
        _expire.add_argument('--expire-in', dest='expire_in', metavar='PERIOD')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        folders = kwargs.get('folder') or []
        recipients = kwargs.get('user') or []
        action = kwargs.get('action') or 'grant'
        if not folders:
            raise base.CommandError('Folder path or UID is required')
        if not recipients:
            raise base.CommandError('Recipient is required (use -e/--email)')

        expiration = None
        if action == 'grant':
            try:
                expiration = parse_nsf_share_expiration(kwargs.get('expire_at'), kwargs.get('expire_in'))
            except Exception as e:
                raise base.CommandError(str(e)) from e

        for folder_arg in folders:
            targets = self._collect_targets(vault, recipients, folder_arg, context)
            if not targets:
                logger.info('Nothing to do')
                continue
            for recipient, is_team in targets:
                def _run(rec=recipient, team=is_team, f=folder_arg):
                    if action == 'remove':
                        return nsf_sharing.revoke_nsf_folder_access(
                            vault, f, rec, as_team=team)
                    return nsf_sharing.grant_nsf_folder_access(
                        vault, f, rec, role=kwargs.get('role') or 'viewer',
                        expiration_timestamp=expiration, as_team=team)

                result = _wrap_nsf('nsf-share-folder', _run)
                logger.info('%s: %s', recipient, result.get('message', result.get('status')))

    @classmethod
    def _collect_targets(cls, vault, recipients, folder_arg, context):
        targets: List[tuple] = []
        seen: set = set()
        for raw in recipients:
            if raw in ('@existing', '@current'):
                access = nsf_management.get_nsf_folder_access(vault, [
                    nsf_management.resolve_nsf_folder_uid(vault, folder_arg) or folder_arg], show_inherited=True, show_denied=True)
                for fr in access.get('results') or []:
                    if not fr.get('success'):
                        continue
                    for a in fr.get('accessors') or []:
                        username = a.get('username')
                        if username and username != context.auth.login:
                            key = ('user', username.casefold())
                            if key not in seen:
                                seen.add(key)
                                targets.append((username, False))
                continue
            if '@' in raw:
                key = ('user', raw.casefold())
                if key not in seen:
                    seen.add(key)
                    targets.append((raw, False))
                continue

            # Classic share-folder parity: resolve team by UID/name; do not treat
            # unresolved display names as users (and never send them to team_get_keys).
            resolved_team = nsf_common.resolve_team_identifier(vault, raw)
            if resolved_team:
                team_uid_b64, _ = resolved_team
                key = ('team', team_uid_b64.casefold())
                if key not in seen:
                    seen.add(key)
                    targets.append((team_uid_b64, True))
                continue

            if nsf_common.is_keeper_uid(raw):
                # Account UID (non-email user identifier)
                key = ('user', raw.casefold())
                if key not in seen:
                    seen.add(key)
                    targets.append((raw, False))
                continue

            logger.warning('User "%s" could not be resolved as email or team', raw)
        return targets


class NsfShareRecordCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-share-record',
            description='Change sharing permissions of an NSF record',
        )
        NsfShareRecordCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('record', nargs='?', type=str, help='record UID, title, or folder')
        parser.add_argument(
            '-e', '--email', dest='email', action='append', required=True,
            help='recipient email (repeatable)',
        )
        parser.add_argument(
            '-a', '--action', dest='action', choices=['grant', 'revoke', 'owner'], default='grant',
        )
        parser.add_argument(
            '-r', '--role', dest='role',
            choices=['viewer', 'share-manager', 'content-manager', 'content-share-manager', 'full-manager'],
        )
        parser.add_argument('-R', '--recursive', dest='recursive', action='store_true')
        parser.add_argument('--dry-run', dest='dry_run', action='store_true')
        _expire = parser.add_mutually_exclusive_group()
        _expire.add_argument('--expire-at', dest='expire_at', metavar='EXPIRE_AT')
        _expire.add_argument('--expire-in', dest='expire_in', metavar='PERIOD')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        record_arg = kwargs.get('record')
        emails = kwargs.get('email') or []
        action = kwargs.get('action') or 'grant'
        if not record_arg:
            raise base.CommandError('Record path or UID is required')
        if action == 'owner' and len(emails) > 1:
            raise base.CommandError('Ownership can only be transferred to a single account')
        if action == 'grant' and not kwargs.get('role'):
            raise base.CommandError('Role is required for grant action')

        expiration = None
        if action == 'grant':
            try:
                expiration = parse_nsf_share_expiration(kwargs.get('expire_at'), kwargs.get('expire_in'))
            except Exception as e:
                raise base.CommandError(str(e)) from e

        record_uids = _wrap_nsf(
            'nsf-share-record',
            lambda: nsf_sharing.resolve_nsf_share_record_uids(
                vault, record_arg, recursive=kwargs.get('recursive', False)))

        if kwargs.get('dry_run'):
            logger.info(f'[dry-run] Action: {action.upper()}')
            logger.info(f'[dry-run] Records: {", ".join(record_uids)}')
            logger.info(f'[dry-run] Recipients: {", ".join(emails)}')
            return

        for email in emails:
            for record_uid in record_uids:
                def _run(uid=record_uid, em=email):
                    return nsf_sharing.share_nsf_record_with_action(
                        vault, uid, em, action=action, role=kwargs.get('role'),
                        expiration_timestamp=expiration)

                result, effective = _wrap_nsf('nsf-share-record', _run)
                if effective == 'owner' and result.success:
                    logger.info("Record '%s' ownership transferred to '%s'", record_uid, email)
                    logger.warning('You will no longer have access to this record!')
                elif result.success:
                    logger.info('Record %s permissions %s for %s', record_uid, effective, email)
                else:
                    msg = result.results[0]['message'] if result.results else 'failed'
                    logger.error('Share failed for %s: %s', record_uid, msg)


class NsfRecordPermissionCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-record-permission',
            description='Bulk-update NSF record permissions within a folder',
        )
        NsfRecordPermissionCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('--dry-run', dest='dry_run', action='store_true')
        parser.add_argument('-f', '--force', dest='force', action='store_true')
        parser.add_argument('-R', '--recursive', dest='recursive', action='store_true')
        parser.add_argument('-a', '--action', dest='action', choices=['grant', 'revoke'], required=True)
        parser.add_argument(
            '-r', '--role', dest='role',
            choices=['viewer', 'share-manager', 'content-manager', 'content-share-manager', 'full-manager'],
        )
        parser.add_argument('folder', nargs='?', type=str, help='folder UID or name')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        action = kwargs.get('action')
        role = kwargs.get('role')
        if action == 'grant' and not role:
            raise base.CommandError('Role is required for grant action')

        login = context.auth.auth_context.username if context.auth and context.auth.auth_context else ''
        plan = _wrap_nsf(
            'nsf-record-permission',
            lambda: nsf_sharing.plan_nsf_record_permissions(
                vault, kwargs.get('folder'), action=action, role=role,
                recursive=kwargs.get('recursive', False), current_user=login))

        if not plan.updates and not plan.creates and not plan.revokes and not plan.denies:
            if plan.skipped:
                logger.warning('No permission changes can be made (see skipped entries).')
            else:
                logger.info('No permission changes are needed.')
            return

        if kwargs.get('dry_run') or not kwargs.get('force'):
            self._print_plan(plan)
        if kwargs.get('dry_run'):
            return
        if not kwargs.get('force'):
            if not _confirm_removal('Do you want to proceed with these permission changes?', False):
                return

        outcomes = _wrap_nsf(
            'nsf-record-permission',
            lambda: nsf_sharing.apply_nsf_record_permissions(vault, plan))
        for bucket, rows in outcomes.items():
            for item, result in rows:
                if result.get('success'):
                    logger.info('%s %s %s: ok', bucket, item.get('record_uid'), item.get('email'))
                elif not result.get('skipped'):
                    logger.warning('%s %s %s: %s', bucket, item.get('record_uid'),
                                     item.get('email'), result.get('message'))

    @staticmethod
    def _print_plan(plan) -> None:
        for label, items in (
                ('SKIP', plan.skipped), ('GRANT/UPDATE', plan.updates + plan.creates),
                ('REVOKE', plan.revokes), ('DENY INHERITED', plan.denies)):
            if not items:
                continue
            logger.info(f'\n{label}:')
            for item in items:
                line = f"  {item.get('record_uid')} {item.get('email', '')} {item.get('cur_role', '')}"
                if item.get('new_role'):
                    line += f" -> {item['new_role']}"
                if item.get('reason'):
                    line += f" ({item['reason']})"
                logger.info(line)


class NsfTransferRecordCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-transfer-record',
            description='Transfer NSF record ownership to another user',
        )
        NsfTransferRecordCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('record_uids', nargs='+', type=str, help='record UID(s) or title(s)')
        parser.add_argument('new_owner_email', type=str, help='new owner email')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        identifiers = kwargs.get('record_uids') or []
        new_owner = kwargs.get('new_owner_email')
        if not identifiers or not new_owner:
            raise base.CommandError('Record UID(s) and new owner email are required')

        for identifier in identifiers:
            def _run(uid=identifier):
                return nsf_sharing.transfer_nsf_record_ownership(vault, uid, new_owner)

            result = _wrap_nsf('nsf-transfer-record', _run)
            for row in result.results:
                if row.get('success'):
                    logger.info("Record '%s' transferred to %s", row['record_uid'], new_owner)
                    logger.warning('You will no longer have access to this record!')
                else:
                    logger.error('Transfer failed: %s', row.get('message'))


class NsfShortcutListCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-shortcut list',
            description='List NSF records linked to multiple folders',
        )
        NsfShortcutListCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('target', nargs='?', type=str, help='optional record or folder filter')
        parser.add_argument('--format', dest='format', choices=['table', 'csv', 'json'], default='table')
        parser.add_argument('--output', dest='output', type=str)

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        fmt = kwargs.get('format', 'table')

        def _run():
            return nsf_folder_records.list_nsf_shortcuts(vault, target=kwargs.get('target'))

        rows = _wrap_nsf('nsf-shortcut list', _run)
        if not rows:
            logger.info('No NSF shortcut records found')
            return

        view = vault.nsf_data
        table = []
        for row in rows:
            if fmt == 'json':
                folders = [
                    {'folder_uid': fuid,
                     'name': (view.get_folder(fuid).name if view and view.get_folder(fuid) else fuid)}
                    for fuid in row.folder_uids
                ]
                table.append([row.record_uid, row.title, folders])
            else:
                names = []
                for fuid in row.folder_uids:
                    fname = view.get_folder(fuid).name if view and view.get_folder(fuid) else fuid
                    names.append(f'{fname} ({fuid})')
                table.append([row.record_uid, row.title, names])

        headers = ['Record UID', 'Record Title', 'Folders']
        if fmt != 'json':
            headers = [report_utils.field_to_title(x) for x in headers]
        return report_utils.dump_report_data(
            table, headers, fmt=fmt, filename=kwargs.get('output'), row_number=True, column_width=40)


class NsfShortcutKeepCommand(base.ArgparseCommand):
    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-shortcut keep',
            description='Keep an NSF record in one folder only',
        )
        NsfShortcutKeepCommand.add_arguments_to_parser(parser)
        super().__init__(parser)
    
    @staticmethod
    def add_arguments_to_parser(parser: argparse.ArgumentParser) -> None:
        parser.add_argument('target', type=str, help='record UID or title')
        parser.add_argument('folder', nargs='?', type=str, help='folder to keep (default: current)')
        parser.add_argument('-f', '--force', dest='force', action='store_true')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        target = kwargs.get('target')
        folder_arg = kwargs.get('folder')
        if not target:
            raise base.CommandError('Record UID or title is required')
        if not folder_arg:
            if context.current_folder and nsf_management.is_nsf_folder(vault, context.current_folder):
                folder_arg = context.current_folder
            else:
                raise base.CommandError('No folder specified and current folder is not an NSF folder')

        shortcuts = nsf_folder_records.get_nsf_shortcut_map(vault)
        record_uid = nsf_management.resolve_nsf_record_uid(vault, target)
        if not record_uid:
            raise base.CommandError(f'Record "{target}" not found')
        keep_folder = nsf_management.resolve_nsf_folder_uid(vault, folder_arg) or folder_arg
        to_remove = [f for f in shortcuts.get(record_uid, set()) if f != keep_folder]
        if not to_remove:
            logger.info('Nothing to do — record is already in only one folder.')
            return
        if not kwargs.get('force'):
            logger.info(f'Will keep record in {folder_arg} and remove from {len(to_remove)} other folder(s).')
            if not _confirm_removal('Do you want to proceed?', False):
                return

        def _run():
            return nsf_folder_records.keep_nsf_shortcut_in_folder(vault, target, folder_arg)

        results = _wrap_nsf('nsf-shortcut keep', _run)
        logger.info('Removed record from %d folder link(s).', len(results))


class NsfShortcutCommand(base.GroupCommand):
    def __init__(self):
        super().__init__('Manage NSF record shortcuts (multi-folder links)')
        self.register_command(NsfShortcutListCommand(), 'list')
        self.register_command(NsfShortcutKeepCommand(), 'keep')
        self.default_verb = 'list'


class NsfLoadAccessCacheCommand(base.ArgparseCommand):

    def __init__(self):
        parser = argparse.ArgumentParser(
            prog='nsf-load-access',
            description='Load access details for every NSF folder and record into the in-memory vault cache',
        )
        self.add_arguments_to_parser(parser)
        super().__init__(parser)

    def add_arguments_to_parser(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument('--folders', dest='load_folder', action='store_true',
                            help='Load access details for folders')
        parser.add_argument('--records', dest='load_record', action='store_true',
                            help='Load access details for records')

    def execute(self, context: KeeperParams, **kwargs):
        vault = _require_vault(context)
        load_folder = kwargs.get('load_folder', False)
        load_record = kwargs.get('load_record', False)
        if not load_folder and not load_record:
            raise base.CommandError('At least one of --folders or --records is required')

        def _run():
            return nsf_management.load_nsf_access_details(vault, load_folder=load_folder, load_record=load_record)

        loaded = _wrap_nsf('nsf-load-access', _run)
        logger.info(
            'Loaded access details for %d folder(s) and %d record(s) into the NSF cache',
            loaded.get('folders', 0), loaded.get('records', 0))
