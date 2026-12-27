from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple, Union

from .. import crypto, utils
from ..errors import KeeperApiError
from ..proto import folder_pb2, record_endpoints_pb2, record_pb2, remove_pb2, record_details_pb2, folder_access_pb2, keeperdrive_move_pb2, keeperdrive_convert_pb2, pagination_pb2
from . import nsf_crypto, nsf_data, nsf_common, sync_down, vault_extensions, vault_record
from .vault_online import VaultOnline

ROOT_FOLDER_UID = 'AAAAAAAAAAAAAAAAAPmtNA'
"""Sentinel UID the server uses for the NSF root folder."""

MAX_NSF_FOLDER_DEPTH = 5
"""Maximum number of NSF folder levels below the NSF root."""

NSF_RECORD_ADD_BATCH_LIMIT = 1000
"""Maximum number of NSF records per ``vault/records/v3/add`` request."""


class NsfError(ValueError):
    """Raised when NSF operations cannot proceed (missing cache, bad identifier, etc.)."""


@dataclass(frozen=True)
class NsfListRow:
    item_type: str
    uid: str
    title: str
    record_type: str = ''
    description: str = ''


@dataclass
class NsfModifyResult:
    record_uid: str
    success: bool
    status: str = ''
    message: str = ''
    revision: int = 0


@dataclass
class NsfRecordConversionResult:
    """Outcome for converting one classic record to the NSF permission model."""
    record_uid: str
    status: str = ''
    message: str = ''
    success: bool = False
    skipped: bool = False
    outcome_uncertain: bool = False
    refresh_warning: str = ''


@dataclass(frozen=True)
class NsfRecordAddSpec:
    """Specification for creating one NSF record in a batch add request."""
    title: str
    record_type: str
    folder_uid: Optional[str] = None
    fields: Optional[Mapping[str, Any]] = None
    notes: Optional[str] = None
    record_data: Optional[Mapping[str, Any]] = None


@dataclass
class NsfFolderModifyResult:
    folder_uid: str
    success: bool
    status: str = ''
    message: str = ''


@dataclass
class NsfMoveResult:
    item_uid: str
    item_type: str
    source_folder_uid: Optional[str]
    destination_folder_uid: str
    success: bool
    status: str = ''
    message: str = ''


@dataclass
class NsfRemovePreviewItem:
    item_uid: str
    folder_uid: str = ''
    status: str = ''
    impact: Optional[Dict[str, Any]] = None
    error: Optional[Dict[str, str]] = None


@dataclass
class NsfRemoveResult:
    preview_results: List[NsfRemovePreviewItem]
    confirmed: bool = False
    confirmation_token_expires_at: Optional[int] = None


_RECORD_REMOVE_OPS = {
    'unlink': remove_pb2.UNLINK_FROM_FOLDER,
    'folder-trash': remove_pb2.MOVE_TO_FOLDER_TRASH,
    'owner-trash': remove_pb2.MOVE_TO_OWNER_TRASH,
}

_FOLDER_REMOVE_OPS = {
    'folder-trash': remove_pb2.FOLDER_MOVE_TO_FOLDER_TRASH,
    'delete-permanent': remove_pb2.FOLDER_DELETE_PERMANENT,
}


def _nsf_view(vault: VaultOnline) -> nsf_data.NSFData:
    view = vault.nsf_data
    if view is None:
        raise NsfError('NSF storage is not available on this vault')
    return view


def _normalize_parent_uid(parent_uid: Optional[str]) -> str:
    if not parent_uid or parent_uid == ROOT_FOLDER_UID:
        return 'root'
    return parent_uid


def is_nsf_folder(vault: VaultOnline, folder_uid: str) -> bool:
    if folder_uid == ROOT_FOLDER_UID:
        return True
    return _nsf_view(vault).get_folder(folder_uid) is not None


def is_nsf_record(vault: VaultOnline, record_uid: str) -> bool:
    return _nsf_view(vault).get_record(record_uid) is not None


def resolve_nsf_folder_uid(vault: VaultOnline, identifier: str) -> Optional[str]:
    """Resolve folder UID or exact name (case-insensitive) from the NSF cache."""
    if not identifier:
        return None
    view = _nsf_view(vault)
    if identifier in {f.folder_uid for f in view.folders()}:
        return identifier
    if identifier.lower() in ('root', 'my drive'):
        return ROOT_FOLDER_UID
    lower = identifier.casefold()
    matches = [f.folder_uid for f in view.folders()
               if (f.name or '').casefold() == lower]
    if len(matches) == 1:
        return matches[0]
    return None


def resolve_nsf_record_uid(vault: VaultOnline, identifier: str) -> Optional[str]:
    """Resolve record UID or title from decrypted NSF cache."""
    if not identifier:
        return None
    view = _nsf_view(vault)
    if view.get_record(identifier) is not None:
        return identifier
    lower = identifier.casefold()
    matches: List[str] = []
    for entry in view.records():
        title = _record_title_from_decrypted(entry)
        if title.casefold() == lower:
            matches.append(entry.record_uid)
    if len(matches) == 1:
        return matches[0]
    return None


def _record_title_from_decrypted(entry: nsf_data.NSFRecordEntry) -> str:
    if not entry.decrypted_data:
        return entry.record_uid
    try:
        payload = json.loads(entry.decrypted_data)
        if isinstance(payload, dict):
            title = payload.get('title')
            if title:
                return str(title)
    except json.JSONDecodeError:
        pass
    return entry.record_uid


def _parse_record_payload(decrypted: Optional[str]) -> Dict[str, Any]:
    if not decrypted:
        return {}
    try:
        payload = json.loads(decrypted)
        return payload if isinstance(payload, dict) else {}
    except json.JSONDecodeError:
        return {}


_RECORD_DETAILS_URL = 'vault/get_records_details'
_RECORD_DETAILS_CHUNK = 500
_MAX_V2_RECORD_VERSION = 2


def _record_payload_from_entry(
        view: nsf_data.NSFData,
        entry: nsf_data.NSFRecordEntry) -> Dict[str, Any]:
    """Parse decrypted cache payload, falling back to decrypting stored record data."""
    payload = _parse_record_payload(entry.decrypted_data)
    if payload.get('title') or not entry.record_key:
        return payload
    row = view.storage.records.get_entity(entry.record_uid)
    if not row or not row.data:
        return payload
    decrypted = nsf_crypto.decrypt_record_data(
        row.data, entry.record_key, version=entry.version or row.version)
    return _parse_record_payload(decrypted)


def _decrypt_record_details_payload(
        record_data: record_pb2.RecordData,
        record_key: bytes) -> Optional[bytes]:
    if not record_data.encryptedRecordData:
        return None
    try:
        data_decoded = utils.base64_url_decode(record_data.encryptedRecordData)
    except Exception:
        return None
    try:
        if record_data.version <= _MAX_V2_RECORD_VERSION:
            return crypto.decrypt_aes_v1(data_decoded, record_key)
        return crypto.decrypt_aes_v2(data_decoded, record_key)
    except Exception:
        return None


def _resolve_record_key_for_details(
        vault: VaultOnline,
        record_data: record_pb2.RecordData,
        record_uid: str,
        record_keys: Dict[str, bytes]) -> Optional[bytes]:
    if record_uid in record_keys and record_keys[record_uid]:
        return record_keys[record_uid]
    if record_data.recordUid and record_data.recordKey:
        owner_uid = utils.base64_url_encode(record_data.recordUid)
        owner_key = record_keys.get(owner_uid)
        if owner_key:
            try:
                return crypto.decrypt_aes_v2(record_data.recordKey, owner_key)
            except Exception:
                pass
    try:
        return sync_down.decrypt_keeper_key(
            vault.keeper_auth.auth_context,
            record_data.recordKey or b'',
            record_data.recordKeyType,
        )
    except Exception:
        return None


def find_nsf_folders_for_record(vault: VaultOnline, record_uid: str) -> List[str]:
    view = _nsf_view(vault)
    folders: List[str] = []
    for folder in view.folders():
        if record_uid in folder.record_uids:
            folders.append(folder.folder_uid)
    if any(
        link.folder_uid == ROOT_FOLDER_UID and link.record_uid == record_uid
        for link in view.storage.folder_records.get_all_links()
    ):
        folders.append(ROOT_FOLDER_UID)
    return folders


def get_nsf_root_record_uids(vault: VaultOnline) -> List[str]:
    """Return record UIDs linked directly to the NSF root folder."""
    view = _nsf_view(vault)
    return [
        link.record_uid
        for link in view.storage.folder_records.get_all_links()
        if link.folder_uid == ROOT_FOLDER_UID
    ]


def _is_nsf_root_child_folder(folder: nsf_data.NSFFolderNode, known_folders: set[str]) -> bool:
    raw_parent = folder.parent_uid or ''
    normalized = _normalize_parent_uid(raw_parent)
    return (
        normalized in ('', 'root')
        or (bool(raw_parent) and raw_parent not in known_folders)
    )


def list_nsf_items(
        vault: VaultOnline,
        *,
        include_folders: bool = True,
        include_records: bool = True) -> List[NsfListRow]:
    """List NSF folders and records (``nsf-list``)."""
    if not include_folders and not include_records:
        include_folders = include_records = True

    view = _nsf_view(vault)
    rows: List[NsfListRow] = []

    if include_folders:
        for folder in view.folders():
            # A folder whose key never decrypted has no usable name; don't list it as a
            # placeholder. It stays in the NSF view, so mutations (remove, move) still work.
            if not folder.folder_key:
                continue
            rows.append(NsfListRow(
                item_type='Folder',
                uid=folder.folder_uid,
                title=folder.name or '(NSF Folder)',
            ))

    if include_records:
        folder_names = {f.folder_uid: f.name or f.folder_uid for f in view.folders()}
        entries = list(view.records())
        title_by_uid: Dict[str, str] = {}
        rows_by_uid: Dict[str, NsfListRow] = {}
        missing_title_uids: List[str] = []

        for entry in entries:
            payload = _record_payload_from_entry(view, entry)
            title = str(payload.get('title') or '')
            if not title:
                missing_title_uids.append(entry.record_uid)
            rec_type = str(payload.get('type') or '')
            description = ''
            for fld in payload.get('fields') or []:
                if isinstance(fld, dict) and fld.get('type') in ('note', 'multiline'):
                    values = fld.get('value') or []
                    if isinstance(values, list) and values:
                        description = str(values[0])
                        break
            location = ''
            for fuid in find_nsf_folders_for_record(vault, entry.record_uid):
                location = 'root' if fuid == ROOT_FOLDER_UID else folder_names.get(fuid, fuid)
                break
            rows_by_uid[entry.record_uid] = NsfListRow(
                item_type='Record',
                uid=entry.record_uid,
                title=title or entry.record_uid,
                record_type=rec_type,
                description=description,
            )

        type_by_uid: Dict[str, str] = {}
        if missing_title_uids:
            try:
                details = get_nsf_record_details(vault, missing_title_uids)
                for item in details.get('data') or []:
                    record_uid = str(item.get('record_uid', ''))
                    api_title = str(item.get('title') or '')
                    if record_uid and api_title and api_title != 'Unknown':
                        title_by_uid[record_uid] = api_title
                        api_type = str(item.get('type') or '')
                        if api_type and api_type != 'Unknown':
                            type_by_uid[record_uid] = api_type
            except Exception:
                pass

        for entry in entries:
            row = rows_by_uid[entry.record_uid]
            api_title = title_by_uid.get(entry.record_uid)
            if api_title:
                rows.append(NsfListRow(
                    item_type=row.item_type,
                    uid=row.uid,
                    title=api_title,
                    record_type=type_by_uid.get(entry.record_uid) or row.record_type,
                    description=row.description,
                ))
            else:
                rows.append(row)

    rows.sort(key=lambda r: (r.item_type, r.title.casefold()))
    return rows


def load_nsf_record_metadata(vault: VaultOnline, record_uid: str) -> Dict[str, Any]:
    """Load title, fields, notes from cache; optional API fallback for title/type only."""
    view = _nsf_view(vault)
    entry = view.get_record(record_uid)
    if entry is None:
        raise NsfError(f'NSF record not found: {record_uid}')

    payload = _record_payload_from_entry(view, entry)
    folder_location = ''
    for fuid in find_nsf_folders_for_record(vault, record_uid):
        if fuid == ROOT_FOLDER_UID:
            folder_location = 'root'
        else:
            folder = _nsf_view(vault).get_folder(fuid)
            folder_location = folder.name if folder else fuid
        break

    meta = {
        'title': str(payload.get('title') or record_uid),
        'type': str(payload.get('type') or ''),
        'fields': list(payload.get('fields') or []),
        'notes': str(payload.get('notes') or ''),
        'revision': entry.revision,
        'version': entry.version,
        'folder_location': folder_location,
    }

    if meta['title'] == record_uid:
        details = get_nsf_record_details(vault, [record_uid])
        if details.get('data'):
            d = details['data'][0]
            meta['title'] = d.get('title', record_uid)
            meta['type'] = d.get('type', meta['type'])
            meta['revision'] = d.get('revision', meta['revision'])
            meta['version'] = d.get('version', meta['version'])
    return meta


def get_nsf_folder_detail(
        vault: VaultOnline,
        folder_uid: str,
        *,
        include_access: bool = True,
        show_inherited: bool = False,
        show_denied: bool = False) -> Dict[str, Any]:
    """Folder detail payload for ``nsf-get`` (folder branch).

    Inherited / denied accessors are omitted unless ``show_inherited`` /
    ``show_denied`` is True (see :func:`get_nsf_folder_access`).
    """
    folder = _nsf_view(vault).get_folder(folder_uid)
    if folder is None:
        raise NsfError(f'NSF folder not found: {folder_uid}')

    row = _nsf_view(vault).storage.folders.get_entity(folder_uid)
    result: Dict[str, Any] = {
        'nsf_folder_uid': folder_uid,
        'name': folder.name or folder_uid,
        'subfolder_uids': list(folder.subfolder_uids),
        'record_uids': list(folder.record_uids),
    }
    if row is not None:
        result['owner_username'] = row.owner_username
        result['owner_account_uid'] = row.owner_account_uid

    if folder.parent_uid:
        parent_uid = folder.parent_uid
        root_folder_uid = vault.vault_data.root_folder.folder_uid
        if parent_uid == root_folder_uid or parent_uid.startswith('AAAAAA'):
            result['parent_uid'] = parent_uid
            result['parent_name'] = 'root'
        else:
            result['parent_uid'] = parent_uid
            parent_folder = _nsf_view(vault).get_folder(parent_uid)
            if parent_folder:
                result['parent_name'] = parent_folder.name or parent_uid

    if include_access:
        try:
            access = get_nsf_folder_access(vault, [folder_uid], show_inherited=show_inherited, show_denied=show_denied)
            owner_username = result.get('owner_username') or ''
            owner_account_uid = result.get('owner_account_uid') or ''
            for fr in access.get('results') or []:
                for accessor in fr.get('accessors') or []:
                    if nsf_common.is_nsf_folder_owner(
                            accessor, owner_username, owner_account_uid):
                        accessor['owner'] = True
            result['access'] = access
        except Exception:
            result['access'] = {'results': []}
    return result


def get_nsf_record_detail(
        vault: VaultOnline,
        record_uid: str,
        *,
        include_access: bool = True,
        show_inherited: bool = False,
        show_denied: bool = False) -> Dict[str, Any]:
    """Record detail payload for ``nsf-get`` (record branch).

    Inherited / denied accessors are omitted unless ``show_inherited`` /
    ``show_denied`` is True (see :func:`get_nsf_record_accesses`).
    """
    meta = load_nsf_record_metadata(vault, record_uid)
    entry = _nsf_view(vault).get_record(record_uid)
    result: Dict[str, Any] = {
        'record_uid': record_uid,
        'title': meta['title'],
        'type': meta['type'],
        'revision': meta['revision'],
        'version': meta['version'],
        'shared': entry.shared if entry else False,
        'file_size': entry.file_size if entry else 0,
        'thumbnail_size': entry.thumbnail_size if entry else 0,
        'fields': meta['fields'],
        'notes': meta['notes'],
    }
    if meta['folder_location']:
        result['folder'] = meta['folder_location']
    if include_access:
        try:
            result['record_accesses'] = get_nsf_record_accesses(vault, [record_uid], show_inherited=show_inherited, show_denied=show_denied).get(
                'record_accesses', [])
        except Exception:
            result['record_accesses'] = []
    return result


def get_nsf_item(
        vault: VaultOnline,
        uid_or_title: str,
        *,
        include_access: bool = True,
        show_inherited: bool = False,
        show_denied: bool = False) -> Dict[str, Any]:
    """Resolve and return folder or record detail.

    Inherited / denied accessors are omitted unless ``show_inherited`` /
    ``show_denied`` is True.
    """
    folder_uid = resolve_nsf_folder_uid(vault, uid_or_title)
    if folder_uid:
        return {'item_type': 'folder', **get_nsf_folder_detail(
            vault, folder_uid, include_access=include_access, show_inherited=show_inherited, show_denied=show_denied)}
    record_uid = resolve_nsf_record_uid(vault, uid_or_title)
    if record_uid:
        return {'item_type': 'record', **get_nsf_record_detail(
            vault, record_uid, include_access=include_access, show_inherited=show_inherited, show_denied=show_denied)}
    raise NsfError(f'Cannot find NSF folder or record: {uid_or_title}')


def _get_folder_key(vault: VaultOnline, folder_uid: str) -> bytes:
    view = _nsf_view(vault)
    folder = view.get_folder(folder_uid)
    if folder is not None and folder.folder_key:
        return folder.folder_key

    auth_context = vault.keeper_auth.auth_context
    teams = vault.vault_data.get_nsf_team_key_materials()
    decrypted = nsf_crypto.decrypt_folder_keys(view.storage, auth_context, teams=teams)
    key = decrypted.get(folder_uid)
    if key is None:
        label = folder.name if folder and folder.name and folder.name != '(NSF Folder)' else folder_uid
        raise NsfError(
            f'Folder key not available for {label}. '
            'You may not have access to this folder, or run sync-down --force to refresh the NSF cache.')
    if folder is not None:
        folder.folder_key = key
        row = view.storage.folders.get_entity(folder_uid)
        if row and row.data and (not folder.name or folder.name == '(NSF Folder)'):
            name = nsf_crypto.decrypt_folder_name(row.data, key)
            if name:
                folder.name = name
    return key


def _get_record_key(vault: VaultOnline, record_uid: str) -> bytes:
    entry = _nsf_view(vault).get_record(record_uid)
    if entry is None or not entry.record_key:
        raise NsfError(
            f'Record key not available for {record_uid}. Run sync-down and rebuild NSF cache.')
    return entry.record_key


def _build_record_data(
        record_type: str,
        title: str,
        fields: Optional[Mapping[str, Any]] = None,
        notes: Optional[str] = None,
        record_data: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    if record_data is not None:
        return dict(record_data)
    data: Dict[str, Any] = {'type': record_type, 'title': title, 'fields': []}
    if fields:
        for ft, fv in fields.items():
            data['fields'].append({
                'type': ft,
                'value': fv if isinstance(fv, list) else [fv],
            })
    if notes is not None:
        data['notes'] = notes
    return data


def _build_record_add_message(
        record_uid: str,
        record_key: bytes,
        data: Dict[str, Any],
        auth_data_key: bytes,
        folder_uid: Optional[str],
        folder_key: Optional[bytes]) -> record_endpoints_pb2.RecordAdd:
    ra = record_endpoints_pb2.RecordAdd()
    ra.recordUid = utils.base64_url_decode(record_uid)
    ra.clientModifiedTime = utils.current_milli_time()
    json_bytes = vault_extensions.get_padded_json_bytes(data)
    if folder_uid and folder_key:
        ra.folderUid = utils.base64_url_decode(folder_uid)
        ra.recordKey = crypto.encrypt_aes_v2(record_key, folder_key)
        ra.recordKeyEncryptedBy = folder_pb2.ENCRYPTED_BY_PARENT_KEY
    elif folder_uid:
        raise NsfError(f'Folder key not available for folder: {folder_uid}')
    else:
        ra.recordKey = crypto.encrypt_aes_v2(record_key, auth_data_key)
    ra.recordKeyType = folder_pb2.encrypted_by_data_key_gcm
    ra.data = crypto.encrypt_aes_v2(json_bytes, record_key)
    return ra


def _normalize_record_add_spec(
        spec: Union[NsfRecordAddSpec, Mapping[str, Any]]) -> NsfRecordAddSpec:
    if isinstance(spec, NsfRecordAddSpec):
        return spec
    record_type = spec.get('record_type') or spec.get('type')
    if not record_type:
        raise NsfError('record_type is required for each batch record spec')
    title = spec.get('title')
    if not title:
        raise NsfError('title is required for each batch record spec')
    return NsfRecordAddSpec(
        title=title,
        record_type=record_type,
        folder_uid=spec.get('folder_uid') or spec.get('folder'),
        fields=spec.get('fields'),
        notes=spec.get('notes'),
        record_data=spec.get('record_data'),
    )


def _resolve_nsf_folder_for_add(vault: VaultOnline, folder_uid: str) -> str:
    resolved = resolve_nsf_folder_uid(vault, folder_uid) or folder_uid
    if not is_nsf_folder(vault, resolved):
        raise NsfError(f'NSF folder not found: {folder_uid}')
    return resolved


def _parse_modify_response(
        response: record_pb2.RecordsModifyResponse,
        record_uid: str) -> NsfModifyResult:
    results = _parse_batch_modify_response(response, [record_uid])
    return results[0]


def _parse_batch_modify_response(
        response: record_pb2.RecordsModifyResponse,
        record_uids: List[str]) -> List[NsfModifyResult]:
    if not response.records:
        raise KeeperApiError('no_results', 'No results from record modify response')
    if len(response.records) != len(record_uids):
        raise KeeperApiError(
            'no_results',
            f'Expected {len(record_uids)} record results, received {len(response.records)}')
    revision = getattr(response, 'revision', 0)
    results: List[NsfModifyResult] = []
    for idx, row in enumerate(response.records):
        status_name = record_pb2.RecordModifyResult.Name(row.status)
        results.append(NsfModifyResult(
            record_uid=record_uids[idx],
            success=row.status == record_pb2.RS_SUCCESS,
            status=status_name,
            message=row.message,
            revision=revision,
        ))
    return results


def _prepare_nsf_record_add_messages(
        vault: VaultOnline,
        specs: List[NsfRecordAddSpec],
        folder_key_cache: Optional[Dict[str, bytes]] = None,
) -> Tuple[List[str], List[record_endpoints_pb2.RecordAdd]]:
    auth = vault.keeper_auth
    data_key = auth.auth_context.data_key
    cache = folder_key_cache if folder_key_cache is not None else {}
    record_uids: List[str] = []
    messages: List[record_endpoints_pb2.RecordAdd] = []

    for spec in specs:
        folder_uid = None
        if spec.folder_uid:
            folder_uid = _resolve_nsf_folder_for_add(vault, spec.folder_uid)
        data = _build_record_data(
            spec.record_type, spec.title, spec.fields, spec.notes, spec.record_data)
        record_uid = utils.generate_uid()
        record_key = os.urandom(32)
        folder_key = None
        if folder_uid:
            if folder_uid not in cache:
                cache[folder_uid] = _get_folder_key(vault, folder_uid)
            folder_key = cache[folder_uid]
        messages.append(_build_record_add_message(
            record_uid, record_key, data, data_key, folder_uid, folder_key))
        record_uids.append(record_uid)
    return record_uids, messages


def _execute_nsf_records_add(
        vault: VaultOnline,
        record_adds: List[record_endpoints_pb2.RecordAdd],
) -> record_pb2.RecordsModifyResponse:
    """Create NSF records via ``vault/records/v3/add`` endpoint."""
    if not record_adds or len(record_adds) > NSF_RECORD_ADD_BATCH_LIMIT:
        raise ValueError(f'Provide 1..{NSF_RECORD_ADD_BATCH_LIMIT} records')

    auth = vault.keeper_auth
    rq = record_endpoints_pb2.RecordsAddRequest()
    rq.clientTime = utils.current_milli_time()
    rq.records.extend(record_adds)
    response = auth.execute_auth_rest(
        'vault/records/v3/add', rq, response_type=record_pb2.RecordsModifyResponse)
    if response is None:
        raise KeeperApiError('no_results', 'No results from NSF record add')
    return response


def create_nsf_records_batch(
        vault: VaultOnline,
        record_specs: Iterable[Union[NsfRecordAddSpec, Mapping[str, Any]]],
        *,
        request_sync: bool = True,
        folder_key_cache: Optional[Dict[str, bytes]] = None) -> List[NsfModifyResult]:
    """Create up to 1000 NSF records in a single ``vault/records/v3/add`` request."""
    specs = [_normalize_record_add_spec(spec) for spec in record_specs]
    if not specs:
        raise ValueError('At least one record spec is required')
    if len(specs) > NSF_RECORD_ADD_BATCH_LIMIT:
        raise ValueError(f'Maximum {NSF_RECORD_ADD_BATCH_LIMIT} records at a time')

    record_uids, record_adds = _prepare_nsf_record_add_messages(
        vault, specs, folder_key_cache=folder_key_cache)
    response = _execute_nsf_records_add(vault, record_adds)
    results = _parse_batch_modify_response(response, record_uids)
    if request_sync:
        vault.sync_requested = True
        vault.run_pending_jobs()
    return results


def create_nsf_records(
        vault: VaultOnline,
        record_specs: Iterable[Union[NsfRecordAddSpec, Mapping[str, Any]]],
        *,
        request_sync: bool = True) -> List[NsfModifyResult]:
    """Create NSF records, chunking into batches of up to 1000 per API request."""
    specs = [_normalize_record_add_spec(spec) for spec in record_specs]
    if not specs:
        raise ValueError('At least one record spec is required')

    all_results: List[NsfModifyResult] = []
    folder_key_cache: Dict[str, bytes] = {}
    for batch_start in range(0, len(specs), NSF_RECORD_ADD_BATCH_LIMIT):
        batch = specs[batch_start:batch_start + NSF_RECORD_ADD_BATCH_LIMIT]
        is_last = batch_start + len(batch) >= len(specs)
        all_results.extend(create_nsf_records_batch(
            vault,
            batch,
            request_sync=request_sync and is_last,
            folder_key_cache=folder_key_cache,
        ))
    return all_results


def create_nsf_pam_configuration(
        vault: VaultOnline,
        record: Any,
        folder_uid: str,
        *,
        request_sync: bool = True) -> NsfModifyResult:
    """Create a PAM configuration in an NSF folder via vault/records/v3/add_pam_configuration.

    Matches Commander ``pam_configuration_create_record_nsf``: encrypts the record
    key with the NSF folder key (and owner data key) and posts to the PAM-specific
    v3 add endpoint instead of generic ``vault/records/v3/add``.
    """
    if not folder_uid:
        raise NsfError('NSF folder UID is required to create a PAM configuration')

    resolved = resolve_nsf_folder_uid(vault, folder_uid) or folder_uid
    if not is_nsf_folder(vault, resolved):
        raise NsfError(f'NSF folder not found: {folder_uid}')
    folder_uid = resolved

    if not getattr(record, 'record_uid', None):
        record.record_uid = utils.generate_uid()
    record_uid = record.record_uid
    record_key = utils.generate_aes_key()

    auth = vault.keeper_auth
    data_key = auth.auth_context.data_key
    folder_key = _get_folder_key(vault, folder_uid)

    schema = vault.vault_data.get_record_type_by_name(record.record_type)
    record_data = vault_extensions.extract_typed_record_data(record, schema)
    client_time = utils.current_milli_time()
    json_bytes = vault_extensions.get_padded_json_bytes(record_data)

    ra = record_endpoints_pb2.RecordAdd()
    ra.recordUid = utils.base64_url_decode(record_uid)
    ra.clientModifiedTime = client_time
    ra.folderUid = utils.base64_url_decode(folder_uid)
    ra.recordKey = crypto.encrypt_aes_v2(record_key, folder_key)
    ra.recordKeyEncryptedBy = folder_pb2.ENCRYPTED_BY_PARENT_KEY
    ra.recordKeyEncryptedByOwnerKey = crypto.encrypt_aes_v2(record_key, data_key)
    ra.recordKeyType = folder_pb2.encrypted_by_data_key_gcm
    ra.data = crypto.encrypt_aes_v2(json_bytes, record_key)

    if auth.auth_context.enterprise_ec_public_key:
        audit_data = vault_extensions.extract_audit_data(record)
        if audit_data:
            ra.audit.version = 0
            ra.audit.data = crypto.encrypt_ec(
                json.dumps(audit_data).encode('utf-8'),
                auth.auth_context.enterprise_ec_public_key)

    rq = record_endpoints_pb2.RecordsAddRequest()
    rq.clientTime = client_time
    rq.records.append(ra)

    response = auth.execute_auth_rest(
        'vault/records/v3/add_pam_configuration',
        rq,
        response_type=record_pb2.RecordsModifyResponse)
    assert response is not None

    result = _parse_modify_response(response, record_uid)
    if not result.success:
        raise KeeperApiError(result.status, result.message or 'Failed to create PAM configuration record')
    if request_sync:
        vault.sync_requested = True
        vault.run_pending_jobs()
    return result


def create_nsf_record(
        vault: VaultOnline,
        *,
        title: str,
        record_type: str,
        folder_uid: Optional[str] = None,
        fields: Optional[Mapping[str, Any]] = None,
        notes: Optional[str] = None,
        record_data: Optional[Mapping[str, Any]] = None,
        request_sync: bool = True) -> NsfModifyResult:
    """Create an NSF record."""
    spec = NsfRecordAddSpec(
        title=title,
        record_type=record_type,
        folder_uid=folder_uid,
        fields=fields,
        notes=notes,
        record_data=record_data,
    )
    results = create_nsf_records_batch(vault, [spec], request_sync=request_sync)
    result = results[0]
    if not result.success:
        raise KeeperApiError(result.status, result.message)
    return result


def update_nsf_record(
        vault: VaultOnline,
        record_uid: str,
        *,
        title: Optional[str] = None,
        record_type: Optional[str] = None,
        fields: Optional[Mapping[str, Any]] = None,
        notes: Optional[str] = None,
        record_data: Optional[Mapping[str, Any]] = None,
        request_sync: bool = True) -> NsfModifyResult:
    """Update an NSF record."""
    resolved = resolve_nsf_record_uid(vault, record_uid) or record_uid
    if not is_nsf_record(vault, resolved):
        raise NsfError(f'NSF record not found: {record_uid}')
    record_uid = resolved

    record_key = _get_record_key(vault, record_uid)
    storage_row = _nsf_view(vault).storage.records.get_entity(record_uid)
    revision = storage_row.revision if storage_row else 0

    if record_data is not None:
        data = dict(record_data)
    else:
        entry = _nsf_view(vault).get_record(record_uid)
        data = _parse_record_payload(entry.decrypted_data if entry else None)
        if not data:
            data = {'fields': []}
        if title is not None:
            data['title'] = title
        if record_type is not None:
            data['type'] = record_type
        if fields is not None:
            by_type: Dict[str, List[Any]] = {}
            for existing in data.get('fields') or []:
                if isinstance(existing, dict):
                    by_type.setdefault(existing.get('type', ''), []).append(existing)
            for ft, fv in fields.items():
                val = fv if isinstance(fv, list) else [fv]
                if ft in by_type and by_type[ft]:
                    by_type[ft][0]['value'] = val
                else:
                    data.setdefault('fields', []).append({'type': ft, 'value': val})
        if notes is not None:
            data['notes'] = notes

    ru = record_pb2.RecordUpdate()
    ru.record_uid = utils.base64_url_decode(record_uid)
    ru.client_modified_time = utils.current_milli_time()
    ru.revision = revision
    ru.data = crypto.encrypt_aes_v2(vault_extensions.get_padded_json_bytes(data), record_key)

    rq = record_pb2.RecordsUpdateRequest()
    rq.client_time = utils.current_milli_time()
    rq.records.append(ru)

    auth = vault.keeper_auth
    response = auth.execute_auth_rest(
        'vault/records/v3/update', rq, response_type=record_pb2.RecordsModifyResponse)
    if response is None:
        response = auth.execute_auth_rest(
            'vault/records_update', rq, response_type=record_pb2.RecordsModifyResponse)
    assert response is not None

    result = _parse_modify_response(response, record_uid)
    if not result.success:
        raise KeeperApiError(result.status, result.message)
    if request_sync:
        vault.sync_requested = True
        vault.run_pending_jobs()
    return result


def update_nsf_typed_record(
        vault: VaultOnline,
        record: vault_record.TypedRecord,
        *,
        request_sync: bool = True) -> NsfModifyResult:
    """Update an NSF typed record, including record-link adds/removes for file/script refs.

    In sync with the classic ``record_management.update_record`` flow so PAM
    rotation scripts (and other fileRef/script attachments) work on NSF records.
    """
    from . import vault_record as vr

    if not isinstance(record, vr.TypedRecord) or not record.record_uid:
        raise NsfError('TypedRecord with record_uid is required')
    record_uid = resolve_nsf_record_uid(vault, record.record_uid) or record.record_uid
    if not is_nsf_record(vault, record_uid):
        raise NsfError(f'NSF record not found: {record.record_uid}')
    record.record_uid = record_uid

    record_key = _get_record_key(vault, record_uid)
    storage_row = _nsf_view(vault).storage.records.get_entity(record_uid)
    revision = storage_row.revision if storage_row else 0

    existing = vr.TypedRecord()
    existing.record_uid = record_uid
    try:
        meta = load_nsf_record_metadata(vault, record_uid)
        existing.load_record_data({
            'type': meta.get('type') or '',
            'title': meta.get('title') or record_uid,
            'notes': meta.get('notes') or '',
            'fields': meta.get('fields') or [],
            'custom': meta.get('custom') or [],
        })
    except NsfError:
        pass

    data = vault_extensions.extract_typed_record_data(record, None)
    ru = record_pb2.RecordUpdate()
    ru.record_uid = utils.base64_url_decode(record_uid)
    ru.client_modified_time = utils.current_milli_time()
    ru.revision = revision
    ru.data = crypto.encrypt_aes_v2(vault_extensions.get_padded_json_bytes(data), record_key)

    existing_refs = vault_extensions.extract_typed_record_refs(existing)
    refs = vault_extensions.extract_typed_record_refs(record)
    for ref_uid in refs.difference(existing_refs):
        ref_key = None
        if record.linked_keys and ref_uid in record.linked_keys:
            ref_key = record.linked_keys[ref_uid]
        if not ref_key:
            try:
                ref_key = vault.vault_data.get_record_key(ref_uid)
            except Exception:
                ref_key = None
        if not ref_key and vault.nsf_data:
            entry = vault.nsf_data.get_record(ref_uid)
            if entry:
                ref_key = entry.record_key
        if not ref_key:
            continue
        link = record_pb2.RecordLink()
        link.record_uid = utils.base64_url_decode(ref_uid)
        link.record_key = crypto.encrypt_aes_v2(ref_key, record_key)
        ru.record_links_add.append(link)
    for ref_uid in existing_refs.difference(refs):
        ru.record_links_remove.append(utils.base64_url_decode(ref_uid))

    rq = record_pb2.RecordsUpdateRequest()
    rq.client_time = utils.current_milli_time()
    rq.records.append(ru)

    auth = vault.keeper_auth
    response = auth.execute_auth_rest(
        'vault/records/v3/update', rq, response_type=record_pb2.RecordsModifyResponse)
    if response is None:
        response = auth.execute_auth_rest(
            'vault/records_update', rq, response_type=record_pb2.RecordsModifyResponse)
    assert response is not None

    result = _parse_modify_response(response, record_uid)
    if not result.success:
        raise KeeperApiError(result.status, result.message)
    if request_sync:
        vault.sync_requested = True
        vault.run_pending_jobs()
    return result


def get_nsf_record_details(
        vault: VaultOnline,
        record_uids: Iterable[str],
        record_keys: Optional[Mapping[str, bytes]] = None,
        include_payload: bool = False) -> Dict[str, Any]:
    """``vault/get_records_details`` — title/type when cache lacks decrypted payload.

    ``record_keys`` supplies keys for records absent from the NSF view (e.g. trashed records).
    ``include_payload`` adds the decrypted record JSON (including secret field values) as ``payload``.
    """
    known_keys = dict(record_keys or {})
    uids = [u if u in known_keys else (resolve_nsf_record_uid(vault, u) or u) for u in record_uids]
    uids = [u for u in uids if u]
    if not uids:
        raise NsfError('At least one record UID is required')

    view = _nsf_view(vault)
    keys_by_uid: Dict[str, bytes] = {
        entry.record_uid: entry.record_key
        for entry in view.records()
        if entry.record_key
    }
    for uid, key in known_keys.items():
        keys_by_uid.setdefault(uid, key)

    out_data: List[Dict[str, Any]] = []
    forbidden: List[str] = []
    for i in range(0, len(uids), _RECORD_DETAILS_CHUNK):
        chunk = uids[i:i + _RECORD_DETAILS_CHUNK]
        rq = record_pb2.GetRecordDataWithAccessInfoRequest()
        rq.clientTime = utils.current_milli_time()
        rq.recordDetailsInclude = record_pb2.DATA_PLUS_SHARE
        for uid in chunk:
            try:
                rq.recordUid.append(utils.base64_url_decode(uid))
            except Exception:
                pass
        if not rq.recordUid:
            continue
        rs = vault.keeper_auth.execute_auth_rest(
            _RECORD_DETAILS_URL,
            rq,
            response_type=record_pb2.GetRecordDataWithAccessInfoResponse)
        if rs is None:
            continue
        for nop in rs.noPermissionRecordUid:
            forbidden.append(utils.base64_url_encode(nop))
        for item in rs.recordDataWithAccessInfo:
            record_uid = utils.base64_url_encode(item.recordUid) if item.recordUid else ''
            record_data = item.recordData
            if not record_uid or record_data is None:
                continue
            record_key = _resolve_record_key_for_details(
                vault, record_data, record_uid, keys_by_uid)
            if not record_key:
                continue
            plain = _decrypt_record_details_payload(record_data, record_key)
            if not plain:
                continue
            payload = _parse_record_payload(plain.decode('utf-8'))
            detail = {
                'record_uid': record_uid,
                'title': str(payload.get('title') or 'Unknown'),
                'type': str(payload.get('type') or 'Unknown'),
                'revision': int(record_data.revision or 0),
                'version': int(record_data.version or 0),
            }
            if include_payload:
                detail['payload'] = payload
            out_data.append(detail)
    return {'data': out_data, 'forbidden_records': forbidden}


_RECORD_ACCESS_CHUNK = 100


def get_nsf_record_accesses(
        vault: VaultOnline,
        record_uids: Iterable[str],
        show_inherited: bool = False,
        show_denied: bool = False) -> Dict[str, Any]:
    """``vault/records/v3/details/access``, chunked at 100 UIDs per request.

    Follows ``pageInfo`` paging within each chunk, so the result is complete.

    By default only direct, non-denied rows are returned. Pass
    ``show_inherited=True`` and/or ``show_denied=True`` to include inherited /
    denied rows. Code that reasons about effective access (permission checks,
    sharing, revocation) must pass both as True, otherwise it sees an
    incomplete picture.
    """
    uids = [resolve_nsf_record_uid(vault, u) or u for u in record_uids]
    uids = [u for u in uids if u]
    if not uids:
        raise NsfError('At least one record UID is required')

    result: Dict[str, Any] = {'record_accesses': [], 'forbidden_records': []}
    for i in range(0, len(uids), _RECORD_ACCESS_CHUNK):
        chunk = uids[i:i + _RECORD_ACCESS_CHUNK]
        for rs in _fetch_record_access_pages(vault, chunk):
            _add_record_access_rows(rs, result, show_inherited, show_denied)
    result['forbidden_records'] = list(dict.fromkeys(result['forbidden_records']))
    return result


_RECORD_ACCESS_PAGE_SIZE = 500
"""Server maximum rows per ``vault/records/v3/details/access`` page."""

_RECORD_ACCESS_MAX_PAGES = 50
"""Safety cap on pages consumed per UID chunk."""


def _fetch_record_access_pages(
        vault: VaultOnline, chunk: List[str]) -> Iterable[record_details_pb2.RecordAccessResponse]:
    """Yield every page of ``vault/records/v3/details/access`` for one UID chunk.

    The first request is sent without ``page`` (an explicit page size on the first
    request returned incomplete accessor lists for some vaults); follow-ups request
    the next page using the returned cursor.
    """
    page: Optional[pagination_pb2.Page] = None
    for _ in range(_RECORD_ACCESS_MAX_PAGES):
        rq = record_details_pb2.RecordAccessRequest()
        for uid in chunk:
            rq.recordUids.append(utils.base64_url_decode(uid))
        if page is not None:
            rq.page.CopyFrom(page)
        rs = vault.keeper_auth.execute_auth_rest(
            'vault/records/v3/details/access', rq, response_type=record_details_pb2.RecordAccessResponse)
        if rs is None:
            return
        yield rs
        if not rs.HasField('pageInfo') or not rs.pageInfo.hasMore:
            return
        page_number = (page.pageNumber if page is not None else 1)
        page = pagination_pb2.Page(
            pageNumber=(rs.pageInfo.pageNumber or page_number) + 1,
            pageSize=_RECORD_ACCESS_PAGE_SIZE,
            cursorToken=rs.pageInfo.cursorToken)
    utils.get_logger().warning(
        'Record access listing stopped after %d pages; results may be incomplete', _RECORD_ACCESS_MAX_PAGES)


def _add_record_access_rows(
        rs: record_details_pb2.RecordAccessResponse,
        result: Dict[str, Any],
        show_inherited: bool,
        show_denied: bool) -> None:
    for ra in rs.recordAccesses:
        d = ra.data
        ai = ra.accessorInfo
        if not _include_access_row(bool(d.inherited), bool(d.deniedAccess), show_inherited, show_denied):
            continue
        ao = {
            'record_uid': utils.base64_url_encode(d.recordUid),
            'accessor_name': ai.name,
            'access_type': folder_pb2.AccessType.Name(d.accessType) if hasattr(d, 'accessType') else 'UNKNOWN',
            'access_type_uid': utils.base64_url_encode(d.accessTypeUid),
            'owner': getattr(d, 'owner', False),
            'inherited': bool(getattr(d, 'inherited', False)),
            'access_role_type': int(getattr(d, 'accessRoleType', 0) or 0),
        }
        for flag in ('can_view_title', 'can_edit', 'can_view', 'can_list_access',
                     'can_update_access', 'can_delete', 'can_change_ownership',
                     'can_request_access', 'can_approve_access', 'denied_access'):
            if flag == 'denied_access':
                ao[flag] = getattr(d, 'deniedAccess', False)
            else:
                ao[flag] = getattr(d, flag, False)
        result['record_accesses'].append(ao)
    for fu in rs.forbiddenRecords:
        result['forbidden_records'].append(utils.base64_url_encode(fu))


def _load_share_object_usernames(vault: VaultOnline) -> Dict[str, str]:
    """Map account UID -> username from one ``vault/get_share_objects`` call; empty on error."""
    usernames: Dict[str, str] = {}
    try:
        rq = record_pb2.GetShareObjectsRequest()
        rs = vault.keeper_auth.execute_auth_rest('vault/get_share_objects', rq, response_type=record_pb2.GetShareObjectsResponse)
        if rs is not None:
            for user_list in (rs.shareRelationships, rs.shareFamilyUsers,
                              rs.shareEnterpriseUsers, rs.shareMCEnterpriseUsers):
                for su in user_list:
                    if su.userAccountUid:
                        usernames.setdefault(utils.base64_url_encode(su.userAccountUid), su.username)
    except Exception as e:
        utils.get_logger().debug('NSF username lookup failed: %s', e)
    return usernames


class _UsernameResolver:
    """Resolves accessor UIDs to usernames, loading the share-objects list at most once."""

    def __init__(self, vault: VaultOnline) -> None:
        self._vault = vault
        self._usernames: Optional[Dict[str, str]] = None

    def get(self, uid_b64: str) -> Optional[str]:
        if self._usernames is None:
            self._usernames = _load_share_object_usernames(self._vault)
        return self._usernames.get(uid_b64)


# Smaller than the 100-UID API limit: larger folder batches can drop accessor rows.
_FOLDER_ACCESS_CHUNK = 25


_FOLDER_ACCESS_MAX_PAGES = 50
"""Safety cap on continuation-token pages consumed per UID chunk."""


def _include_access_row(inherited: bool, denied: bool, show_inherited: bool, show_denied: bool) -> bool:
    """Shared inherited/denied filter for folder and record access rows."""
    if inherited and not show_inherited:
        return False
    if denied and not show_denied:
        return False
    return True


def _parse_folder_accessor(
        usernames: Optional[_UsernameResolver],
        a: Any,
        show_inherited: bool = False,
        show_denied: bool = False) -> Optional[Dict[str, Any]]:
    """Parse one folder accessor row, or return None when it is filtered out.

    ``usernames`` resolves ``AT_USER`` accessors; None leaves ``username`` empty.
    """
    if not _include_access_row(bool(a.inherited), bool(a.deniedAccess), show_inherited, show_denied):
        return None
    auid = utils.base64_url_encode(a.accessTypeUid)
    at = folder_pb2.AccessType.Name(a.accessType)
    rt = folder_pb2.AccessRoleType.Name(a.accessRoleType)
    username = None
    if at == 'AT_USER' and usernames is not None:
        username = usernames.get(auid)
    ai = {
        'accessor_uid': auid, 'access_type': at, 'role': rt,
        'access_role_type': int(a.accessRoleType),
        'inherited': bool(a.inherited),
        'denied_access': bool(a.deniedAccess),
        'hidden': bool(a.hidden),
        'username': username,
        'date_created': a.dateCreated or None,
        'last_modified': a.lastModified or None,
    }
    if at == 'AT_OWNER':
        ai['owner'] = True
    if a.HasField('permissions'):
        p = a.permissions
        ai['permissions'] = {
            'can_add': bool(p.canAdd), 'can_remove': bool(p.canRemove),
            'can_delete': bool(p.canDelete),
            'can_list_access': bool(p.canListAccess),
            'can_update_access': bool(p.canUpdateAccess),
            'can_change_ownership': bool(p.canChangeOwnership),
            'can_edit_records': bool(p.canEditRecords),
            'can_view_records': bool(p.canViewRecords),
            'can_approve_access': bool(p.canApproveAccess),
            'can_request_access': bool(p.canRequestAccess),
            'can_update_setting': bool(p.canUpdateSetting),
            'can_list_records': bool(p.canListRecords),
            'can_list_folders': bool(p.canListFolders),
        }
    return ai


def _fetch_nsf_folder_access_chunk(
        vault: VaultOnline,
        chunk: List[str],
        show_inherited: bool = False,
        show_denied: bool = False,
        usernames: Optional[_UsernameResolver] = None) -> Dict[str, Dict[str, Any]]:
    """Fetch access details for one UID chunk, fully draining continuation pages."""
    accumulated: Dict[str, Dict[str, Any]] = {}
    continuation_token = None
    for _ in range(_FOLDER_ACCESS_MAX_PAGES):
        rq = folder_access_pb2.GetFolderAccessRequest()
        for uid in chunk:
            rq.folderUid.append(utils.base64_url_decode(uid))
        if continuation_token is not None:
            rq.continuationToken.lastModified = continuation_token
        rs = vault.keeper_auth.execute_auth_rest(
            'vault/folders/v3/access', rq, response_type=folder_access_pb2.GetFolderAccessResponse)
        if rs is None:
            break

        for fr in rs.folderAccessResults:
            fuid = utils.base64_url_encode(fr.folderUid)
            if fr.HasField('error'):
                err = fr.error
                accumulated[fuid] = {
                    'folder_uid': fuid,
                    'error': {'status': folder_pb2.FolderModifyStatus.Name(err.status),
                              'message': err.message},
                    'success': False}
            else:
                accessors = []
                for a in fr.accessors:
                    parsed = _parse_folder_accessor(usernames, a, show_inherited, show_denied)
                    if parsed is not None:
                        accessors.append(parsed)
                entry = accumulated.setdefault(
                    fuid, {'folder_uid': fuid, 'accessors': [], 'success': True})
                entry['accessors'].extend(accessors)

        if not rs.hasMore or not rs.HasField('continuationToken'):
            break
        continuation_token = rs.continuationToken.lastModified
    return accumulated


def get_nsf_folder_access(
        vault: VaultOnline,
        folder_uids: Iterable[str],
        show_inherited: bool = False,
        show_denied: bool = False,
        resolve_usernames: bool = True) -> Dict[str, Any]:
    """``vault/folders/v3/access``, chunked at 25 UIDs per request.

    By default only direct, non-denied rows are returned. Pass
    ``show_inherited=True`` and/or ``show_denied=True`` to include inherited /
    denied rows. Code that reasons about effective access (permission checks,
    sharing, revocation) must pass both as True, otherwise it sees an
    incomplete picture.

    Fully drains continuation-token pagination within each chunk before
    moving to the next, so the returned ``results`` are always complete —
    there is no caller-facing ``has_more``/``continuation_token`` to track.

    ``AT_USER`` rows get a ``username`` from one ``vault/get_share_objects`` call per
    invocation. Pass ``resolve_usernames=False`` to skip that call; ``username`` is then None.
    """
    uids: List[str] = []
    for raw in folder_uids:
        resolved = resolve_nsf_folder_uid(vault, raw) or raw
        if resolved:
            uids.append(resolved)
    if not uids:
        raise NsfError('At least one folder UID is required')

    usernames = _UsernameResolver(vault) if resolve_usernames else None
    results: List[Dict[str, Any]] = []
    for i in range(0, len(uids), _FOLDER_ACCESS_CHUNK):
        chunk = uids[i:i + _FOLDER_ACCESS_CHUNK]
        accumulated = _fetch_nsf_folder_access_chunk(vault, chunk, show_inherited, show_denied, usernames)
        results.extend(accumulated.values())
    return {'results': results}


def load_nsf_access_details(vault: VaultOnline, load_folder: bool = False, load_record: bool = False,
                            resolve_usernames: bool = True) -> Dict[str, int]:
    """Fetch access details for every NSF folder/record and cache them on ``vault.nsf_data``.

    Scans all folder and record UIDs currently known to the NSF cache
    (``vault.nsf_data``), fetches their access details via
    :func:`get_nsf_folder_access` / :func:`get_nsf_record_accesses`, and stores
    the results back onto ``vault.nsf_data`` — folders keyed by folder UID (the
    full result entry returned by :func:`get_nsf_folder_access`), records keyed
    by record UID (the list of accessor rows for that record).

    The cache always holds the complete access state, including inherited and
    denied rows; filter at read time if only direct access is wanted.
    ``resolve_usernames=False`` skips the folder accessor username lookup.
    """
    view = _nsf_view(vault)
    if not load_folder and not load_record:
        raise NsfError('Pass at least one of load_folder or load_record to load access details for NSF cache')
    folder_uid_list = [f.folder_uid for f in view.folders()] if load_folder else []
    record_uid_list = [r.record_uid for r in view.records()] if load_record else []
    if not folder_uid_list and not record_uid_list:
        raise NsfError('NSF cache has no folders or records to load access details for')

    loaded = {'folders': 0, 'records': 0}

    if folder_uid_list:
        access = get_nsf_folder_access(vault, folder_uid_list, show_inherited=True, show_denied=True,
                                       resolve_usernames=resolve_usernames)
        for fr in access.get('results') or []:
            fuid = fr.get('folder_uid')
            if not fuid:
                continue
            view.set_nsf_folder_access_detail(fuid, fr)
            loaded['folders'] += 1

    if record_uid_list:
        access = get_nsf_record_accesses(vault, record_uid_list, show_inherited=True, show_denied=True)
        by_uid: Dict[str, List[Dict[str, Any]]] = {}
        for ao in access.get('record_accesses') or []:
            by_uid.setdefault(ao['record_uid'], []).append(ao)
        for uid in record_uid_list:
            view.set_nsf_record_access_detail(uid, by_uid.get(uid, []))
            loaded['records'] += 1

    return loaded


def get_nsf_access_details_from_cache(vault: VaultOnline, record_uid: str = None, folder_uid: str = None) -> Dict[str, Any]:
    view = _nsf_view(vault)
    if record_uid:
        record = view.get_record(record_uid)
        if not record:
            raise NsfError(f'NSF record not found: {record_uid}')
        return vault.nsf_data._record_access_details.get(record_uid) or {}
    if folder_uid:
        folder = view.get_folder(folder_uid)
        if not folder:
            raise NsfError(f'NSF folder not found: {folder_uid}')
        return vault.nsf_data._folder_access_details.get(folder_uid) or {}
    raise ValueError("At least one of record_uid or folder_uid is required")


def _request_sync(vault: VaultOnline, request_sync: bool) -> None:
    if request_sync:
        vault.sync_requested = True
        vault.run_pending_jobs()


def _api_parent_uid(parent_uid: Optional[str]) -> Optional[str]:
    if not parent_uid or parent_uid == ROOT_FOLDER_UID:
        return None
    return parent_uid


def find_nsf_child_folder(
        vault: VaultOnline,
        folder_name: str,
        parent_uid: Optional[str] = None) -> Optional[str]:
    """Return child folder UID matching name under parent (case-insensitive).

    ``parent_uid=None`` (or the root sentinel) means a direct child of the NSF root.
    """
    view = _nsf_view(vault)
    known_folders = {f.folder_uid for f in view.folders()}
    name_lower = folder_name.casefold()
    looking_for_root = _api_parent_uid(parent_uid) is None

    for folder in view.folders():
        if (folder.name or '').casefold() != name_lower:
            continue
        raw_parent = folder.parent_uid or ''
        if looking_for_root:
            if _is_nsf_root_child_folder(folder, known_folders):
                return folder.folder_uid
        elif raw_parent == parent_uid:
            return folder.folder_uid
    return None


def _decrypt_folder_payload(encrypted_data_b64: str, folder_key: bytes) -> Dict[str, Any]:
    if not encrypted_data_b64:
        return {}
    try:
        data_bytes = crypto.decrypt_aes_v2(utils.base64_url_decode(encrypted_data_b64), folder_key)
        payload = json.loads(data_bytes.decode('utf-8'))
        return payload if isinstance(payload, dict) else {}
    except Exception:
        return {}


def _encrypt_folder_key(folder_key: bytes, parent_key: bytes) -> bytes:
    return crypto.encrypt_aes_v2(folder_key, parent_key)


def _create_folder_data_message(
        folder_uid: str,
        folder_name: str,
        encryption_key: bytes,
        *,
        parent_uid: Optional[str] = None,
        inherit_permissions: bool = True,
        color: Optional[str] = None,
        owner_username: Optional[str] = None,
        owner_account_uid: Optional[bytes] = None) -> folder_pb2.FolderData:
    fd = folder_pb2.FolderData()
    fd.folderUid = utils.base64_url_decode(folder_uid)
    data_dict: Dict[str, Any] = {'name': folder_name}
    if color and color != 'none':
        data_dict['color'] = color
    fd.data = crypto.encrypt_aes_v2(json.dumps(data_dict).encode('utf-8'), encryption_key)
    api_parent = _api_parent_uid(parent_uid)
    if api_parent:
        fd.parentUid = utils.base64_url_decode(api_parent)
    fd.type = folder_pb2.UT_NORMAL
    fd.inheritUserPermissions = (
        folder_pb2.BOOLEAN_TRUE if inherit_permissions else folder_pb2.BOOLEAN_FALSE)
    if owner_username or owner_account_uid:
        oi = folder_pb2.UserInfo()
        if owner_username:
            oi.username = owner_username
        if owner_account_uid:
            oi.accountUid = owner_account_uid
        fd.ownerInfo.CopyFrom(oi)
    return fd


def _prepare_folder_for_creation(
        vault: VaultOnline,
        folder_uid: str,
        folder_name: str,
        parent_uid: Optional[str],
        color: Optional[str],
        inherit_permissions: bool,
        known_keys: Optional[Dict[str, bytes]] = None) -> folder_pb2.FolderData:
    folder_key = os.urandom(32)
    auth = vault.keeper_auth.auth_context
    enc_key = auth.data_key
    api_parent = _api_parent_uid(parent_uid)
    if api_parent:
        if known_keys and api_parent in known_keys:
            enc_key = known_keys[api_parent]
        else:
            try:
                enc_key = _get_folder_key(vault, api_parent)
            except NsfError:
                pass
    if known_keys is not None:
        known_keys[folder_uid] = folder_key
    encrypted_fk = _encrypt_folder_key(folder_key, enc_key)
    username = getattr(vault.keeper_auth, 'login', None) or ''
    fd = _create_folder_data_message(
        folder_uid, folder_name, folder_key,
        parent_uid=parent_uid,
        inherit_permissions=inherit_permissions,
        color=color,
        owner_username=username or None,
        owner_account_uid=auth.account_uid or None,
    )
    fd.folderKey = encrypted_fk
    return fd


def _parse_folder_modify_result(
        response: Any,
        folder_uid: str,
        results_attr: str) -> NsfFolderModifyResult:
    results = getattr(response, results_attr, None) or []
    if not results:
        raise KeeperApiError('no_results', 'No results from folder modify response')
    row = results[0]
    status_name = folder_pb2.FolderModifyStatus.Name(row.status)
    return NsfFolderModifyResult(
        folder_uid=folder_uid,
        success=row.status == folder_pb2.SUCCESS,
        status=status_name,
        message=row.message,
    )


def create_nsf_folder(
        vault: VaultOnline,
        folder_name: str,
        *,
        parent_uid: Optional[str] = None,
        color: Optional[str] = None,
        inherit_permissions: bool = True,
        request_sync: bool = True) -> NsfFolderModifyResult:
    """Create an NSF folder."""
    if parent_uid:
        resolved = resolve_nsf_folder_uid(vault, parent_uid) or parent_uid
        if resolved and resolved != ROOT_FOLDER_UID and not is_nsf_folder(vault, resolved):
            raise NsfError(f'NSF parent folder not found: {parent_uid}')
        parent_uid = resolved

    folder_uid = utils.generate_uid()
    fd = _prepare_folder_for_creation(
        vault, folder_uid, folder_name, parent_uid, color, inherit_permissions)
    rq = folder_pb2.FolderAddRequest()
    rq.folderData.append(fd)
    response = vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/add', rq, response_type=folder_pb2.FolderAddResponse)
    assert response is not None
    result = _parse_folder_modify_result(response, folder_uid, 'folderAddResults')
    if not result.success:
        raise KeeperApiError(result.status, result.message)
    _request_sync(vault, request_sync)
    return result


def create_nsf_folders_batch(
        vault: VaultOnline,
        folders: List[Tuple[str, str, Optional[str], bool]],
        *,
        request_sync: bool = True) -> List[NsfFolderModifyResult]:
    """Create several NSF folders using as few requests as possible.

    ``folders`` is a list of ``(key, name, parent, inherit_permissions)`` where
    ``parent`` is an existing NSF folder UID, ``None`` for the root, or the ``key``
    of an earlier entry in the same list. Folders are sent parent-before-child, one
    request per nesting level, so parents need not be synced locally yet.
    Raises ``KeeperApiError`` on the first failure; results are returned in input order.
    """
    uid_by_key: Dict[str, str] = {}
    depth_by_key: Dict[str, int] = {}
    for key, _name, parent, _inherit in folders:
        if parent in uid_by_key or parent in depth_by_key:
            depth_by_key[key] = depth_by_key[parent] + 1
        else:
            depth_by_key[key] = 0
        uid_by_key[key] = utils.generate_uid()

    known_keys: Dict[str, bytes] = {}
    results: Dict[str, NsfFolderModifyResult] = {}
    max_depth = max(depth_by_key.values(), default=-1)
    for depth in range(max_depth + 1):
        level = [f for f in folders if depth_by_key[f[0]] == depth]
        for offset in range(0, len(level), 100):
            chunk = level[offset:offset + 100]
            rq = folder_pb2.FolderAddRequest()
            for key, name, parent, inherit in chunk:
                parent_uid = uid_by_key.get(parent, parent) if parent else None
                rq.folderData.append(_prepare_folder_for_creation(
                    vault, uid_by_key[key], name, parent_uid, None, inherit, known_keys))
            response = vault.keeper_auth.execute_auth_rest(
                'vault/folders/v3/add', rq, response_type=folder_pb2.FolderAddResponse)
            assert response is not None
            rows = list(response.folderAddResults)
            if len(rows) != len(chunk):
                raise KeeperApiError('no_results', 'Unexpected folder add response')
            for (key, _n, _p, _i), row in zip(chunk, rows):
                res = NsfFolderModifyResult(
                    folder_uid=uid_by_key[key],
                    success=row.status == folder_pb2.SUCCESS,
                    status=folder_pb2.FolderModifyStatus.Name(row.status),
                    message=row.message)
                if not res.success:
                    raise KeeperApiError(res.status, res.message)
                results[key] = res
    _request_sync(vault, request_sync and bool(results))
    return [results[f[0]] for f in folders]


def update_nsf_folder(
        vault: VaultOnline,
        folder_identifier: str,
        *,
        folder_name: Optional[str] = None,
        color: Optional[str] = None,
        inherit_permissions: Optional[bool] = None,
        request_sync: bool = True) -> NsfFolderModifyResult:
    """Rename or recolor an NSF folder."""
    if folder_name is None and color is None and inherit_permissions is None:
        raise NsfError('At least one of folder_name, color, or inherit_permissions is required')

    folder_uid = resolve_nsf_folder_uid(vault, folder_identifier) or folder_identifier
    if not is_nsf_folder(vault, folder_uid):
        raise NsfError(f'NSF folder not found: {folder_identifier}')

    folder_key = _get_folder_key(vault, folder_uid)
    row = _nsf_view(vault).storage.folders.get_entity(folder_uid)
    payload = _decrypt_folder_payload(row.data if row else '', folder_key)
    node = _nsf_view(vault).get_folder(folder_uid)

    dd: Dict[str, Any] = {}
    dd['name'] = folder_name if folder_name is not None else (node.name if node else payload.get('name', ''))
    if color is not None:
        if color not in ('none', ''):
            dd['color'] = color
    elif payload.get('color') and payload.get('color') != 'none':
        dd['color'] = payload['color']

    fd = folder_pb2.FolderData()
    fd.folderUid = utils.base64_url_decode(folder_uid)
    fd.data = crypto.encrypt_aes_v2(json.dumps(dd).encode('utf-8'), folder_key)
    if inherit_permissions is not None:
        fd.inheritUserPermissions = (
            folder_pb2.BOOLEAN_TRUE if inherit_permissions else folder_pb2.BOOLEAN_FALSE)

    rq = folder_pb2.FolderUpdateRequest()
    rq.folderData.append(fd)
    response = vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/update', rq, response_type=folder_pb2.FolderUpdateResponse)
    assert response is not None
    result = _parse_folder_modify_result(response, folder_uid, 'folderUpdateResults')
    if not result.success:
        raise KeeperApiError(result.status, result.message)
    _request_sync(vault, request_sync)
    return result


def _parse_remove_impact(impact_msg: Any) -> Optional[Dict[str, Any]]:
    if impact_msg is None or not impact_msg:
        return None
    return {
        'folders_count': getattr(impact_msg, 'folders_count', 0),
        'records_count': getattr(impact_msg, 'records_count', 0),
        'affected_users_count': getattr(impact_msg, 'affected_users_count', 0),
        'affected_teams_count': getattr(impact_msg, 'affected_teams_count', 0),
        'record_info': [
            {
                'record_uid': utils.base64_url_encode(ri.record_uid),
                'locations_count': ri.locations_count,
            }
            for ri in getattr(impact_msg, 'record_info', [])
        ],
        'warnings': list(getattr(impact_msg, 'warnings', [])),
    }


def _parse_remove_error(error_msg: Any) -> Optional[Dict[str, str]]:
    if error_msg is None or not error_msg:
        return None
    return {
        'code': remove_pb2.RemoveErrorCode.Name(error_msg.code),
        'message': error_msg.message,
    }


def _parse_record_remove_preview(response: remove_pb2.RemoveResponse) -> List[NsfRemovePreviewItem]:
    items: List[NsfRemovePreviewItem] = []
    for res in response.results:
        item_uid = utils.base64_url_encode(res.item_uid) if res.item_uid else ''
        folder_uid = utils.base64_url_encode(res.folder_uid) if res.folder_uid else ''
        items.append(NsfRemovePreviewItem(
            item_uid=item_uid,
            folder_uid=folder_uid,
            status=remove_pb2.RemoveStatus.Name(res.status),
            impact=_parse_remove_impact(res.impact if res.HasField('impact') else None),
            error=_parse_remove_error(res.error if res.HasField('error') else None),
        ))
    return items


_SUCCESSFUL_NSF_MOVE_RESULTS = {
    keeperdrive_move_pb2.MOVED,
    keeperdrive_move_pb2.TARGET_ALREADY_PRESENT_SOURCE_REMOVED,
}


def _normalize_nsf_move_destination(
        vault: VaultOnline,
        identifier: str) -> str:
    resolved = resolve_nsf_folder_uid(vault, identifier)
    if resolved:
        return resolved
    if identifier and identifier.casefold() in ('root', 'my drive'):
        return ROOT_FOLDER_UID
    if identifier and is_nsf_folder(vault, identifier):
        return identifier
    raise NsfError(f'NSF destination folder not found: {identifier}')


def _get_nsf_record_key_type(vault: VaultOnline, record_uid: str) -> int:
    """Return the stored NSF record-key encryption type."""
    links = _nsf_view(vault).storage.record_keys.get_links_by_subject(record_uid)
    for link in links:
        if link.record_key_type:
            return int(link.record_key_type)
    return folder_pb2.encrypted_by_data_key_gcm


def _parse_nsf_move_result(
        result: Any,
        *,
        item_uid: str,
        item_type: str,
        source_folder_uid: Optional[str],
        destination_folder_uid: str) -> NsfMoveResult:
    status = folder_pb2.FolderModifyStatus.Name(result.status)
    move_status = keeperdrive_move_pb2.MoveResultStatus.Name(result.move_result_status)
    success = (
        result.status == folder_pb2.SUCCESS
        and result.move_result_status in _SUCCESSFUL_NSF_MOVE_RESULTS
    )
    message = result.message or move_status
    return NsfMoveResult(
        item_uid=item_uid,
        item_type=item_type,
        source_folder_uid=source_folder_uid,
        destination_folder_uid=destination_folder_uid,
        success=success,
        status=status,
        message=message,
    )


def _validate_nsf_folder_move_destination(
        vault: VaultOnline,
        source_uid: str,
        destination_uid: str) -> None:
    if source_uid == ROOT_FOLDER_UID:
        raise NsfError('The NSF root folder cannot be moved')
    if source_uid == destination_uid:
        raise NsfError('Source and destination folders are the same')

    current_uid = destination_uid
    visited: set[str] = set()
    while current_uid and current_uid != ROOT_FOLDER_UID:
        if current_uid == source_uid:
            raise NsfError('Cannot move an NSF folder into itself or one of its descendants')
        if current_uid in visited:
            break
        visited.add(current_uid)
        folder = _nsf_view(vault).get_folder(current_uid)
        if folder is None:
            break
        current_uid = folder.parent_uid or ROOT_FOLDER_UID


def resolve_nsf_conversion_destination(vault: VaultOnline, folder_identifier: Optional[str]) -> str:
    """Resolve the destination folder UID or name for conversion; ``''`` means the NSF root.

    Raises ``NsfError`` when the folder is not found or the name matches more than one folder.
    """
    if not folder_identifier:
        return ''
    identifier = folder_identifier.strip()
    if identifier.casefold() in ('root', 'my drive', ROOT_FOLDER_UID.casefold()):
        return ''
    # Resolves an NSF folder UID or a unique folder name.
    destination_uid = resolve_nsf_folder_uid(vault, identifier)
    if destination_uid:
        return destination_uid
    lower = identifier.casefold()
    matches = [f.folder_uid for f in _nsf_view(vault).folders() if (f.name or '').casefold() == lower]
    if len(matches) > 1:
        raise NsfError(
            f'{len(matches)} NSF folders are named "{identifier}". Use the folder UID for this operation.')
    raise NsfError(f'Destination "{folder_identifier}" is not an NSF folder in the local cache.')


def convert_classic_records_to_nsf(
        vault: VaultOnline,
        record_uids: Iterable[str],
        folder_identifier: Optional[str] = None,
        *,
        request_sync: bool = True) -> List[NsfRecordConversionResult]:
    """Permanently convert owned classic records to NSF records in batches of 100."""
    if record_uids is None:
        raise NsfError('At least one classic record UID is required.')
    record_uids = list(record_uids)
    if not record_uids:
        raise NsfError('At least one classic record UID is required.')

    owner_key = vault.keeper_auth.auth_context.data_key
    if not owner_key or len(owner_key) != 32:
        raise NsfError('User data key must be a 32-byte AES key.')

    destination_uid = resolve_nsf_conversion_destination(vault, folder_identifier)
    destination_key = owner_key
    if destination_uid:
        destination_key = _get_folder_key(vault, destination_uid)
        if not destination_key or len(destination_key) != 32:
            raise NsfError(f'Destination folder key for "{destination_uid}" is invalid.')

    def skipped(uid: str, status: str, message: str) -> NsfRecordConversionResult:
        return NsfRecordConversionResult(record_uid=uid, status=status, message=message, skipped=True)

    results: List[Optional[NsfRecordConversionResult]] = [None] * len(record_uids)
    seen: set[str] = set()
    pending: List[Tuple[int, str, bytes]] = []
    for index, raw_uid in enumerate(record_uids):
        uid = raw_uid.strip() if isinstance(raw_uid, str) else ''
        if not uid:
            results[index] = skipped(str(raw_uid or ''), 'SKIPPED_INVALID_UID', 'Record UID is empty or invalid.')
            continue
        try:
            uid_bytes = utils.base64_url_decode(uid)
        except Exception:
            results[index] = skipped(uid, 'SKIPPED_INVALID_UID', 'Invalid Keeper record UID; skipped.')
            continue
        if len(uid_bytes) != 16 or utils.base64_url_encode(uid_bytes) != uid:
            results[index] = skipped(uid, 'SKIPPED_INVALID_UID', 'UID must be a canonical 16-byte Keeper UID; skipped.')
            continue
        if uid in seen:
            results[index] = skipped(uid, 'SKIPPED_DUPLICATE', 'Duplicate record UID; skipped.')
            continue
        seen.add(uid)
        if is_nsf_record(vault, uid):
            results[index] = skipped(uid, 'SKIPPED_ALREADY_NSF', 'Record is already an NSF record; skipped.')
            continue
        if vault.vault_data.get_record(uid) is None:
            results[index] = skipped(uid, 'SKIPPED_NOT_FOUND', 'Classic record was not found in the local cache; skipped.')
            continue
        record_key = vault.vault_data.get_record_key(uid)
        if not record_key or len(record_key) != 32:
            results[index] = skipped(uid, 'SKIPPED_INVALID_KEY', 'Classic record key is unavailable or invalid; skipped.')
            continue
        pending.append((index, uid, uid_bytes))

    status_messages = {
        keeperdrive_convert_pb2.OK: ('OK', 'Converted successfully.'),
        keeperdrive_convert_pb2.ENTERPRISE_NOT_KEEPER_DRIVE_ENABLED: ('ENTERPRISE_NOT_KEEPER_DRIVE_ENABLED', 'The enterprise is not Keeper Drive enabled.'),
        keeperdrive_convert_pb2.NOT_RECORD_OWNER: ('NOT_RECORD_OWNER', 'The record is not owned by the caller.'),
        keeperdrive_convert_pb2.RECORD_NOT_FOUND: ('RECORD_NOT_FOUND', 'No active owned record was found.'),
        keeperdrive_convert_pb2.RECORD_ALREADY_CONVERTED: ('RECORD_ALREADY_CONVERTED', 'The record is already an NSF record.'),
        keeperdrive_convert_pb2.FOLDER_ACCESS_DENIED: ('FOLDER_ACCESS_DENIED', 'The caller cannot add records to the destination folder.'),
        keeperdrive_convert_pb2.INVALID_FOLDER_KEY: ('INVALID_FOLDER_KEY', 'The destination folder key is invalid.'),
        keeperdrive_convert_pb2.INVALID_OWNER_KEY: ('INVALID_OWNER_KEY', 'The owner key is invalid.'),
        keeperdrive_convert_pb2.RECORD_NOT_LEGACY: ('RECORD_NOT_LEGACY', 'The record is not a classic record.'),
        keeperdrive_convert_pb2.TARGET_NOT_DRIVE_FOLDER: ('TARGET_NOT_DRIVE_FOLDER', 'The destination is not an NSF folder.'),
        keeperdrive_convert_pb2.RECORD_LINK_CHILD_NOT_OWNED: ('RECORD_LINK_CHILD_NOT_OWNED', 'A linked child record is not owned by the caller.'),
        keeperdrive_convert_pb2.RECORD_LINK_PARENT_NOT_OWNED: ('RECORD_LINK_PARENT_NOT_OWNED', 'A linked parent record is not owned by the caller.'),
        keeperdrive_convert_pb2.RECORD_LINK_RECORD_IN_TRASH: ("RECORD_LINK_RECORD_IN_TRASH", "A linked record is in the caller's trash."),
        keeperdrive_convert_pb2.INTERNAL_ERROR: ('INTERNAL_ERROR', 'The server could not complete the conversion.'),
        keeperdrive_convert_pb2.RECORD_LINK_CHILD_NOT_INCLUDED: ('RECORD_LINK_CHILD_NOT_INCLUDED', 'A linked classic record must also be included.'),
        keeperdrive_convert_pb2.RECORD_LINK_FILE_PROMOTION_FAILED: ('RECORD_LINK_FILE_PROMOTION_FAILED', 'A linked file attachment could not be promoted.'),
        keeperdrive_convert_pb2.RECORD_LINK_COMPONENT_FAILED: ('RECORD_LINK_COMPONENT_FAILED', 'A related record failed and this record was rolled back.'),
        keeperdrive_convert_pb2.RECORD_VERSION_NOT_CONVERTIBLE: ('RECORD_VERSION_NOT_CONVERTIBLE', 'The record version cannot be converted.'),
    }

    for offset in range(0, len(pending), 100):
        batch = pending[offset:offset + 100]
        request = keeperdrive_convert_pb2.ConvertRecordRequest()
        for _, uid, uid_bytes in batch:
            record_key = vault.vault_data.get_record_key(uid)
            request.records.add(
                record_uid=uid_bytes,
                folder_uid=utils.base64_url_decode(destination_uid) if destination_uid else b'',
                record_key_encrypted_by_folder_key=crypto.encrypt_aes_v2(record_key, destination_key),
                record_key_encrypted_by_owner_key=crypto.encrypt_aes_v2(record_key, owner_key),
            )
        requested = {uid for _, uid, _ in batch}
        try:
            response = vault.keeper_auth.execute_auth_rest(
                'vault/records/v3/convert', request,
                response_type=keeperdrive_convert_pb2.ConvertRecordResponse)
        except (OSError, TimeoutError, ConnectionError):
            # A transport failure can happen after the server has committed the conversion.
            for index, uid, _ in batch:
                results[index] = NsfRecordConversionResult(
                    record_uid=uid, status='RESPONSE_UNAVAILABLE',
                    message='No reliable conversion response was received. Refresh the vault and verify each record before retrying.',
                    outcome_uncertain=True)
            continue
        except KeeperApiError as exc:
            # A batch-level API error does not include per-record outcomes. Until
            # the backend guarantees that these responses are always pre-commit,
            # preserve the server code but mark the batch uncertain rather than
            # claiming that a permanent conversion definitely failed.
            error_code = str(getattr(exc, 'result_code', '') or 'API_ERROR')
            is_transport_error = error_code.casefold() == 'http_error'
            status = 'RESPONSE_UNAVAILABLE' if is_transport_error else error_code.upper()
            message = (
                'No reliable conversion response was received. Refresh the vault and verify each record before retrying.'
                if is_transport_error else
                f'The conversion batch returned API error {error_code!r}; the server commit state is not confirmed. '
                'Refresh the vault and verify each record before retrying.'
            )
            for index, uid, _ in batch:
                results[index] = NsfRecordConversionResult(
                    record_uid=uid, status=status, message=message,
                    outcome_uncertain=True)
            continue
        if response is None:
            for index, uid, _ in batch:
                results[index] = NsfRecordConversionResult(
                    record_uid=uid, status='RESPONSE_MISSING',
                    message='The conversion service returned no response. Refresh the vault and verify its state before retrying.',
                    outcome_uncertain=True)
            continue
        returned = {}
        duplicates = set()
        for item in response.results:
            returned_uid = utils.base64_url_encode(item.record_uid) if item.record_uid else ''
            if returned_uid not in requested:
                continue
            if returned_uid in returned:
                duplicates.add(returned_uid)
            else:
                returned[returned_uid] = item
        for index, uid, _ in batch:
            if uid in duplicates:
                results[index] = NsfRecordConversionResult(
                    record_uid=uid, status='RESULT_DUPLICATE',
                    message='The server returned multiple results for this record. Refresh the vault and verify its current state.',
                    outcome_uncertain=True)
            elif uid not in returned:
                results[index] = NsfRecordConversionResult(
                    record_uid=uid, status='RESULT_MISSING',
                    message='The server did not return a result for this record. Refresh the vault and verify its current state.',
                    outcome_uncertain=True)
            else:
                item = returned[uid]
                status, message = status_messages.get(
                    item.status,
                    (f'UNKNOWN_STATUS_{item.status}', f'The server returned unknown conversion status {item.status}; verify the record state after sync-down.'))
                results[index] = NsfRecordConversionResult(
                    record_uid=uid, status=status, message=message,
                    success=item.status == keeperdrive_convert_pb2.OK,
                    outcome_uncertain=(
                        item.status == keeperdrive_convert_pb2.CONVERT_RECORD_STATUS_UNSPECIFIED
                        or status.startswith('UNKNOWN_STATUS_')))

    final_results = [item for item in results if item is not None]
    if request_sync and any(r.success or r.outcome_uncertain for r in final_results):
        try:
            vault.sync_requested = True
            vault.run_pending_jobs()
        except Exception:
            warning = 'Vault refresh failed after conversion. Refresh the vault and verify record state before relying on cached data.'
            for result in final_results:
                if result.success or result.outcome_uncertain:
                    result.refresh_warning = warning
        else:
            _verify_uncertain_conversions(vault, final_results)
    return final_results


def _verify_uncertain_conversions(vault: VaultOnline, results: List[NsfRecordConversionResult]) -> None:
    """Resolve uncertain conversion outcomes from the refreshed vault.

    Conversion is permanent, so the caller must not retry a record whose outcome is unknown.
    After sync-down, a record present in the NSF cache was converted; a record that is still
    classic and absent from the NSF cache was not. Anything else stays uncertain.
    """
    for result in results:
        if not result.outcome_uncertain:
            continue
        uid = result.record_uid
        if is_nsf_record(vault, uid):
            result.status = 'OK'
            result.message = 'Converted successfully (confirmed after vault refresh).'
            result.success = True
            result.outcome_uncertain = False
        elif vault.vault_data.get_record(uid) is not None:
            result.message = (f'Not converted (confirmed after vault refresh: the record is still a classic record). '
                              f'Server response: {result.status}.')
            result.outcome_uncertain = False


def move_nsf_record(
        vault: VaultOnline,
        record_identifier: str,
        destination_folder_identifier: str,
        *,
        request_sync: bool = True) -> NsfMoveResult:
    """Move one NSF record using the Keeper folder-record move API."""
    record_uid = resolve_nsf_record_uid(vault, record_identifier) or record_identifier
    if not is_nsf_record(vault, record_uid):
        raise NsfError(f'NSF record not found: {record_identifier}')

    destination_uid = _normalize_nsf_move_destination(vault, destination_folder_identifier)

    source_uids = find_nsf_folders_for_record(vault, record_uid)
    if not source_uids:
        raise NsfError(f'No NSF folder location was found for record {record_identifier}')
    if len(source_uids) > 1:
        raise NsfError(
            f'NSF record {record_identifier} has multiple folder locations '
            f'({", ".join(source_uids)}); use nsf-shortcut keep to reduce it to one '
            'location before moving')
    source_uid = source_uids[0]

    if source_uid == destination_uid:
        raise NsfError('Source and destination folders are the same')

    record_key = _get_record_key(vault, record_uid)
    record_key_type = _get_nsf_record_key_type(vault, record_uid)

    if destination_uid == ROOT_FOLDER_UID:
        destination_key = vault.keeper_auth.auth_context.data_key
        target_bytes = b''
    else:
        destination_key = _get_folder_key(vault, destination_uid)
        target_bytes = utils.base64_url_decode(destination_uid)

    if source_uid == ROOT_FOLDER_UID:
        source_bytes = b''
    else:
        source_bytes = utils.base64_url_decode(source_uid)

    encrypted_record_key, _ = nsf_common.encrypt_record_key_for_folder(
        record_key, destination_key, record_key_type)

    move = keeperdrive_move_pb2.FolderRecordMove()
    move.source_folder_uid = source_bytes
    move.target_folder_uid = target_bytes
    move.record_uid = utils.base64_url_decode(record_uid)
    move.encrypted_record_key = encrypted_record_key

    request = keeperdrive_move_pb2.FolderRecordMoveRequest()
    request.moves.append(move)

    response = vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/record_move',
        request,
        response_type=keeperdrive_move_pb2.FolderRecordMoveResponse)
    if response is None or not response.results:
        raise KeeperApiError('no_results', 'No results from NSF record move response')

    result = _parse_nsf_move_result(
        response.results[0],
        item_uid=record_uid,
        item_type='record',
        source_folder_uid=source_uid,
        destination_folder_uid=destination_uid,
    )
    if not result.success:
        raise KeeperApiError(result.status, result.message or 'Failed to move NSF record')

    _request_sync(vault, request_sync)
    return result


def _nsf_folder_depth(vault: VaultOnline, folder_uid: str) -> int:
    """Nesting depth of ``folder_uid`` (root's direct children are depth 1)."""
    depth = 0
    current = folder_uid
    visited: set[str] = set()
    while current and current != ROOT_FOLDER_UID and current not in visited:
        visited.add(current)
        folder = _nsf_view(vault).get_folder(current)
        if folder is None:
            break
        depth += 1
        current = folder.parent_uid or ROOT_FOLDER_UID
    return depth


def _nsf_folder_subtree_height(
        vault: VaultOnline,
        folder_uid: str,
        visited: Optional[set[str]] = None) -> int:
    """Number of additional folder levels below ``folder_uid`` (0 if it has no sub-folders)."""
    visited = visited if visited is not None else set()
    if folder_uid in visited:
        return 0
    visited.add(folder_uid)
    folder = _nsf_view(vault).get_folder(folder_uid)
    children = list(folder.subfolder_uids) if folder else []
    if not children:
        return 0
    return 1 + max(_nsf_folder_subtree_height(vault, child, visited) for child in children)


def _validate_nsf_folder_move_depth(
        vault: VaultOnline,
        source_uid: str,
        destination_uid: str) -> None:
    dest_depth = _nsf_folder_depth(vault, destination_uid)
    subtree_height = _nsf_folder_subtree_height(vault, source_uid)
    new_depth = dest_depth + 1 + subtree_height
    if new_depth > MAX_NSF_FOLDER_DEPTH:
        raise NsfError(
            f'Cannot move folder: resulting nesting depth ({new_depth}) would '
            f'exceed the maximum of {MAX_NSF_FOLDER_DEPTH} levels.')


def move_nsf_folder(
        vault: VaultOnline,
        folder_identifier: str,
        destination_folder_identifier: str,
        *,
        request_sync: bool = True) -> NsfMoveResult:
    """Move one NSF folder using the Keeper folder move API."""
    source_uid = resolve_nsf_folder_uid(vault, folder_identifier) or folder_identifier
    if not is_nsf_folder(vault, source_uid):
        raise NsfError(f'NSF source folder not found: {folder_identifier}')

    destination_uid = _normalize_nsf_move_destination(vault, destination_folder_identifier)
    _validate_nsf_folder_move_destination(vault, source_uid, destination_uid)

    _validate_nsf_folder_move_depth(vault, source_uid, destination_uid)

    folder_key = _get_folder_key(vault, source_uid)
    if destination_uid == ROOT_FOLDER_UID:
        parent_key = vault.keeper_auth.auth_context.data_key
        target_parent_bytes = b''
    else:
        parent_key = _get_folder_key(vault, destination_uid)
        target_parent_bytes = utils.base64_url_decode(destination_uid)

    move = keeperdrive_move_pb2.FolderMove()
    move.folder_uid = utils.base64_url_decode(source_uid)
    move.target_parent_uid = target_parent_bytes
    move.encrypted_folder_key = crypto.encrypt_aes_v2(folder_key, parent_key)

    request = keeperdrive_move_pb2.FolderMoveRequest()
    request.moves.append(move)

    response = vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/folder_move',
        request,
        response_type=keeperdrive_move_pb2.FolderMoveResponse)
    if response is None or not response.results:
        raise KeeperApiError('no_results', 'No results from NSF folder move response')

    result = _parse_nsf_move_result(
        response.results[0],
        item_uid=source_uid,
        item_type='folder',
        source_folder_uid=source_uid,
        destination_folder_uid=destination_uid,
    )
    if not result.success:
        raise KeeperApiError(result.status, result.message or 'Failed to move NSF folder')

    _request_sync(vault, request_sync)
    return result


def remove_nsf_records(
        vault: VaultOnline,
        removals: List[Dict[str, str]],
        *,
        dry_run: bool = False,
        request_sync: bool = True) -> NsfRemoveResult:
    """Remove NSF records — preview or confirm."""
    if not removals:
        raise NsfError('At least one record removal is required')
    if len(removals) > 500:
        raise NsfError('Maximum 500 records per request')

    preview_rq = remove_pb2.RemoveRecordRequest()
    preview_rq.action = remove_pb2.REMOVE_ACTION_PREVIEW
    for item in removals:
        op = item.get('operation_type', 'owner-trash')
        if op not in _RECORD_REMOVE_OPS:
            raise NsfError(
                f"Invalid operation_type '{op}'. Use: {', '.join(_RECORD_REMOVE_OPS)}")
        record_uid = resolve_nsf_record_uid(vault, item['record_uid']) or item['record_uid']
        rr = remove_pb2.RecordRemoval()
        rr.record_uid = utils.base64_url_decode(record_uid)
        fuid = item.get('folder_uid')
        if fuid:
            resolved_folder = resolve_nsf_folder_uid(vault, fuid) or fuid
            rr.folder_uid = utils.base64_url_decode(resolved_folder)
        rr.operation_type = _RECORD_REMOVE_OPS[op]
        preview_rq.records.append(rr)

    preview_rs = vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/remove_record',
        preview_rq,
        response_type=remove_pb2.RemoveResponse)
    assert preview_rs is not None

    preview_items = _parse_record_remove_preview(preview_rs)
    token_expires = preview_rs.token_expires_at or None

    if dry_run or not preview_rs.confirmation_token:
        return NsfRemoveResult(
            preview_results=preview_items,
            confirmed=False,
            confirmation_token_expires_at=token_expires,
        )

    confirm_rq = remove_pb2.RemoveRecordRequest()
    confirm_rq.action = remove_pb2.REMOVE_ACTION_CONFIRM
    confirm_rq.confirmation_token = preview_rs.confirmation_token
    confirm_rq.records.extend(preview_rq.records)
    vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/remove_record',
        confirm_rq,
        response_type=remove_pb2.RemoveResponse)
    _request_sync(vault, request_sync)
    return NsfRemoveResult(
        preview_results=preview_items,
        confirmed=True,
        confirmation_token_expires_at=token_expires,
    )


def remove_nsf_folders(
        vault: VaultOnline,
        removals: List[Dict[str, str]],
        *,
        dry_run: bool = False,
        request_sync: bool = True) -> NsfRemoveResult:
    """Remove NSF folders — preview or confirm."""
    if not removals:
        raise NsfError('At least one folder removal is required')
    if len(removals) > 100:
        raise NsfError('Maximum 100 folders per request')

    preview_rq = remove_pb2.RemoveFolderRequest()
    preview_rq.action = remove_pb2.REMOVE_ACTION_PREVIEW
    for item in removals:
        op = item.get('operation_type', 'folder-trash')
        if op not in _FOLDER_REMOVE_OPS:
            raise NsfError(
                f"Invalid operation_type '{op}'. Use: {', '.join(_FOLDER_REMOVE_OPS)}")
        folder_uid = resolve_nsf_folder_uid(vault, item['folder_uid']) or item['folder_uid']
        fr = remove_pb2.FolderRemoval()
        fr.folder_uid = utils.base64_url_decode(folder_uid)
        fr.operation_type = _FOLDER_REMOVE_OPS[op]
        preview_rq.folders.append(fr)

    preview_rs = vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/remove_folder',
        preview_rq,
        response_type=remove_pb2.RemoveResponse)
    assert preview_rs is not None

    preview_items: List[NsfRemovePreviewItem] = []
    for res in preview_rs.results:
        preview_items.append(NsfRemovePreviewItem(
            item_uid=utils.base64_url_encode(res.item_uid),
            status=remove_pb2.RemoveStatus.Name(res.status),
            impact=_parse_remove_impact(res.impact if res.HasField('impact') else None),
            error=_parse_remove_error(res.error if res.HasField('error') else None),
        ))

    token_expires = preview_rs.token_expires_at or None
    if dry_run or not preview_rs.confirmation_token:
        return NsfRemoveResult(
            preview_results=preview_items,
            confirmed=False,
            confirmation_token_expires_at=token_expires,
        )

    confirm_rq = remove_pb2.RemoveFolderRequest()
    confirm_rq.action = remove_pb2.REMOVE_ACTION_CONFIRM
    confirm_rq.confirmation_token = preview_rs.confirmation_token
    confirm_rq.folders.extend(preview_rq.folders)
    vault.keeper_auth.execute_auth_rest(
        'vault/folders/v3/remove_folder',
        confirm_rq,
        response_type=remove_pb2.RemoveResponse)
    _request_sync(vault, request_sync)
    return NsfRemoveResult(
        preview_results=preview_items,
        confirmed=True,
        confirmation_token_expires_at=token_expires,
    )


def build_nsf_record_removals(
        vault: VaultOnline,
        record_identifiers: Iterable[str],
        *,
        operation_type: str = 'owner-trash',
        folder_uid: Optional[str] = None) -> List[Dict[str, str]]:
    """Resolve record UIDs and folder context for remove_nsf_records."""
    resolved_folder: Optional[str] = None
    if folder_uid:
        resolved_folder = resolve_nsf_folder_uid(vault, folder_uid) or folder_uid
        if not is_nsf_folder(vault, resolved_folder):
            raise NsfError(f'NSF folder not found: {folder_uid}')

    removals: List[Dict[str, str]] = []
    for identifier in record_identifiers:
        record_uid = resolve_nsf_record_uid(vault, identifier)
        if not record_uid:
            raise NsfError(f"NSF record not found: {identifier}")
        ctx_folder = resolved_folder
        if not ctx_folder:
            folders = find_nsf_folders_for_record(vault, record_uid)
            if not folders and operation_type != 'owner-trash':
                raise NsfError(
                    f"No folder context for record '{identifier}'. "
                    f"Use folder_uid or operation owner-trash.")
            ctx_folder = folders[0] if folders else None
        entry: Dict[str, str] = {
            'record_uid': record_uid,
            'operation_type': operation_type,
        }
        if ctx_folder:
            entry['folder_uid'] = ctx_folder
        removals.append(entry)
    return removals
