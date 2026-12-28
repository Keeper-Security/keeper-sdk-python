"""Plan and run safe conversions of Classic folder trees to NSF folders.

Conversion is deliberately split into planning, conversion, and source deletion.
The source tree is retained unless a caller explicitly deletes it after a
complete, verified conversion.
"""

from __future__ import annotations

import collections
import dataclasses
import unicodedata
from typing import Dict, List, Optional, Set, Tuple

from .. import utils
from ..proto import APIRequest_pb2
from . import nsf_folder_records, nsf_management, nsf_sharing, record_management, vault_types
from .vault_online import VaultOnline


@dataclasses.dataclass
class ClassicFolderConversionEntry:
    source_uid: str
    name: str
    source_parent_uid: Optional[str]
    source_depth: int
    target_depth: int
    target_parent_source_uid: Optional[str]
    record_uids: List[str]
    reuse_folder_uid: Optional[str] = None
    candidate_folder_uids: List[str] = dataclasses.field(default_factory=list)
    target_uid: Optional[str] = None


@dataclasses.dataclass
class ClassicFolderConversionPlan:
    source_uid: str
    destination_uid: Optional[str]
    folders: List[ClassicFolderConversionEntry]
    record_uids: List[str]
    placements: Dict[str, List[str]]
    skipped_pam_record_uids: List[str]
    destination_access: List[Dict[str, object]] = dataclasses.field(default_factory=list)
    folder_access_grants: List[Tuple[str, str, str, str, Optional[int], bool]] = dataclasses.field(
        default_factory=list)
    application_shares: List[Tuple[str, str, str, bool]] = dataclasses.field(default_factory=list)
    record_access_grants: List[Tuple[str, str, str, Optional[int]]] = dataclasses.field(default_factory=list)
    retry: bool = False
    stage: int = 1
    complete: bool = False
    source_deleted: bool = False
    converted_records: int = 0
    reused_folders: int = 0
    status_verified: bool = False
    confirmed_record_uids: List[str] = dataclasses.field(default_factory=list)
    classic_record_uids: List[str] = dataclasses.field(default_factory=list)
    unconfirmed_record_uids: List[str] = dataclasses.field(default_factory=list)
    issues: List[str] = dataclasses.field(default_factory=list)


def sanitize_for_display(value: Optional[str]) -> str:
    """Escape control and format characters before displaying a vault name."""
    if value is None:
        return ''
    return ''.join(f'\\u{ord(ch):04X}' if unicodedata.category(ch) in ('Cc', 'Cf', 'Zl', 'Zp') else ch
                   for ch in value)


def get_nsf_folder_path(vault: VaultOnline, folder_uid: Optional[str]) -> Optional[str]:
    if not folder_uid:
        return '/'
    view = vault.nsf_data
    if view is None or view.get_folder(folder_uid) is None:
        return None
    names: List[str] = []
    visited: Set[str] = set()
    folder = view.get_folder(folder_uid)
    while folder is not None and folder.folder_uid not in visited:
        visited.add(folder.folder_uid)
        if folder.name:
            names.append(folder.name)
        folder = view.get_folder(folder.parent_uid) if folder.parent_uid else None
    names.reverse()
    return '/' + '/'.join(names)


def resolve_nsf_folder_reference(vault: VaultOnline, reference: Optional[str]) -> Optional[str]:
    """Resolve an NSF destination by UID, unique name, full path, or root alias."""
    if reference is None or not reference.strip() or reference.strip() in ('/', nsf_management.ROOT_FOLDER_UID):
        return None
    reference = reference.strip()
    if reference.casefold() in ('root', 'my drive'):
        return None
    if not vault.nsf_data:
        raise nsf_management.NsfError('NSF folder data is unavailable; sync the vault and try again.')
    direct = vault.nsf_data.get_folder(reference)
    if direct and direct.folder_uid == reference:
        return direct.folder_uid
    if '/' not in reference and '\\' not in reference:
        matches = [folder for folder in vault.nsf_data.folders()
                   if (folder.name or '').casefold() == reference.casefold()]
        if len(matches) == 1:
            return matches[0].folder_uid
        if len(matches) > 1:
            raise nsf_management.NsfError(
                f'NSF destination "{sanitize_for_display(reference)}" is ambiguous. Specify its UID or full path.')
        raise nsf_management.NsfError(f'NSF destination "{sanitize_for_display(reference)}" was not found.')
    current_uid: Optional[str] = None
    all_folders = list(vault.nsf_data.folders())
    for part in (x for x in reference.replace('\\', '/').split('/') if x):
        if part == '.':
            continue
        if part == '..':
            current = vault.nsf_data.get_folder(current_uid) if current_uid else None
            current_uid = current.parent_uid if current else None
            continue
        current = vault.nsf_data.get_folder(current_uid) if current_uid else None
        children = ([folder for folder in all_folders if folder.parent_uid == current_uid]
                    if current else [folder for folder in all_folders
                                     if not folder.parent_uid
                                     or vault.nsf_data.get_folder(folder.parent_uid) is None])
        matches = [folder for folder in children if (folder.name or '').casefold() == part.casefold()]
        if len(matches) != 1:
            raise nsf_management.NsfError(
                f'NSF destination "{sanitize_for_display(reference)}" was not found or is ambiguous.')
        current_uid = matches[0].folder_uid
    if not current_uid:
        return None
    return current_uid


def resolve_classic_folder_reference(
        vault: VaultOnline, reference: str, current_folder_uid: Optional[str] = None) -> vault_types.Folder:
    """Resolve a Classic folder by UID, unique name, or path."""
    if not isinstance(reference, str) or not reference.strip():
        raise nsf_management.NsfError('A Classic source folder is required.')
    reference = reference.strip()
    data = vault.vault_data
    by_uid = data.get_folder(reference)
    if by_uid:
        return by_uid
    folders = list(data.folders())
    if '/' not in reference and '\\' not in reference:
        matches = [folder for folder in folders if folder.name.casefold() == reference.casefold()]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            raise nsf_management.NsfError(
                f'Classic folder "{sanitize_for_display(reference)}" is ambiguous. Use its UID or full path.')
        raise nsf_management.NsfError(f'Classic folder "{sanitize_for_display(reference)}" was not found.')

    root = data.root_folder
    current = root
    if not reference.startswith(('/', '\\')) and current_folder_uid:
        current = data.get_folder(current_folder_uid) or root
    for part in (x for x in reference.replace('\\', '/').split('/') if x):
        if part == '.':
            continue
        if part == '..':
            current = data.get_folder(current.parent_uid) if current.parent_uid else root
            continue
        matches = [data.get_folder(uid) for uid in current.subfolders]
        matches = [folder for folder in matches if folder and folder.name.casefold() == part.casefold()]
        if len(matches) != 1:
            raise nsf_management.NsfError(
                f'Classic folder "{sanitize_for_display(reference)}" was not found or is ambiguous.')
        current = matches[0]
    if not current.folder_uid:
        raise nsf_management.NsfError('Select a Classic folder, not the vault root.')
    return current


def _has_nsf_parent(vault: VaultOnline, folder_uid: str, expected_parent_uid: Optional[str]) -> bool:
    folder = vault.nsf_data.get_folder(folder_uid) if vault.nsf_data else None
    if folder is None:
        return False
    if expected_parent_uid:
        return folder.parent_uid == expected_parent_uid
    return not folder.parent_uid or (vault.nsf_data.get_folder(folder.parent_uid) is None)


def _source_scope(folder: Optional[vault_types.Folder]) -> Optional[str]:
    if not folder:
        return None
    if folder.folder_type == 'shared_folder':
        return folder.folder_uid
    if folder.folder_type == 'shared_folder_folder':
        return folder.folder_scope_uid
    return None


def _role_capabilities(role: str) -> Tuple[bool, bool, bool]:
    value = (role or '').replace('_', '-').casefold()
    full = value in ('manager', 'full-manager', 'fullmanager')
    content = full or value in ('content-manager', 'content-share-manager')
    share = full or value in ('share-manager', 'content-share-manager', 'shared-manager')
    return content, share, full


def _role_satisfies(actual_role: str, required_role: str) -> bool:
    actual_content, actual_share, actual_full = _role_capabilities(actual_role)
    required_content, required_share, required_full = _role_capabilities(required_role)
    return actual_full or (not required_full and
                           (not required_content or actual_content) and
                           (not required_share or actual_share))


def _folder_access_is_satisfied(
        accessors: List[Dict[str, object]], accessor_uid: str, access_type: str,
        required_role: str) -> bool:
    return any(
        row.get('accessor_uid') == accessor_uid
        and row.get('access_type') == access_type
        and not row.get('denied_access')
        and _role_satisfies(str(row.get('role', '')), required_role)
        for row in accessors)


def _merge_inherited_folder_role(
        accessors: List[Dict[str, object]], accessor_uid: str, access_type: str,
        classic_role: str) -> Optional[str]:
    matching = [row for row in accessors
                if row.get('accessor_uid') == accessor_uid
                and row.get('access_type') == access_type
                and not row.get('denied_access')]
    if any(row.get('owner') or row.get('access_type') == 'AT_OWNER' for row in matching):
        return None
    if not matching:
        return classic_role
    destination_roles = [_role_capabilities(str(row.get('role', ''))) for row in matching]
    if any(full for _, _, full in destination_roles):
        return None
    inherited_content = any(content for content, _, _ in destination_roles)
    inherited_share = any(share for _, share, _ in destination_roles)
    content, share, full = _role_capabilities(classic_role)
    if full:
        return classic_role
    if (not content or inherited_content) and (not share or inherited_share):
        return None
    content = content or inherited_content
    share = share or inherited_share
    if content and share:
        return 'content-share-manager'
    if content:
        return 'content-manager'
    return 'share-manager' if share else 'viewer'


def _is_owned(vault: VaultOnline, record_uid: str) -> bool:
    return any(getattr(link, 'owner', False)
               for link in vault.vault_data.storage.record_keys.get_links_by_subject(record_uid))


def plan_classic_folder_to_nsf(
        vault: VaultOnline,
        source_uid: str,
        destination_uid: Optional[str] = None,
        *,
        retry: bool = False) -> ClassicFolderConversionPlan:
    """Build a read-only plan for converting a Classic folder subtree."""
    if not source_uid or not source_uid.strip():
        raise nsf_management.NsfError('A Classic source folder UID is required.')
    vault.sync_down()
    source = vault.vault_data.get_folder(source_uid)
    if source is None:
        raise nsf_management.NsfError('Select a Classic folder by UID.')
    if source.folder_type not in ('user_folder', 'shared_folder', 'shared_folder_folder'):
        raise nsf_management.NsfError('The source is not a supported Classic folder.')
    if destination_uid == nsf_management.ROOT_FOLDER_UID:
        destination_uid = None
    destination = vault.nsf_data.get_folder(destination_uid) if destination_uid and vault.nsf_data else None
    if destination_uid and destination is None:
        raise nsf_management.NsfError('Destination is not an NSF folder.')
    if destination and (not destination.folder_key or len(destination.folder_key) != 32):
        raise nsf_management.NsfError('The destination NSF folder key is unavailable.')
    destination_access: List[Dict[str, object]] = []
    if destination_uid:
        access_result = nsf_sharing.get_nsf_folder_access(
            vault, [destination_uid], show_inherited=True, show_denied=True)
        access_rows = next((row for row in access_result.get('results', [])
                            if row.get('folder_uid') == destination_uid), None)
        if not access_rows or not access_rows.get('success'):
            error = (access_rows or {}).get('error') or {}
            raise nsf_management.NsfError(
                f"Destination access could not be read: {error.get('message', 'no access details returned')}")
        destination_access = [dict(row) for row in access_rows.get('accessors', [])
                              if not row.get('denied_access')]

    destination_depth = 0
    visited_ancestors: Set[str] = set()
    current = destination
    while current and current.folder_uid not in visited_ancestors:
        visited_ancestors.add(current.folder_uid)
        destination_depth += 1
        current = vault.nsf_data.get_folder(current.parent_uid) if current.parent_uid and vault.nsf_data else None
    if destination_depth >= nsf_management.MAX_NSF_FOLDER_DEPTH:
        raise nsf_management.NsfError('No NSF folder depth remains under the destination.')
    available_depth = nsf_management.MAX_NSF_FOLDER_DEPTH - destination_depth

    entries: List[ClassicFolderConversionEntry] = []
    entry_by_uid: Dict[str, ClassicFolderConversionEntry] = {}
    visited: Set[str] = set()
    queue = collections.deque([(source, 1)])
    while queue:
        folder, depth = queue.popleft()
        if folder.folder_uid in visited:
            raise nsf_management.NsfError(
                f'Classic source contains a cycle or duplicate folder reference at {folder.folder_uid}.')
        visited.add(folder.folder_uid)
        if not folder.name:
            raise nsf_management.NsfError(f'Classic folder {folder.folder_uid} has no name.')
        target_depth = min(depth, available_depth)
        parent_source_uid = None
        if target_depth > 1:
            parent = entry_by_uid.get(folder.parent_uid or '')
            if parent is None:
                raise nsf_management.NsfError(f'Classic parent folder for {folder.folder_uid} is missing.')
            parent_source_uid = (parent.source_uid if parent.source_depth < available_depth
                                 else parent.target_parent_source_uid)
        entry = ClassicFolderConversionEntry(
            source_uid=folder.folder_uid,
            name=folder.name,
            source_parent_uid=folder.parent_uid,
            source_depth=depth,
            target_depth=destination_depth + target_depth,
            target_parent_source_uid=parent_source_uid,
            record_uids=sorted(set(folder.records)),
        )
        entries.append(entry)
        entry_by_uid[entry.source_uid] = entry
        for child_uid in sorted(folder.subfolders):
            child = vault.vault_data.get_folder(child_uid)
            if child is None:
                raise nsf_management.NsfError(f'Classic child folder {child_uid} is missing from the vault cache.')
            queue.append((child, depth + 1))

    placements: Dict[str, List[str]] = {}
    skipped_pam: Set[str] = set()
    for entry in entries:
        for record_uid in entry.record_uids:
            already_nsf = bool(vault.nsf_data and vault.nsf_data.get_record(record_uid))
            record = vault.vault_data.load_record(record_uid)
            if record is None and not already_nsf:
                raise nsf_management.NsfError(f'Record {record_uid} is unavailable; conversion was not started.')
            if already_nsf and not retry:
                raise nsf_management.NsfError(
                    f'Record {record_uid} is already NSF; use --retry to reconcile the tree.')
            if record and str(getattr(record, 'record_type', '')).lower().startswith('pam'):
                skipped_pam.add(record_uid)
                continue
            if not already_nsf and (not _is_owned(vault, record_uid) or
                                    not vault.vault_data.get_record_key(record_uid) or
                                    len(vault.vault_data.get_record_key(record_uid)) != 32):
                raise nsf_management.NsfError(
                    f'Record {record_uid} is not owned or its key is unavailable; conversion was not started.')
            placements.setdefault(record_uid, []).append(entry.source_uid)

    source_uids = set(entry_by_uid)
    for folder in list(vault.vault_data.folders()) + [vault.vault_data.root_folder]:
        if folder.folder_uid not in source_uids:
            external = next((uid for uid in folder.records if uid in placements), None)
            if external:
                raise nsf_management.NsfError(
                    f'Record {external} is also in Classic folder {folder.folder_uid} outside the selected tree.')

    source_scopes = {_source_scope(vault.vault_data.get_folder(uid)) for uid in source_uids}
    source_scopes.discard(None)
    folder_access_grants: Dict[Tuple[str, str, bool], Tuple[str, str, str, Optional[int]]] = {}
    current_account_uid = getattr(vault.keeper_auth.auth_context, 'account_uid', None)
    if isinstance(current_account_uid, bytes):
        current_account_uid = utils.base64_url_encode(current_account_uid)
    now = utils.current_milli_time()
    for entry in entries:
        scope_uid = _source_scope(vault.vault_data.get_folder(entry.source_uid))
        parent_scope = (_source_scope(vault.vault_data.get_folder(entry.target_parent_source_uid))
                        if entry.target_parent_source_uid else None)
        if not scope_uid or scope_uid == parent_scope:
            continue
        shared = vault.vault_data.load_shared_folder(scope_uid)
        if shared is None:
            raise nsf_management.NsfError(f'Shared folder {scope_uid} access is unavailable.')
        members = {row.user_uid: row for row in
                   vault.vault_data.storage.shared_folder_permissions.get_links_by_subject(scope_uid)}
        source_storage = vault.vault_data.storage.shared_folders.get_entity(scope_uid)
        owner_uid = getattr(source_storage, 'owner_account_uid', None)
        if owner_uid and owner_uid != current_account_uid:
            owner_email = next((member.name for member in shared.user_permissions
                                if member.user_uid == owner_uid and member.name), None)
            owner_info = vault.vault_data.get_user_email(owner_uid)
            owner_email = owner_email or (owner_info.username if owner_info else None)
            if not owner_email:
                raise nsf_management.NsfError(
                    f'Classic shared-folder owner {owner_uid} cannot be resolved; conversion was not started.')
            folder_access_grants[(entry.source_uid, owner_email.casefold(), False)] = (
                owner_email, owner_uid, 'full-manager', None)
        for member in shared.user_permissions:
            stored = members.get(member.user_uid)
            if stored is None:
                raise nsf_management.NsfError(
                    f'Classic member metadata in shared folder {scope_uid} is unavailable.')
            if member.user_uid in (current_account_uid, owner_uid):
                continue
            if stored.expiration_time and stored.expiration_time <= now:
                continue
            as_team = member.user_type == vault_types.SharedFolderUserType.Team
            accessor = member.user_uid if as_team else (member.name or '')
            if not accessor and not as_team:
                user_info = vault.vault_data.get_user_email(member.user_uid)
                accessor = user_info.username if user_info else ''
            if not accessor:
                raise nsf_management.NsfError(
                    f'A member of shared folder {scope_uid} cannot be resolved; conversion was not started.')
            role = ('content-share-manager' if member.manage_records and member.manage_users else
                    'share-manager' if member.manage_users else
                    'content-manager' if member.manage_records else 'viewer')
            key = (entry.source_uid, accessor if as_team else accessor.casefold(), as_team)
            folder_access_grants[key] = (accessor, member.user_uid, role, stored.expiration_time or None)
    planned_folder_grants = [
        (source_uid, accessor, accessor_uid, role, expiration, as_team)
        for (source_uid, _, as_team), (accessor, accessor_uid, role, expiration) in folder_access_grants.items()
    ]
    record_access_grants: List[Tuple[str, str, str, Optional[int]]] = []
    for record_uid, source_folders in placements.items():
        scopes = {_source_scope(vault.vault_data.get_folder(uid)) for uid in source_folders}
        scopes.discard(None)
        grants: Dict[str, List[Tuple[bool, bool, bool, bool, Optional[int], bool]]] = {}
        for scope_uid in scopes:
            shared = vault.vault_data.load_shared_folder(scope_uid)
            if shared is None:
                raise nsf_management.NsfError(f'Shared folder {scope_uid} access is unavailable.')
            record_permission = next((x for x in shared.record_permissions if x.record_uid == record_uid), None)
            record_content = record_permission.can_edit if record_permission else shared.default_can_edit
            record_share = record_permission.can_share if record_permission else shared.default_can_share
            membership_rows = {
                row.user_uid: row
                for row in vault.vault_data.storage.shared_folder_permissions.get_links_by_subject(scope_uid)
            }
            owner_uid = getattr(vault.vault_data.storage.shared_folders.get_entity(scope_uid),
                                'owner_account_uid', None)
            for member in shared.user_permissions:
                stored = membership_rows.get(member.user_uid)
                if stored is None:
                    raise nsf_management.NsfError(
                        f'Classic member metadata in shared folder {scope_uid} is unavailable.')
                if member.user_uid in (current_account_uid, owner_uid):
                    continue
                if stored.expiration_time and stored.expiration_time <= utils.current_milli_time():
                    continue
                accessor = (member.user_uid if member.user_type == vault_types.SharedFolderUserType.Team
                            else member.name)
                if not accessor:
                    raise nsf_management.NsfError(
                        f'Classic member identity in shared folder {scope_uid} is unavailable.')
                prefix = 'team:' if member.user_type == vault_types.SharedFolderUserType.Team else 'user:'
                key = prefix + accessor.casefold()
                grants.setdefault(key, []).append((
                    record_content, record_share, member.manage_records, member.manage_users,
                    stored.expiration_time or None,
                    member.user_type == vault_types.SharedFolderUserType.Team))
        for accessor_key, contributions in grants.items():
            record_content = any(x[0] for x in contributions)
            record_share = any(x[1] for x in contributions)
            inherited_content = any(x[2] for x in contributions)
            inherited_share = any(x[3] for x in contributions)
            if (record_content, record_share) == (inherited_content, inherited_share):
                continue
            if any(x[5] for x in contributions):
                raise nsf_management.NsfError(
                    f'Record-specific permissions for team {accessor_key[5:]} on {record_uid} '
                    'cannot be represented by the Python NSF record-share API.')
            email_key = accessor_key[5:]
            email = next((member.name for scope_uid in scopes
                          for member in (vault.vault_data.load_shared_folder(scope_uid).user_permissions or [])
                          if member.name and member.name.casefold() == email_key), email_key)
            expirations = [x[4] for x in contributions]
            current_role = (record_content, record_share)
            for expiration_at in sorted({x for x in expirations if x is not None}):
                remaining = [x for x in contributions if x[4] is None or x[4] > expiration_at]
                next_role = (any(x[0] for x in remaining), any(x[1] for x in remaining))
                if next_role != current_role:
                    raise nsf_management.NsfError(
                        f'Classic record {record_uid} access for {email} changes role before all '
                        'access expires. Align share expirations and retry.')
            expiration = None if any(x is None for x in expirations) else max(expirations)
            role = ('content-share-manager' if record_content and record_share else
                    'content-manager' if record_content else 'share-manager' if record_share else 'viewer')
            record_access_grants.append((record_uid, email, role, expiration))
    application_shares: List[Tuple[str, str, str, bool]] = []
    try:
        from . import ksm_management
        applications = [record.record_uid for record in vault.vault_data.records() if record.version == 5]
        for app_uid in applications:
            for app in ksm_management.get_app_info(vault, app_uid) or []:
                for share in getattr(app, 'shares', []) or []:
                    secret_uid = utils.base64_url_encode(share.secretUid)
                    if share.shareType == APIRequest_pb2.SHARE_TYPE_RECORD and secret_uid in placements:
                        application_shares.append((app_uid, secret_uid, 'record', bool(share.editable)))
                    elif share.shareType == APIRequest_pb2.SHARE_TYPE_FOLDER and secret_uid in source_scopes:
                        application_shares.append((app_uid, secret_uid, 'folder', bool(share.editable)))
                if any(item[0] == app_uid for item in application_shares):
                    app_key = vault.vault_data.get_record_key(app_uid)
                    if not app_key or len(app_key) != 32:
                        raise nsf_management.NsfError(f'Application key for {app_uid} is unavailable.')
    except nsf_management.NsfError:
        raise
    except Exception as exc:
        raise nsf_management.NsfError(f'Application shares could not be read: {exc}') from exc

    plan = ClassicFolderConversionPlan(
        source_uid=source_uid,
        destination_uid=destination_uid,
        folders=entries,
        record_uids=list(placements),
        placements=placements,
        skipped_pam_record_uids=sorted(skipped_pam),
        destination_access=destination_access,
        folder_access_grants=planned_folder_grants,
        application_shares=application_shares,
        record_access_grants=record_access_grants,
        retry=retry,
    )
    if (not retry and not entries[0].record_uids and vault.nsf_data and
            any(_has_nsf_parent(vault, folder.folder_uid, destination_uid) and
                folder.name == entries[0].name and folder.record_uids
                for folder in vault.nsf_data.folders())):
        raise nsf_management.NsfError(
            f'Classic folder {source_uid} has no records, but a same-name NSF folder contains records. '
            'Inspect the existing NSF folder before starting another conversion.')
    if retry:
        for entry in entries:
            get_classic_folder_retry_candidates(vault, plan, entry.source_uid)
    return plan


def get_classic_folder_retry_candidates(
        vault: VaultOnline, plan: ClassicFolderConversionPlan, source_uid: str) -> List[str]:
    if not plan or not plan.retry:
        raise nsf_management.NsfError('A retry plan is required.')
    entry = next((x for x in plan.folders if x.source_uid == source_uid), None)
    if entry is None:
        raise nsf_management.NsfError('Source folder is not in the plan.')
    parent = next((x for x in plan.folders if x.source_uid == entry.target_parent_source_uid), None)
    if parent and parent.reuse_folder_uid is None:
        entry.candidate_folder_uids = []
        return []
    parent_uid = parent.reuse_folder_uid if parent else plan.destination_uid
    view = vault.nsf_data
    entry.candidate_folder_uids = [
        f.folder_uid for f in view.folders()
        if _has_nsf_parent(vault, f.folder_uid, parent_uid)
        and f.name == entry.name and f.folder_key and len(f.folder_key) == 32
    ] if view else []
    return list(entry.candidate_folder_uids)


def _capture_status(vault: VaultOnline, plan: ClassicFolderConversionPlan) -> None:
    planned = set(plan.record_uids)
    confirmed = [uid for uid in plan.record_uids if vault.nsf_data and vault.nsf_data.get_record(uid)]
    classic = sorted({uid for entry in plan.folders
                      if (folder := vault.vault_data.get_folder(entry.source_uid))
                      for uid in folder.records if uid in planned})
    confirmed_set = set(confirmed)
    classic_set = set(classic)
    plan.confirmed_record_uids = confirmed
    plan.classic_record_uids = classic
    plan.unconfirmed_record_uids = [
        uid for uid in plan.record_uids
        if uid not in confirmed_set and (uid in plan.record_uids and uid not in classic_set)
    ]


def _record_conversion_results(vault: VaultOnline, uids: List[str], folder_uid: str):
    results = nsf_management.convert_classic_records_to_nsf(
        vault, uids, folder_identifier=folder_uid or None, request_sync=False)
    by_uid: Dict[str, List[nsf_management.NsfRecordConversionResult]] = {}
    for result in results:
        by_uid.setdefault(result.record_uid, []).append(result)
    for uid in uids:
        rows = by_uid.get(uid, [])
        if len(rows) != 1:
            yield uid, False, f'conversion returned {len(rows)} results'
        elif not rows[0].success:
            yield uid, False, rows[0].message or rows[0].status or 'conversion failed'
        else:
            yield uid, True, ''


def convert_classic_folder_to_nsf(
        vault: VaultOnline, plan: ClassicFolderConversionPlan) -> ClassicFolderConversionPlan:
    """Execute a reviewed conversion plan; failures leave the Classic source intact."""
    if not isinstance(plan, ClassicFolderConversionPlan) or not plan.folders or plan.stage != 1:
        raise nsf_management.NsfError('A new conversion plan is required.')
    reuse_uids = [entry.reuse_folder_uid for entry in plan.folders if entry.reuse_folder_uid]
    if len(reuse_uids) != len(set(reuse_uids)):
        raise nsf_management.NsfError('The same NSF folder cannot be reused for multiple Classic folders.')
    vault.sync_down()
    for entry in plan.folders:
        current = vault.vault_data.get_folder(entry.source_uid)
        planned_children = {x.source_uid for x in plan.folders if x.source_parent_uid == entry.source_uid}
        if (current is None or current.parent_uid != entry.source_parent_uid
                or set(current.records) != set(entry.record_uids)
                or set(current.subfolders) != planned_children):
            raise nsf_management.NsfError(
                f'Classic folder {entry.source_uid} changed after planning; review a new plan.')
    planned_uids = {entry.source_uid for entry in plan.folders}
    for folder in list(vault.vault_data.folders()) + [vault.vault_data.root_folder]:
        if folder.folder_uid not in planned_uids and any(uid in plan.placements for uid in folder.records):
            raise nsf_management.NsfError(
                f'A record gained an external Classic placement in folder {folder.folder_uid}; '
                'conversion was not started.')

    plan.stage = 2
    try:
        to_create: List[Tuple[str, str, Optional[str], bool]] = []
        for entry in plan.folders:
            parent_entry = next((x for x in plan.folders if x.source_uid == entry.target_parent_source_uid), None)
            parent_uid = parent_entry.target_uid if parent_entry else plan.destination_uid
            if entry.reuse_folder_uid:
                candidates = get_classic_folder_retry_candidates(vault, plan, entry.source_uid) if plan.retry else []
                target = vault.nsf_data.get_folder(entry.reuse_folder_uid) if vault.nsf_data else None
                if (entry.reuse_folder_uid not in candidates or target is None or
                        target.name != entry.name or not target.folder_key or
                        not _has_nsf_parent(vault, entry.reuse_folder_uid, parent_uid)):
                    raise nsf_management.NsfError(
                        f'Retry folder {entry.reuse_folder_uid} changed; conversion stopped.')
                entry.target_uid = entry.reuse_folder_uid
                plan.reused_folders += 1
            else:
                # Parent is either an existing NSF folder UID or the key (source uid) of a
                # folder created earlier in this same batch.
                if parent_entry and not parent_entry.target_uid:
                    parent_ref: Optional[str] = parent_entry.source_uid
                else:
                    parent_ref = parent_uid
                to_create.append((entry.source_uid, entry.name, parent_ref, bool(parent_uid or parent_ref)))
        if to_create:
            created = nsf_management.create_nsf_folders_batch(vault, to_create, request_sync=False)
            by_source = {x[0]: r.folder_uid for x, r in zip(to_create, created)}
            for entry in plan.folders:
                if entry.source_uid in by_source:
                    entry.target_uid = by_source[entry.source_uid]
    except Exception as exc:
        plan.issues.append(f'Folder creation stopped: {exc}')
        _capture_status(vault, plan)
        return plan

    try:
        vault.sync_down()
    except Exception as exc:
        plan.issues.append(f'Folder structure refresh: {exc}')
        _capture_status(vault, plan)
        return plan
    if not vault.nsf_data or any(not entry.target_uid or not vault.nsf_data.get_folder(entry.target_uid)
                                 for entry in plan.folders):
        plan.issues.append('One or more created NSF folders are unavailable after sync.')
        _capture_status(vault, plan)
        return plan

    plan.stage = 3
    grants_by_folder: Dict[str, List[Tuple[str, str, str, Optional[int], bool]]] = {}
    for source_uid, accessor, accessor_uid, role, expiration, as_team in plan.folder_access_grants:
        grants_by_folder.setdefault(source_uid, []).append((accessor, accessor_uid, role, expiration, as_team))
    for entry in plan.folders:
        grants = grants_by_folder.get(entry.source_uid, [])
        if not grants:
            continue
        try:
            target_access_result = nsf_sharing.get_nsf_folder_access(
                vault, [entry.target_uid], show_inherited=True, show_denied=True,
                resolve_usernames=False)
            target_access = next((row for row in target_access_result.get('results', [])
                                  if row.get('folder_uid') == entry.target_uid), None)
            if not target_access or not target_access.get('success'):
                error = (target_access or {}).get('error') or {}
                raise nsf_management.NsfError(
                    f"Target folder access could not be read: {error.get('message', 'no access details returned')}")
            target_accessors = target_access.get('accessors', [])
            for accessor, accessor_uid, role, expiration, as_team in grants:
                effective_role = _merge_inherited_folder_role(
                    target_accessors, accessor_uid,
                    'AT_TEAM' if as_team else 'AT_USER', role)
                if effective_role is None:
                    continue
                nsf_sharing.grant_nsf_folder_access(
                    vault, entry.target_uid, accessor, role=effective_role,
                    expiration_timestamp=expiration, as_team=as_team, request_sync=False)
        except Exception as exc:
            plan.issues.append(f'Folder access {entry.source_uid}: {exc}')

    plan.stage = 4
    by_target: Dict[str, List[str]] = {}
    for uid in plan.record_uids:
        if vault.nsf_data and vault.nsf_data.get_record(uid):
            continue
        source_uid = plan.placements[uid][0]
        entry = next(x for x in plan.folders if x.source_uid == source_uid)
        if not entry.target_uid:
            plan.issues.append(f'Folder {source_uid} has no NSF target.')
            continue
        by_target.setdefault(entry.target_uid, []).append(uid)
    for target_uid, uids in by_target.items():
        for offset in range(0, len(uids), 100):
            batch = uids[offset:offset + 100]
            try:
                for uid, success, message in _record_conversion_results(vault, batch, target_uid):
                    if success:
                        plan.converted_records += 1
                    else:
                        plan.issues.append(f'Record {uid}: {message}')
            except Exception as exc:
                plan.issues.append(f'Record batch {target_uid}: {exc}')

    try:
        vault.sync_down()
    except Exception as exc:
        plan.issues.append(f'Record batch refresh: {exc}')
        _capture_status(vault, plan)
        return plan
    plan.stage = 5
    entries_by_uid = {entry.source_uid: entry for entry in plan.folders}
    for record_uid, source_uids in plan.placements.items():
        if not vault.nsf_data or not vault.nsf_data.get_record(record_uid):
            continue
        linked = set(nsf_management.find_nsf_folders_for_record(vault, record_uid))
        for source_uid in source_uids:
            entry = entries_by_uid[source_uid]
            if entry.target_uid not in linked:
                try:
                    result = nsf_folder_records.link_nsf_record_to_folder(
                        vault, record_uid, entry.target_uid, request_sync=False)
                    if not result.success:
                        plan.issues.append(f'Record placement {record_uid}/{entry.target_uid}: {result.message}')
                except Exception as exc:
                    plan.issues.append(f'Record placement {record_uid}/{entry.target_uid}: {exc}')

    try:
        vault.sync_down()
    except Exception as exc:
        plan.issues.append(f'Placement refresh: {exc}')
        _capture_status(vault, plan)
        return plan

    for record_uid, email, role, expiration in plan.record_access_grants:
        if not vault.nsf_data or not vault.nsf_data.get_record(record_uid):
            continue
        try:
            nsf_sharing.update_nsf_record_share(
                vault, record_uid, email, role=role,
                expiration_timestamp=expiration, request_sync=False)
        except Exception as exc:
            plan.issues.append(f'Record access {record_uid}/{email}: {exc}')

    # Carry application shares to converted NSF folders/records. Classic share
    # UIDs do not identify their newly created NSF targets, so folder shares are
    # recreated for each converted folder in the same Classic shared-folder scope.
    if plan.application_shares:
        try:
            from . import ksm_management
            for app_uid, source_uid, secret_type, editable in plan.application_shares:
                try:
                    if secret_type == 'folder':
                        targets = [entry.target_uid for entry in plan.folders
                                   if _source_scope(vault.vault_data.get_folder(entry.source_uid)) == source_uid]
                        for target_uid in targets:
                            nsf_sharing.grant_nsf_folder_to_application(
                                vault, target_uid, app_uid, is_editable=editable, request_sync=False)
                        continue

                    app_infos = ksm_management.get_app_info(vault, app_uid) or []
                    current_shares = {
                        utils.base64_url_encode(share.secretUid): share
                        for app in app_infos for share in (getattr(app, 'shares', []) or [])
                        if share.shareType == APIRequest_pb2.SHARE_TYPE_RECORD
                    }
                    current = current_shares.get(source_uid)
                    if current and bool(current.editable) == editable:
                        continue
                    if current:
                        ksm_management.update_secrets_manager_app_shares(
                            vault, app_uid, [source_uid], editable)
                        continue
                    app_key = vault.vault_data.get_record_key(app_uid)
                    share_info = ksm_management.KSMShareManagement._process_secret(
                        vault, source_uid, app_key, editable)
                    if not share_info:
                        raise nsf_management.NsfError(
                            f'Application record share {app_uid}/{source_uid} could not be prepared.')
                    ksm_management.KSMShareManagement._send_share_request(
                        vault, app_uid, [share_info['app_share']])
                except Exception as exc:
                    plan.issues.append(f'Application {secret_type} share {app_uid}/{source_uid}: {exc}')
        except Exception as exc:
            plan.issues.append(f'Application share migration: {exc}')

    try:
        vault.sync_down()
    except Exception as exc:
        plan.issues.append(f'Final vault refresh failed: {exc}')
        _capture_status(vault, plan)
        return plan
    plan.stage = 6
    plan.status_verified = True
    _capture_status(vault, plan)
    for entry in plan.folders:
        if not entry.target_uid or not vault.nsf_data.get_folder(entry.target_uid):
            plan.issues.append(f'Folder {entry.source_uid} target was not found after sync.')
        elif plan.retry and entry.reuse_folder_uid:
            reused = vault.nsf_data.get_folder(entry.target_uid)
            extra_records = set(reused.record_uids) - set(entry.record_uids)
            if extra_records:
                plan.issues.append(
                    f'Retry folder {entry.target_uid} contains NSF records no longer listed by Classic folder '
                    f'{entry.source_uid}; verify them manually before deleting the Classic source.')
    for record_uid, source_uids in plan.placements.items():
        if not vault.nsf_data.get_record(record_uid):
            plan.issues.append(f'Record {record_uid} was not converted.')
            continue
        actual = set(nsf_management.find_nsf_folders_for_record(vault, record_uid))
        for source_uid in source_uids:
            target_uid = entries_by_uid[source_uid].target_uid
            if target_uid not in actual:
                plan.issues.append(f'Record {record_uid} is missing from folder {target_uid or source_uid}.')
    if plan.folder_access_grants:
        try:
            target_uids = list(dict.fromkeys(
                entries_by_uid[source_uid].target_uid
                for source_uid, _, _, _, _, _ in plan.folder_access_grants
                if entries_by_uid[source_uid].target_uid))
            access = nsf_sharing.get_nsf_folder_access(
                vault, target_uids, show_inherited=True, show_denied=True,
                resolve_usernames=False)
            rows_by_folder = {row.get('folder_uid'): row for row in access.get('results', [])}
            for source_uid, _, accessor_uid, role, _, as_team in plan.folder_access_grants:
                target_uid = entries_by_uid[source_uid].target_uid
                access_row = rows_by_folder.get(target_uid)
                accessors = access_row.get('accessors', []) if access_row and access_row.get('success') else []
                access_type = 'AT_TEAM' if as_team else 'AT_USER'
                if not _folder_access_is_satisfied(accessors, accessor_uid, access_type, role):
                    plan.issues.append(
                        f'Folder access {source_uid}/{accessor_uid} was not verified on {target_uid}.')
        except Exception as exc:
            plan.issues.append(f'Folder access verification: {exc}')
    if plan.record_access_grants:
        try:
            access = nsf_sharing.get_nsf_record_accesses(
                vault, list({grant[0] for grant in plan.record_access_grants}),
                show_inherited=True, show_denied=True)
            rows = access.get('record_accesses', [])
            for record_uid, email, role, _ in plan.record_access_grants:
                expected_role = nsf_sharing.nsf_common.resolve_nsf_role(role)
                matching = [row for row in rows
                            if row.get('record_uid') == record_uid
                            and row.get('accessor_name', '').casefold() == email.casefold()
                            and row.get('access_type') == 'AT_USER'
                            and not row.get('inherited') and not row.get('denied_access')]
                if not any(row.get('access_role_type') == expected_role for row in matching):
                    plan.issues.append(f'Record access {record_uid}/{email} was not verified.')
        except Exception as exc:
            plan.issues.append(f'Record access verification: {exc}')
    if plan.application_shares:
        try:
            from . import ksm_management
            expected_by_app: Dict[str, List[Tuple[str, str, bool]]] = {}
            for app_uid, source_uid, secret_type, editable in plan.application_shares:
                if secret_type == 'record':
                    targets = [source_uid]
                else:
                    targets = [entry.target_uid for entry in plan.folders
                               if _source_scope(vault.vault_data.get_folder(entry.source_uid)) == source_uid]
                expected_by_app.setdefault(app_uid, []).extend(
                    (target_uid, secret_type, editable) for target_uid in targets)
            for app_uid, expected in expected_by_app.items():
                app_infos = ksm_management.get_app_info(vault, app_uid) or []
                actual = [(utils.base64_url_encode(share.secretUid),
                           'record' if int(share.shareType) == 0 else 'folder', bool(share.editable))
                          for app in app_infos for share in (getattr(app, 'shares', []) or [])]
                for target_uid, secret_type, editable in expected:
                    if (target_uid, secret_type, editable) not in actual:
                        plan.issues.append(
                            f'Application share {app_uid}/{target_uid} was not verified.')
        except Exception as exc:
            plan.issues.append(f'Application share verification: {exc}')
    plan.complete = not plan.issues
    return plan


def delete_classic_folder_after_nsf_conversion(
        vault: VaultOnline, plan: ClassicFolderConversionPlan) -> ClassicFolderConversionPlan:
    """Delete the Classic source tree after a complete conversion and fresh verification."""
    if not plan or not plan.complete or plan.skipped_pam_record_uids:
        raise nsf_management.NsfError('The conversion must be complete with no skipped PAM records before deletion.')
    vault.sync_down()
    if vault.vault_data.get_folder(plan.source_uid) is None:
        plan.source_deleted = True
        return plan
    planned = {x.source_uid for x in plan.folders}
    source = vault.vault_data.get_folder(plan.source_uid)
    current_uids: Set[str] = set()
    pending = [source]
    while pending:
        current = pending.pop()
        if current.folder_uid in current_uids:
            continue
        if current.folder_uid not in planned:
            raise nsf_management.NsfError(
                f'Classic folder {current.folder_uid} was added after planning; source retained.')
        current_uids.add(current.folder_uid)
        for child_uid in current.subfolders:
            child = vault.vault_data.get_folder(child_uid)
            if child is None:
                raise nsf_management.NsfError(f'Classic child folder {child_uid} is unavailable; source retained.')
            pending.append(child)
    if current_uids != planned:
        raise nsf_management.NsfError('Classic source tree changed after conversion; source retained.')
    for entry in plan.folders:
        folder = vault.vault_data.get_folder(entry.source_uid)
        planned_children = {x.source_uid for x in plan.folders if x.source_parent_uid == entry.source_uid}
        if (folder is None or folder.parent_uid != entry.source_parent_uid or
                set(folder.subfolders) != planned_children):
            raise nsf_management.NsfError(
                f'Classic folder {entry.source_uid} changed after conversion; source retained.')
        if not entry.target_uid or not vault.nsf_data.get_folder(entry.target_uid):
            raise nsf_management.NsfError(f'Target NSF folder {entry.target_uid} is missing; Classic source retained.')
    for record_uid, source_uids in plan.placements.items():
        if not vault.nsf_data.get_record(record_uid):
            raise nsf_management.NsfError(f'Record {record_uid} is not NSF; Classic source retained.')
        actual = set(nsf_management.find_nsf_folders_for_record(vault, record_uid))
        for source_uid in source_uids:
            if next(x for x in plan.folders if x.source_uid == source_uid).target_uid not in actual:
                raise nsf_management.NsfError(
                    f'Record placement {record_uid}/{source_uid} is missing; source retained.')
    remaining = {uid for folder_uid in current_uids
                 for uid in (vault.vault_data.get_folder(folder_uid).records)
                 if uid not in plan.placements or not vault.nsf_data.get_record(uid)}
    if remaining:
        raise nsf_management.NsfError('Classic source still contains unconverted records; source retained.')

    # Remove empty folders bottom-up. Each operation is still a normal
    # pre-delete/delete transaction, and we refresh before confirming success.
    ordered = sorted(plan.folders, key=lambda item: item.source_depth, reverse=True)
    for entry in ordered:
        try:
            record_management.delete_vault_objects(vault, [entry.source_uid])
            vault.sync_down()
        except Exception as exc:
            raise nsf_management.NsfError(
                'Source deletion could not be confirmed. Run sync-down and inspect both trees '
                'before retrying.') from exc
    plan.source_deleted = vault.vault_data.get_folder(plan.source_uid) is None
    if not plan.source_deleted:
        plan.issues.append('Classic source still appears after deletion.')
    return plan
