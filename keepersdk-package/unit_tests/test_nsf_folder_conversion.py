import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from keepersdk.vault import nsf_folder_conversion
from keepersdk.vault import nsf_management, vault_types


def _folder(uid, name, parent=None, *, children=(), records=(), kind='user_folder'):
    folder = vault_types.Folder()
    folder.folder_uid = uid
    folder.name = name
    folder.parent_uid = parent
    folder.folder_type = kind
    folder.subfolders = set(children)
    folder.records = set(records)
    return folder


class NsfFolderConversionTests(unittest.TestCase):
    def test_viewer_grant_is_preserved_when_destination_has_no_access(self):
        role = nsf_folder_conversion._merge_inherited_folder_role(
            [], 'user-uid', 'AT_USER', 'viewer')

        self.assertEqual(role, 'viewer')

    def test_existing_viewer_access_does_not_create_redundant_grant(self):
        role = nsf_folder_conversion._merge_inherited_folder_role(
            [{'accessor_uid': 'user-uid', 'access_type': 'AT_USER', 'role': 'VIEWER'}],
            'user-uid', 'AT_USER', 'viewer')

        self.assertIsNone(role)

    def test_folder_access_verification_requires_matching_non_denied_access(self):
        self.assertFalse(nsf_folder_conversion._folder_access_is_satisfied(
            [], 'user-uid', 'AT_USER', 'viewer'))
        self.assertFalse(nsf_folder_conversion._folder_access_is_satisfied(
            [{'accessor_uid': 'user-uid', 'access_type': 'AT_USER', 'role': 'VIEWER',
              'denied_access': True}],
            'user-uid', 'AT_USER', 'viewer'))
        self.assertTrue(nsf_folder_conversion._folder_access_is_satisfied(
            [{'accessor_uid': 'user-uid', 'access_type': 'AT_USER', 'role': 'VIEWER',
              'inherited': True}],
            'user-uid', 'AT_USER', 'viewer'))

    def test_resolve_classic_folder_by_uid_name_and_path(self):
        root = _folder('', '', children={'a'})
        a = _folder('a', 'Finance', children={'b'})
        b = _folder('b', 'Tax', parent='a')
        vault = Mock()
        vault.vault_data.root_folder = root
        vault.vault_data.folders.return_value = [a, b]
        vault.vault_data.get_folder.side_effect = {'a': a, 'b': b}.get

        self.assertIs(nsf_folder_conversion.resolve_classic_folder_reference(vault, 'b'), b)
        self.assertIs(nsf_folder_conversion.resolve_classic_folder_reference(vault, 'tax'), b)
        self.assertIs(nsf_folder_conversion.resolve_classic_folder_reference(vault, '/Finance/Tax'), b)
        self.assertIs(nsf_folder_conversion.resolve_classic_folder_reference(vault, '../Tax', 'b'), b)

    def test_resolve_classic_folder_rejects_ambiguous_names(self):
        a = _folder('a', 'Shared')
        b = _folder('b', 'Shared')
        vault = Mock()
        vault.vault_data.folders.return_value = [a, b]
        vault.vault_data.get_folder.side_effect = lambda _uid: None
        with self.assertRaisesRegex(nsf_management.NsfError, 'ambiguous'):
            nsf_folder_conversion.resolve_classic_folder_reference(vault, 'Shared')

    def test_resolve_nsf_destination_by_path_and_root(self):
        folder_a = SimpleNamespace(
            folder_uid='nsf-a', name='Team', parent_uid=None, subfolder_uids=['nsf-b'])
        folder_b = SimpleNamespace(
            folder_uid='nsf-b', name='Engineering', parent_uid='nsf-a', subfolder_uids=[])
        vault = Mock()
        vault.nsf_data.get_folder.side_effect = {'nsf-a': folder_a, 'nsf-b': folder_b}.get
        vault.nsf_data.folders.return_value = [folder_a, folder_b]

        self.assertEqual(nsf_folder_conversion.resolve_nsf_folder_reference(vault, '/Team/Engineering'), 'nsf-b')
        self.assertIsNone(nsf_folder_conversion.resolve_nsf_folder_reference(vault, 'root'))

    def test_plan_preserves_tree_and_flattens_at_nsf_depth_limit(self):
        folders = []
        for i in range(6):
            folders.append(_folder(str(i), f'Folder {i}', str(i - 1) if i else None,
                                   children={str(i + 1)} if i < 5 else set()))
        root = _folder('', '', children={'0'})
        by_uid = {folder.folder_uid: folder for folder in folders}
        vault = Mock()
        vault.sync_down.return_value = None
        vault.vault_data.get_folder.side_effect = by_uid.get
        vault.vault_data.folders.return_value = folders
        vault.vault_data.root_folder = root
        vault.vault_data.records.return_value = []
        vault.nsf_data.get_folder.return_value = None
        vault.nsf_data.folders.return_value = []

        plan = nsf_folder_conversion.plan_classic_folder_to_nsf(vault, '0')

        self.assertEqual([entry.source_uid for entry in plan.folders], [str(i) for i in range(6)])
        self.assertEqual([entry.target_depth for entry in plan.folders], [1, 2, 3, 4, 5, 5])
        self.assertEqual([entry.target_parent_source_uid for entry in plan.folders],
                         [None, '0', '1', '2', '3', '3'])
        vault.keeper_auth.assert_not_called()

    def test_plan_rejects_record_outside_selected_tree(self):
        selected = _folder('selected', 'Selected', records={'record'})
        outside = _folder('outside', 'Outside', records={'record'})
        root = _folder('', '')
        vault = Mock()
        vault.sync_down.return_value = None
        vault.vault_data.get_folder.side_effect = {'selected': selected, 'outside': outside}.get
        vault.vault_data.folders.return_value = [selected, outside]
        vault.vault_data.root_folder = root
        vault.vault_data.load_record.return_value = Mock(record_type='login')
        vault.vault_data.get_record_key.return_value = b'k' * 32
        vault.vault_data.storage.record_keys.get_links_by_subject.return_value = [Mock(owner=True)]
        vault.nsf_data.get_folder.return_value = None
        vault.nsf_data.get_record.return_value = None

        with self.assertRaisesRegex(nsf_management.NsfError, 'outside the selected tree'):
            nsf_folder_conversion.plan_classic_folder_to_nsf(vault, 'selected')

    def test_plan_rejects_missing_classic_child(self):
        source = _folder('source', 'Source', children={'missing'})
        root = _folder('', '')
        vault = Mock()
        vault.sync_down.return_value = None
        vault.vault_data.get_folder.side_effect = {'source': source}.get
        vault.vault_data.folders.return_value = [source]
        vault.vault_data.root_folder = root
        vault.nsf_data.get_folder.return_value = None

        with self.assertRaisesRegex(nsf_management.NsfError, 'child folder missing'):
            nsf_folder_conversion.plan_classic_folder_to_nsf(vault, 'source')


if __name__ == '__main__':
    unittest.main()
