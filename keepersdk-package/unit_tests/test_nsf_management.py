import unittest


class TestCreateNsfFoldersBatch(unittest.TestCase):
    def test_children_created_after_parents_without_sync(self):
        from unittest import mock
        from keepersdk.proto import folder_pb2
        from keepersdk.vault import nsf_management

        requests = []

        def fake_rest(path, rq, response_type=None):
            requests.append([f.folderUid for f in rq.folderData])
            resp = folder_pb2.FolderAddResponse()
            for _ in rq.folderData:
                resp.folderAddResults.add().status = folder_pb2.SUCCESS
            return resp

        vault = mock.MagicMock()
        vault.keeper_auth.execute_auth_rest.side_effect = fake_rest
        vault.keeper_auth.login = 'u@example.com'
        vault.keeper_auth.auth_context.data_key = b'k' * 32
        vault.keeper_auth.auth_context.account_uid = b'a' * 16
        specs = [('root', 'Root', None, False), ('l', 'Left', 'root', True),
                 ('r', 'Right', 'root', True), ('ls', 'Same', 'l', True), ('rs', 'Same', 'r', True)]
        with mock.patch.object(nsf_management, '_get_folder_key',
                               side_effect=AssertionError('parent lookup must be local')):
            results = nsf_management.create_nsf_folders_batch(vault, specs, request_sync=False)
        self.assertEqual([len(r) for r in requests], [1, 2, 2])
        self.assertEqual(len(results), 5)
