"""Unit tests for ``compliance.run_compliance_report`` and its helpers."""

import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from keepersdk.enterprise import compliance
from keepersdk.plugins.sox import compliance_storage as cs


def _enterprise(nodes=()):
    return SimpleNamespace(nodes=SimpleNamespace(get_all_entities=lambda: list(nodes)))


class ResolveNodeIdTests(unittest.TestCase):
    NODES = [SimpleNamespace(node_id=1, name='Root'), SimpleNamespace(node_id=5, name='Sales')]

    def test_no_node(self):
        self.assertIsNone(compliance.resolve_node_id(_enterprise(self.NODES), None))
        self.assertIsNone(compliance.resolve_node_id(_enterprise(self.NODES), ''))

    def test_name_and_id(self):
        self.assertEqual(compliance.resolve_node_id(_enterprise(self.NODES), 'Sales'), 5)
        self.assertEqual(compliance.resolve_node_id(_enterprise(self.NODES), '5'), 5)
        self.assertEqual(compliance.resolve_node_id(_enterprise(self.NODES), 5), 5)

    def test_unknown_falls_back_to_root(self):
        self.assertEqual(compliance.resolve_node_id(_enterprise(self.NODES), 'Nope'), 1)
        self.assertEqual(compliance.resolve_node_id(_enterprise(), 'Nope'), 0)


class RunComplianceReportTests(unittest.TestCase):
    def _run(self, report, rows, config=None, **kwargs):
        with patch.object(compliance.ComplianceReportGenerator, 'generate_report_rows',
                          return_value=iter([list(r) for r in rows])) as generate, \
                patch.object(compliance.ComplianceReportGenerator, '__init__', return_value=None) as init:
            result = compliance.run_compliance_report(MagicMock(), MagicMock(), report, config, **kwargs)
        return result, generate, init

    def test_summary_appends_total_row(self):
        result, _, _ = self._run(compliance.REPORT_TYPE_SUMMARY, [['a@x', 3, 2, 1, 1], ['b@x', 1, 1, 1, 0]])
        self.assertEqual(result.rows[-1], ['TOTAL', 4, 3, 2, 1])
        self.assertEqual(result.title, 'Compliance Summary Report')
        self.assertEqual(result.headers, compliance.ComplianceReportGenerator.get_headers('summary'))

    def test_record_access_all_users_sort_and_title(self):
        config = compliance.ComplianceReportConfig(username=['@all'])
        result, generate, init = self._run(compliance.REPORT_TYPE_RECORD_ACCESS,
                                           [['b@x', 'R2'], ['a@x', 'R9'], ['a@x', 'R1']],
                                           config, access_report_type='vault')
        self.assertEqual(result.rows, [['a@x', 'R1'], ['a@x', 'R9'], ['b@x', 'R2']])
        self.assertEqual(result.title, 'Record Access Report (vault)')
        self.assertIsNone(init.call_args.args[2].username)
        self.assertEqual(generate.call_args.kwargs['report_type'], 'vault')

    def test_patterns_filter_rows(self):
        result, _, _ = self._run(compliance.REPORT_TYPE_TEAM, [['Admins', 'T1'], ['Sales', 'T2']],
                                 patterns=['regex:^adm'])
        self.assertEqual(result.rows, [['Admins', 'T1']])

    def test_no_cache_skips_storage_and_clears_it(self):
        storage = MagicMock()
        config = compliance.ComplianceReportConfig(no_cache=True)
        _, _, init = self._run(compliance.REPORT_TYPE_DEFAULT, [], config, compliance_storage=storage)
        self.assertIsNone(init.call_args.kwargs['compliance_storage'])
        storage.clear_all.assert_called_once()

    def test_cache_is_used_by_default(self):
        storage = MagicMock()
        _, _, init = self._run(compliance.REPORT_TYPE_DEFAULT, [], compliance_storage=storage)
        self.assertIs(init.call_args.kwargs['compliance_storage'], storage)
        storage.clear_all.assert_not_called()

    def test_shared_folder_title_with_team_users(self):
        config = compliance.ComplianceReportConfig(show_team_users=True)
        result, _, _ = self._run(compliance.REPORT_TYPE_SHARED_FOLDER, [], config)
        self.assertIn('(TU)', result.title)

    def test_unknown_report(self):
        with self.assertRaises(ValueError):
            self._run('nope', [])


class OpenComplianceStorageTests(unittest.TestCase):
    def test_opens_database_next_to_config(self):
        with tempfile.TemporaryDirectory() as folder:
            config_path = os.path.join(folder, 'config.json')
            storage = cs.open_compliance_storage(config_path, 1234)
            try:
                self.assertTrue(storage.database_name.startswith(folder))
                self.assertEqual(storage.last_prelim_data_update, 0)
            finally:
                storage.close_connection()


if __name__ == '__main__':
    unittest.main()
