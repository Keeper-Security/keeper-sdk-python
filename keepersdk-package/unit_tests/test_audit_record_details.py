"""Unit tests for ``audit_report.enrich_record_details`` (``--max-record-details``)."""

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from keepersdk.enterprise import audit_report, compliance


def _vault_record(title, url):
    return SimpleNamespace(title=title, extract_url=lambda: url)


class _VaultData:
    def __init__(self, records):
        self.records = records
        self.storage = object()

    def load_record(self, record_uid):
        return self.records.get(record_uid)


class EnrichRecordDetailsTest(unittest.TestCase):
    def test_vault_records_fill_title_and_url(self):
        events = [{'record_uid': 'R1'}, {'record_uid': 'R1', 'record_title': 'Kept'}, {'audit_event_type': 'login'}]
        vault = _VaultData({'R1': _vault_record('Bank', 'https://bank')})

        audit_report.enrich_record_details(events, vault_data=vault)

        self.assertEqual(events[0], {'record_uid': 'R1', 'record_title': 'Bank', 'record_url': 'https://bank'})
        self.assertEqual(events[1]['record_title'], 'Kept')
        self.assertEqual(events[2], {'audit_event_type': 'login'})

    def test_events_with_titles_need_no_lookup(self):
        vault = MagicMock()
        audit_report.enrich_record_details([{'record_uid': 'R1', 'record_title': 'T'}], vault_data=vault)
        vault.load_record.assert_not_called()

    def test_unresolved_records_use_compliance_data(self):
        events = [{'record_uid': 'R1'}, {'record_uid': 'R2'}]
        vault = _VaultData({'R1': _vault_record('Local', '')})
        preliminary = {'R2': compliance.RecordInfo(record_uid='R2', title='Remote', url='https://remote')}
        storage = object()
        with patch.object(compliance, 'ComplianceReportGenerator') as generator_cls:
            generator_cls.return_value.get_preliminary_records.return_value = preliminary
            audit_report.enrich_record_details(
                events, vault_data=vault, enterprise_data=object(), auth=object(), compliance_storage=storage)

        self.assertEqual(events[1]['record_title'], 'Remote')
        self.assertEqual(events[1]['record_url'], 'https://remote')
        self.assertIs(generator_cls.call_args.kwargs['compliance_storage'], storage)
        self.assertIs(generator_cls.call_args.kwargs['vault_storage'], vault.storage)

    def test_compliance_is_skipped_when_vault_resolves_everything(self):
        with patch.object(compliance, 'ComplianceReportGenerator') as generator_cls:
            audit_report.enrich_record_details(
                [{'record_uid': 'R1'}], vault_data=_VaultData({'R1': _vault_record('T', '')}),
                enterprise_data=object(), auth=object())
        generator_cls.assert_not_called()

    def test_compliance_failure_leaves_events_unchanged(self):
        events = [{'record_uid': 'R1'}]
        with patch.object(compliance, 'ComplianceReportGenerator', side_effect=RuntimeError('no privilege')), \
                self.assertLogs(level='WARNING'):
            audit_report.enrich_record_details(events, enterprise_data=object(), auth=object())
        self.assertEqual(events, [{'record_uid': 'R1'}])

    def test_vault_load_error_falls_through_to_compliance(self):
        vault = MagicMock()
        vault.load_record.side_effect = ValueError('bad key')
        preliminary = {'R1': compliance.RecordInfo(record_uid='R1', title='Remote')}
        events = [{'record_uid': 'R1'}]
        with patch.object(compliance, 'ComplianceReportGenerator') as generator_cls:
            generator_cls.return_value.get_preliminary_records.return_value = preliminary
            audit_report.enrich_record_details(events, vault_data=vault, enterprise_data=object(), auth=object())
        self.assertEqual(events[0]['record_title'], 'Remote')


if __name__ == '__main__':
    unittest.main()
