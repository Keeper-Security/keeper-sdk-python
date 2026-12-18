"""Unit tests for ``audit_report.generate_audit_report`` and filter building."""

import datetime
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from keepersdk.enterprise import audit_report

EVENT_TYPES = [{'id': 2, 'name': 'open_record', 'category': 'r', 'syslog': 'User ${username} opened ${record_uid}'},
               {'id': 1, 'name': 'login', 'category': 'u', 'syslog': 'User ${username} logged in'}]
IP_DIMENSION = [{'ip_address': '1.1.1.1', 'geo_location': 'Munich, Bayern, DE', 'city': 'Munich',
                 'region': 'Bayern', 'country_code': 'DE'},
                {'ip_address': '2.2.2.2', 'geo_location': 'Munich, Bayern, DE', 'city': 'Munich',
                 'region': 'Bayern', 'country_code': 'DE'},
                {'ip_address': '3.3.3.3', 'geo_location': 'Paris, IDF, FR', 'city': 'Paris',
                 'region': 'IDF', 'country_code': 'FR'}]
VERSION_DIMENSION = [{'type_id': 10, 'version_id': 100, 'type_name': 'Commander', 'type_category': 'cli',
                      'version': '17.1.0'},
                     {'type_id': 10, 'version_id': 101, 'type_name': 'Commander', 'type_category': 'cli',
                      'version': '16.9.0'}]
DIMENSIONS = {'audit_event_type': EVENT_TYPES, 'ip_address': IP_DIMENSION, 'keeper_version': VERSION_DIMENSION}


def _auth(username='admin@example.com'):
    auth = MagicMock()
    auth.auth_context.username = username
    return auth


def _enterprise(addon=True):
    add_ons = [SimpleNamespace(name='enterprise_audit_and_reporting')] if addon else []
    lic = SimpleNamespace(add_ons=add_ons)
    return SimpleNamespace(licenses=SimpleNamespace(get_all_entities=lambda: [lic]))


class _AuditTestBase(unittest.TestCase):
    def setUp(self):
        audit_report._dimension_cache.clear()
        patcher = patch.object(audit_report.DimAuditReport, 'execute_dimension_report',
                               side_effect=lambda dimension: [dict(x) for x in DIMENSIONS.get(dimension, [])])
        self.dim_report = patcher.start()
        self.addCleanup(patcher.stop)


class DimensionTests(_AuditTestBase):
    def test_dimension_is_cached_per_user(self):
        auth, other = _auth(), _auth('other@example.com')
        audit_report.load_audit_dimension(auth, 'audit_event_type')
        audit_report.load_audit_dimension(auth, 'audit_event_type')
        self.assertEqual(self.dim_report.call_count, 1)
        audit_report.load_audit_dimension(other, 'audit_event_type')
        self.assertEqual(self.dim_report.call_count, 2)
        # Alternating users keeps both caches.
        audit_report.load_audit_dimension(auth, 'audit_event_type')
        audit_report.load_audit_dimension(other, 'audit_event_type')
        self.assertEqual(self.dim_report.call_count, 2)

    def test_geo_location_groups_ip_addresses(self):
        geo = audit_report.load_audit_dimension(_auth(), 'geo_location')
        munich = next(g for g in geo if g['city'] == 'Munich')
        self.assertEqual(sorted(munich['ip_addresses']), ['1.1.1.1', '2.2.2.2'])
        self.assertEqual(munich['ip_count'], 2)

    def test_event_types_sorted_by_id(self):
        self.assertEqual(audit_report.get_audit_event_types(_auth()), [(1, 'login'), (2, 'open_record')])

    def test_dim_report(self):
        result = audit_report.generate_audit_report(
            _auth(), _enterprise(), audit_report.AuditReportOptions(report_type='dim', columns=['audit_event_type'],
                                                                     patterns=['exact:login']))
        self.assertEqual(result.fields, ['id', 'name', 'category', 'syslog'])
        self.assertEqual([row[1] for row in result.rows], ['login'])

    def test_dim_report_requires_one_column(self):
        with self.assertRaises(audit_report.AuditReportError):
            audit_report.generate_audit_report(_auth(), _enterprise(),
                                               audit_report.AuditReportOptions(report_type='dim', columns=['a', 'b']))


class FilterTests(_AuditTestBase):
    def test_created_preset_and_comparisons(self):
        auth = _auth()
        self.assertEqual(audit_report.build_report_filter(auth, created='last_7_days').created, 'last_7_days')
        criteria = audit_report.build_report_filter(auth, created='between 2024-01-01 and 2024-01-31').created
        self.assertEqual(criteria.from_date, audit_report.convert_date_filter('2024-01-01'))
        criteria = audit_report.build_report_filter(auth, created='>2024-01-01').created
        self.assertTrue(criteria.exclude_from)
        with self.assertRaises(ValueError):
            audit_report.build_report_filter(auth, created='soon')

    def test_event_type_ids_and_names(self):
        report_filter = audit_report.build_report_filter(_auth(), event_type=['12', 'login'])
        self.assertEqual(report_filter.event_type, [12, 'login'])

    def test_geo_location_resolves_ip_addresses(self):
        report_filter = audit_report.build_report_filter(_auth(), geo_location='Munich, Bayern, DE',
                                                         ip_address='9.9.9.9')
        self.assertEqual(sorted(report_filter.ip_address), ['1.1.1.1', '2.2.2.2', '9.9.9.9'])
        with self.assertRaises(ValueError):
            audit_report.build_report_filter(_auth(), geo_location='Nowhere, XX')

    def test_device_type_resolves_versions(self):
        report_filter = audit_report.build_report_filter(_auth(), device_type='Commander')
        self.assertEqual(sorted(report_filter.keeper_version), [100, 101])
        with self.assertRaises(ValueError):
            audit_report.build_report_filter(_auth(), device_type='Web Vault')

    def test_date_conversions(self):
        self.assertEqual(audit_report.convert_date_filter(100), 100)
        self.assertEqual(audit_report.convert_date_filter(datetime.date(2024, 1, 1)),
                         audit_report.convert_date_filter('2024-01-01'))


class RawReportTests(_AuditTestBase):
    EVENTS = [
        {'created': 1700000000, 'audit_event_type': 'open_record', 'username': 'user1@x.com', 'record_uid': 'R1'},
        {'created': 1700000001, 'audit_event_type': 'login', 'username': 'user2@x.com'},
    ]

    def _run(self, options, enterprise=None, **kwargs):
        with patch.object(audit_report.RawAuditReport, 'execute_audit_report',
                          return_value=iter([dict(e) for e in self.EVENTS])) as execute:
            result = audit_report.generate_audit_report(_auth(), enterprise or _enterprise(), options, **kwargs)
        return result, execute

    def test_message_format(self):
        result, _ = self._run(audit_report.AuditReportOptions(report_type='raw'))
        self.assertEqual(result.fields[-1], 'message')
        self.assertEqual(result.rows[0][-1], 'User user1@x.com opened R1')
        self.assertIsInstance(result.rows[0][0], datetime.datetime)

    def test_fields_format_adds_event_properties(self):
        result, _ = self._run(audit_report.AuditReportOptions(report_type='raw', report_format='fields'))
        self.assertIn('record_uid', result.fields)

    def test_max_record_details_and_row_filter(self):
        vault = SimpleNamespace(storage=None, load_record=lambda uid: SimpleNamespace(
            title='Bank', extract_url=lambda: 'https://bank'))
        options = audit_report.AuditReportOptions(report_type='raw', report_format='fields',
                                                  max_record_details=True, patterns=['bank'])
        result, _ = self._run(options, vault_data=vault)
        self.assertEqual(len(result.rows), 1)
        row = dict(zip(result.fields, result.rows[0]))
        self.assertEqual((row['record_title'], row['record_url']), ('Bank', 'https://bank'))

    def test_unlicensed_filter_values(self):
        raw = audit_report.RawAuditReport(_auth())
        with patch.object(audit_report, 'RawAuditReport', return_value=raw), \
                patch.object(raw, 'execute_audit_report', return_value=iter([])):
            audit_report.generate_audit_report(
                _auth(), _enterprise(addon=False),
                audit_report.AuditReportOptions(report_type='raw', created='today', limit=5))
        self.assertEqual(raw.limit, audit_report.UNLICENSED_RAW_LIMIT)
        self.assertEqual(raw.filter.created, 'last_30_days')


class SummaryReportTests(_AuditTestBase):
    def _summary(self, options, rows=()):
        summary = audit_report.SummaryAuditReport(_auth())
        with patch.object(audit_report, 'SummaryAuditReport', return_value=summary), \
                patch.object(summary, 'execute_summary_report', return_value=iter(list(rows))):
            result = audit_report.generate_audit_report(_auth(), _enterprise(), options)
        return result, summary

    def test_fields_and_request_aggregates(self):
        options = audit_report.AuditReportOptions(report_type='day', columns=['username'])
        result, summary = self._summary(options, [{'occurrences': 3, 'created': 1700000000, 'username': 'a'}])
        self.assertEqual(result.fields, ['occurrences', 'created', 'username'])
        # The request aggregates must not include the display-only fields.
        self.assertEqual(summary.aggregates, ['occurrences'])
        self.assertIsInstance(result.rows[0][1], datetime.date)

    def test_requires_addon(self):
        with self.assertRaises(audit_report.AuditReportError):
            audit_report.generate_audit_report(
                _auth(), _enterprise(addon=False), audit_report.AuditReportOptions(report_type='span', columns=['a']))

    def test_validates_limit_and_columns(self):
        with self.assertRaises(audit_report.AuditReportError):
            self._summary(audit_report.AuditReportOptions(report_type='span', columns=['a'], limit=5000))
        with self.assertRaises(audit_report.AuditReportError):
            self._summary(audit_report.AuditReportOptions(report_type='span'))

    def test_invalid_format_order_and_aggregate(self):
        for options in (audit_report.AuditReportOptions(report_type='raw', report_format='xml'),
                        audit_report.AuditReportOptions(report_type='raw', order='up'),
                        audit_report.AuditReportOptions(report_type='span', columns=['a'], aggregates=['sum'])):
            with self.assertRaises(audit_report.AuditReportError):
                audit_report.generate_audit_report(_auth(), _enterprise(), options)

    def test_invalid_report_type(self):
        with self.assertRaises(audit_report.AuditReportError):
            audit_report.generate_audit_report(_auth(), _enterprise(),
                                               audit_report.AuditReportOptions(report_type='yearly'))


if __name__ == '__main__':
    unittest.main()
