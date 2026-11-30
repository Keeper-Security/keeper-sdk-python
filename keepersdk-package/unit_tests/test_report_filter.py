"""Unit tests for report row filtering (``utils.filter_report_rows``)."""

import unittest

from keepersdk import utils

ROWS = [
    ['login_success', 'user1@example.com', 'Chrome'],
    ['login_failure', 'user22@example.com', None],
    ['record_add', 'admin@example.com', ['tag-a', 'tag-b']],
]


def _first(rows):
    return [row[0] for row in rows]


class FilterReportRowsTest(unittest.TestCase):
    def test_no_patterns_returns_rows_unchanged(self):
        self.assertIs(utils.filter_report_rows(ROWS, None), ROWS)
        self.assertIs(utils.filter_report_rows(ROWS, []), ROWS)

    def test_substring_is_case_insensitive(self):
        self.assertEqual(_first(utils.filter_report_rows(ROWS, ['LOGIN'])), ['login_success', 'login_failure'])

    def test_plain_pattern_is_literal_without_regex_flag(self):
        self.assertEqual(utils.filter_report_rows(ROWS, [r'user\d+']), [])

    def test_use_regex(self):
        rows = utils.filter_report_rows(ROWS, [r'user\d{2}@'], use_regex=True)
        self.assertEqual(_first(rows), ['login_failure'])

    def test_regex_prefix_without_flag(self):
        self.assertEqual(_first(utils.filter_report_rows(ROWS, [r'regex:^record_'])), ['record_add'])

    def test_exact_prefix_matches_whole_cell(self):
        self.assertEqual(_first(utils.filter_report_rows(ROWS, ['exact:login_success'])), ['login_success'])
        self.assertEqual(utils.filter_report_rows(ROWS, ['exact:login']), [])

    def test_not_prefixes(self):
        self.assertEqual(_first(utils.filter_report_rows(ROWS, ['not:login'])), ['record_add'])
        self.assertEqual(_first(utils.filter_report_rows(ROWS, ['not:regex:^login'])), ['record_add'])
        self.assertEqual(_first(utils.filter_report_rows(ROWS, ['not:exact:Chrome'])),
                         ['login_failure', 'record_add'])

    def test_not_plain_pattern_is_substring_even_with_regex_flag(self):
        # Commander treats "not:<text>" as a substring negation regardless of --regex.
        rows = utils.filter_report_rows(ROWS, ['not:login.'], use_regex=True)
        self.assertEqual(len(rows), 3)

    def test_or_logic_by_default_and_logic_with_match_all(self):
        patterns = ['login', 'chrome']
        self.assertEqual(_first(utils.filter_report_rows(ROWS, patterns)), ['login_success', 'login_failure'])
        self.assertEqual(_first(utils.filter_report_rows(ROWS, patterns, match_all=True)), ['login_success'])

    def test_invalid_regex_falls_back_to_substring(self):
        rows = [['a[b'], ['other']]
        self.assertEqual(utils.filter_report_rows(rows, ['a[b'], use_regex=True), [['a[b']])

    def test_list_cells_and_none_are_searchable_text(self):
        self.assertEqual(_first(utils.filter_report_rows(ROWS, ['tag-b'])), ['record_add'])
        self.assertEqual(utils.filter_report_rows(ROWS, ['none']), [])


if __name__ == '__main__':
    unittest.main()
