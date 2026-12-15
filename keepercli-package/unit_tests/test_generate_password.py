"""Unit tests for ``$GEN`` password generation in record add/update (policy handling)."""

import json
import unittest
from types import SimpleNamespace

from keepercli.commands.record_edit import RecordEditMixin

POLICY = {
    'domains': ['_default_'], 'length': 24,
    'lower-use': True, 'lower-min': 3, 'upper-use': True, 'upper-min': 3,
    'digit-use': True, 'digit-min': 3, 'special-use': True, 'special-min': 3, 'special': '!@#',
    'passphrase-allow': True, 'passphrase-length': 6, 'passphrase-capitalize': True,
    'passphrase-number': True, 'passphrase-separator': '._',
}


def _generate(parameters, policy=None):
    password, error = RecordEditMixin.generate_password(parameters, policy=policy)
    assert error is None, error
    return password


class GeneratePasswordPolicyTests(unittest.TestCase):
    def test_random_password_follows_policy(self):
        for parameters in ([], ['rand'], ['10'], ['40']):
            password = _generate(parameters, POLICY)
            self.assertGreaterEqual(len(password), 24)
            self.assertGreaterEqual(sum(c.isdigit() for c in password), 3)
            self.assertGreaterEqual(sum(c in '!@#' for c in password), 3)

    def test_explicit_length_is_used_when_longer_than_policy(self):
        self.assertEqual(len(_generate(['40'], POLICY)), 40)

    def test_length_is_capped_without_policy(self):
        self.assertEqual(len(_generate(['500'])), 200)

    def test_passphrase_follows_policy(self):
        words = _generate(['passphrase'], POLICY).split('.')
        self.assertEqual(len(words), 6)
        self.assertTrue(all(word[0].isupper() for word in words))

    def test_passphrase_options_override_policy(self):
        passphrase = _generate(['passphrase', '9', '-'], POLICY)
        self.assertEqual(len(passphrase.split('-')), 9)

    def test_disallowed_passphrase_falls_back_to_a_compliant_password(self):
        policy = dict(POLICY, **{'passphrase-allow': False})
        with self.assertLogs(level='WARNING') as logs:
            password = _generate(['passphrase'], policy)
        self.assertIn('disabled by enterprise policy', logs.output[0])
        self.assertGreaterEqual(len(password), 24)
        self.assertGreaterEqual(sum(c in '!@#' for c in password), 3)

    def test_no_policy_keeps_previous_behavior(self):
        self.assertEqual(len(_generate([])), 20)
        self.assertEqual(len(_generate(['12'])), 12)
        self.assertEqual(len(_generate(['passphrase']).split('-')), 5)

    def test_unknown_algorithm_is_reported(self):
        password, error = RecordEditMixin.generate_password(['nope'], policy=POLICY)
        self.assertIsNone(password)
        self.assertIn('Unknown $GEN password algorithm', error)


class PolicyLookupTests(unittest.TestCase):
    def test_policy_comes_from_the_session_enforcements(self):
        auth = SimpleNamespace(auth_context=SimpleNamespace(
            enforcements={'generated_password_complexity': json.dumps([POLICY])}))
        policy = RecordEditMixin.get_generated_password_policy(SimpleNamespace(auth=auth))
        self.assertEqual(policy['length'], 24)

    def test_no_session_or_policy(self):
        self.assertIsNone(RecordEditMixin.get_generated_password_policy(SimpleNamespace(auth=None)))


if __name__ == '__main__':
    unittest.main()


def test_gen_rand_with_tiny_length_still_gives_at_least_12_characters():
    from keepercli.commands.record_edit import RecordEditMixin
    for params in (['rand', '3', '1', '1', '2', '1'], ['3'], ['rand', '1']):
        password, error = RecordEditMixin.generate_password(params)
        assert error is None
        assert len(password) >= 12
