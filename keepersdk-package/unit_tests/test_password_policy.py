"""Unit tests for the generated-password enterprise policy (``keepersdk.password_policy``)."""

import json
import string
import unittest
from types import SimpleNamespace

from keepersdk import generator, password_policy

POLICY = {
    'domains': ['_default_'], 'length': 24,
    'lower-use': True, 'lower-min': 3, 'upper-use': True, 'upper-min': 3,
    'digit-use': True, 'digit-min': 3, 'special-use': True, 'special-min': 3, 'special': '!@#',
    'passphrase-allow': True, 'passphrase-length': 6, 'passphrase-capitalize': True,
    'passphrase-number': True, 'passphrase-separator': '._',
}
ITERATIONS = 100


def _counts(password, policy):
    special = policy.get('special', generator.PW_SPECIAL_CHARACTERS)
    return (sum(c.islower() for c in password), sum(c.isupper() for c in password),
            sum(c.isdigit() for c in password), sum(c in special for c in password))


def _generate(policy, length=None):
    return password_policy.create_password_generator(policy, length).generate()


class SelectPolicyTests(unittest.TestCase):
    def test_default_policy_is_selected(self):
        raw = json.dumps([{'domains': ['example.com'], 'length': 30}, {'domains': ['_default_'], 'length': 12}])
        self.assertEqual(password_policy.select_policy(raw)['length'], 12)

    def test_domains_are_websites_not_the_account_domain(self):
        raw = json.dumps([{'domains': ['_default_'], 'length': 12}, {'domains': ['corp.com'], 'length': 30}])
        # An account at corp.com must not pick up the policy meant for the corp.com website.
        self.assertEqual(password_policy.select_policy(raw)['length'], 12)

    def test_policy_without_domains_is_the_default(self):
        self.assertEqual(password_policy.select_policy(json.dumps({'length': 16}))['length'], 16)

    def test_domain_specific_only_has_no_default(self):
        self.assertIsNone(password_policy.select_policy(json.dumps([{'domains': ['example.com'], 'length': 30}])))

    def test_default_domain_is_case_insensitive_and_may_be_a_string(self):
        self.assertEqual(password_policy.select_policy([{'domains': ' _DEFAULT_ ', 'length': 9}])['length'], 9)

    def test_unusable_values(self):
        for raw in (None, ''):
            self.assertIsNone(password_policy.select_policy(raw))
        for raw in ('{not json', '[]', '[1, 2]', '"text"'):
            with self.subTest(raw=raw), self.assertLogs(level='WARNING'):
                self.assertIsNone(password_policy.select_policy(raw))

    def test_from_auth_enforcements(self):
        auth = SimpleNamespace(auth_context=SimpleNamespace(
            enforcements={'generated_password_complexity': json.dumps([POLICY])}))
        self.assertEqual(password_policy.get_generated_password_policy(auth)['length'], 24)
        self.assertIsNone(password_policy.get_generated_password_policy(None))
        self.assertIsNone(password_policy.get_generated_password_policy(
            SimpleNamespace(auth_context=SimpleNamespace(enforcements={}))))


class PasswordGeneratorTests(unittest.TestCase):
    def test_policy_length_and_minimums_are_met(self):
        for _ in range(ITERATIONS):
            password = _generate(POLICY)
            lower, upper, digit, special = _counts(password, POLICY)
            self.assertGreaterEqual(len(password), 24)
            self.assertGreaterEqual((lower, upper, digit, special), (3, 3, 3, 3))
            self.assertTrue(set(password) - set(string.ascii_letters + string.digits) <= set('!@#'))

    def test_requested_length_is_honored_when_longer(self):
        self.assertEqual(len(_generate(POLICY, 40)), 40)

    def test_policy_length_wins_over_a_shorter_request(self):
        self.assertEqual(len(_generate(POLICY, 10)), 24)

    def test_request_above_policy_length_is_not_forced_up(self):
        policy = {'length': 10, 'lower-use': True}
        self.assertEqual(len(_generate(policy, 12)), 12)
        self.assertEqual(len(_generate(policy)), password_policy.DEFAULT_GENERATED_PASSWORD_LENGTH)

    def test_minimums_can_extend_the_length(self):
        policy = {'length': 4, 'lower-use': True, 'lower-min': 5, 'upper-use': True, 'upper-min': 5,
                  'digit-use': True, 'digit-min': 5}
        for _ in range(ITERATIONS):
            password = _generate(policy, 8)  # shorter than the 15 the category minimums need
            self.assertGreaterEqual(len(password), 15)
            self.assertGreaterEqual(_counts(password, policy)[:3], (5, 5, 5))

    def test_enabled_category_needs_at_least_one(self):
        policy = {'length': 30, 'digit-use': True}  # no digit-min
        for _ in range(ITERATIONS):
            self.assertGreaterEqual(_counts(_generate(policy), policy)[2], 1)

    def test_policy_without_category_flags_still_generates(self):
        password = _generate({'length': 16}, 16)
        self.assertEqual(len(password), 16)

    def test_unrequired_categories_are_still_allowed(self):
        policy = {'length': 40, 'lower-use': True, 'special-use': False}
        seen = set(''.join(_generate(policy) for _ in range(ITERATIONS)))
        self.assertTrue(seen & set(string.digits))

    def test_special_characters_come_from_the_policy(self):
        policy = {'length': 30, 'special-use': True, 'special-min': 2, 'special': '*'}
        for _ in range(ITERATIONS):
            password = _generate(policy)
            self.assertGreaterEqual(password.count('*'), 2)
            self.assertFalse(set(password) & set(generator.PW_SPECIAL_CHARACTERS))

    def test_invalid_numbers_are_ignored(self):
        policy = {'length': 'abc', 'lower-use': True, 'lower-min': 'x'}
        self.assertGreaterEqual(_counts(_generate(policy), policy)[0], 1)

    def test_without_policy_uses_plain_generator(self):
        self.assertEqual(len(_generate(None)), password_policy.DEFAULT_GENERATED_PASSWORD_LENGTH)
        self.assertEqual(len(_generate(None, 12)), 12)


class PassphraseTests(unittest.TestCase):
    def test_policy_length_and_separator_are_applied(self):
        passphrase = generator.KeeperPassphraseGenerator.create_with_options(POLICY).generate()
        words = passphrase.split('.')
        self.assertEqual(len(words), 6)  # passphrase-length
        self.assertTrue(all(word[0].isupper() for word in words))
        self.assertTrue(words[0][-1].isdigit())

    def test_explicit_options_override_the_policy(self):
        passphrase = generator.KeeperPassphraseGenerator.create_with_options(
            POLICY, word_count=7, separator='-', capitalize=False, append_number=False).generate()
        self.assertEqual(len(passphrase.split('-')), 7)
        self.assertFalse(any(c.isdigit() or c.isupper() for c in passphrase))

    def test_no_policy_keeps_the_defaults(self):
        passphrase = generator.KeeperPassphraseGenerator.create_with_options(None).generate()
        words = passphrase.split('-')
        self.assertEqual(len(words), generator.DEFAULT_PASSPHRASE_WORD_COUNT)
        self.assertTrue(words[0][-1].isdigit())

    def test_policy_allows_passphrase(self):
        self.assertTrue(password_policy.policy_allows_passphrase(None))
        self.assertTrue(password_policy.policy_allows_passphrase({}))
        self.assertTrue(password_policy.policy_allows_passphrase({'passphrase-allow': True}))
        self.assertFalse(password_policy.policy_allows_passphrase({'passphrase-allow': False}))


class MinimumLengthTests(unittest.TestCase):
    def test_length_below_the_minimum_is_rejected_without_generating(self):
        for policy in (None, {}, {'lower-use': True}):
            for requested in (0, 1, 3, 7):
                with self.assertRaises(ValueError) as raised:
                    password_policy.create_password_generator(policy, requested)
                self.assertIn(str(password_policy.MIN_GENERATED_PASSWORD_LENGTH), str(raised.exception))

    def test_length_above_the_maximum_is_rejected_without_generating(self):
        self.assertEqual(password_policy.MAX_GENERATED_PASSWORD_LENGTH, 99)
        for policy in (None, {'lower-use': True}):
            for requested in (100, 200):
                with self.assertRaises(ValueError) as raised:
                    password_policy.create_password_generator(policy, requested)
                self.assertIn('maximum length should be 99', str(raised.exception))

    def test_maximum_length_itself_is_allowed(self):
        self.assertEqual(len(_generate(None, 99)), 99)

    def test_minimum_length_itself_is_allowed(self):
        self.assertEqual(password_policy.MIN_GENERATED_PASSWORD_LENGTH, 8)
        self.assertEqual(len(_generate(None, 8)), 8)

    def test_longer_lengths_are_kept_and_no_length_uses_the_default(self):
        self.assertEqual(len(_generate(None, 30)), 30)
        self.assertEqual(len(_generate(None, None)), password_policy.DEFAULT_GENERATED_PASSWORD_LENGTH)


if __name__ == '__main__':
    unittest.main()
