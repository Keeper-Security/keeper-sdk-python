import argparse
import unittest
from unittest import mock

from keepercli.commands.base import ArgparseCommand, ParseError


class _RecordingCommand(ArgparseCommand):
    def __init__(self, parser: argparse.ArgumentParser):
        super().__init__(parser)
        self.calls = []

    def execute(self, context, **kwargs):
        self.calls.append(kwargs)
        return kwargs


def _make_recipient_like_command() -> _RecordingCommand:
    edit_options = argparse.ArgumentParser(add_help=False)
    edit_options.add_argument('--name', dest='name', action='store')
    edit_options.add_argument('--email', dest='email', action='store')
    edit_options.add_argument('-p', '--phone', dest='phone', action='store')
    edit_options.add_argument('--generate-token', dest='generate_token', action='store_true')

    parser = argparse.ArgumentParser(prog='audit-alert recipient')
    parser.add_argument('target')
    subparsers = parser.add_subparsers(dest='action')

    enable_parser = subparsers.add_parser('enable')
    enable_parser.add_argument('recipient')

    subparsers.add_parser('add', parents=[edit_options])

    edit_parser = subparsers.add_parser('edit', parents=[edit_options])
    edit_parser.add_argument('recipient')

    return _RecordingCommand(parser)


class TestArgparseCommandSubparserOptions(unittest.TestCase):
    def test_subparser_options_collected_and_accepted(self):
        cmd = _make_recipient_like_command()
        valid_options = cmd._get_all_option_strings(cmd.get_parser())
        for opt in ('--name', '--email', '-p', '--phone', '--generate-token'):
            self.assertIn(opt, valid_options)

        cmd.execute_args(mock.MagicMock(), '4 add --name TEST --email a@b.com --generate-token')
        self.assertEqual(len(cmd.calls), 1)
        self.assertEqual(cmd.calls[0]['target'], '4')
        self.assertEqual(cmd.calls[0]['action'], 'add')
        self.assertEqual(cmd.calls[0]['name'], 'TEST')
        self.assertEqual(cmd.calls[0]['email'], 'a@b.com')
        self.assertTrue(cmd.calls[0]['generate_token'])

        cmd.execute_args(mock.MagicMock(), '4 edit 1 --name UPDATED -p 555')
        self.assertEqual(len(cmd.calls), 2)
        self.assertEqual(cmd.calls[1]['action'], 'edit')
        self.assertEqual(cmd.calls[1]['recipient'], '1')
        self.assertEqual(cmd.calls[1]['name'], 'UPDATED')
        self.assertEqual(cmd.calls[1]['phone'], '555')

    def test_nested_subparser_options_collected(self):
        parser = argparse.ArgumentParser(prog='root')
        level1 = parser.add_subparsers(dest='l1')
        p1 = level1.add_parser('group')
        level2 = p1.add_subparsers(dest='l2')
        p2 = level2.add_parser('leaf')
        p2.add_argument('--deep-flag', action='store_true')

        cmd = _RecordingCommand(parser)
        valid_options = cmd._get_all_option_strings(cmd.get_parser())
        self.assertIn('--deep-flag', valid_options)

        cmd.execute_args(mock.MagicMock(), 'group leaf --deep-flag')
        self.assertEqual(len(cmd.calls), 1)
        self.assertTrue(cmd.calls[0]['deep_flag'])

    def test_abbreviated_unknown_and_wrong_subcommand_options_rejected(self):
        cmd = _make_recipient_like_command()
        valid_options = cmd._get_all_option_strings(cmd.get_parser())

        with self.assertRaises(ParseError) as ctx:
            cmd._validate_strict_options(['4', 'add', '--nam', 'TEST'], valid_options)
        self.assertIn('--name', str(ctx.exception))

        with self.assertRaises(ParseError):
            cmd._validate_strict_options(['4', 'add', '--bogus'], valid_options)

        # --name is valid on add/edit, but must still be rejected on enable
        cmd.execute_args(mock.MagicMock(), '4 enable 1 --name TEST')
        self.assertEqual(len(cmd.calls), 0)

    def test_no_subparsers_and_empty_subparsers_unchanged(self):
        plain = argparse.ArgumentParser(prog='plain')
        plain.add_argument('--flag', action='store_true')
        plain_cmd = _RecordingCommand(plain)
        self.assertEqual(plain_cmd._get_all_option_strings(plain), {'-h', '--help', '--flag'})
        plain_cmd.execute_args(mock.MagicMock(), '--flag')
        self.assertEqual(len(plain_cmd.calls), 1)

        empty_sub = argparse.ArgumentParser(prog='empty-sub')
        empty_sub.add_subparsers(dest='action')
        empty_cmd = _RecordingCommand(empty_sub)
        self.assertEqual(empty_cmd._get_all_option_strings(empty_sub), {'-h', '--help'})


if __name__ == '__main__':
    unittest.main()
