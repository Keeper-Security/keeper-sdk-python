from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from keepercli.commands import base, record_edit

CMD = record_edit.RecordDownloadAttachmentCommand


def _atta(file_id):
    return SimpleNamespace(file_id=file_id, title=f'{file_id}.txt', download_to_file=MagicMock())


def _run(tmp_path, file_uids, available):
    def prepare(vault, record_uid, name=None):
        return [a for a in available if name is None or a.file_id == name or a.title == name]

    context = MagicMock()
    with patch.object(record_edit.record_utils, 'resolve_records', return_value=['REC']), \
            patch.object(record_edit.attachment, 'prepare_attachment_download', side_effect=prepare):
        CMD().execute(context, records=['REC'], out_dir=str(tmp_path), file_uid=file_uids)


def test_flag_is_repeatable():
    args = CMD.parser.parse_args(['--file-uid', 'A', '--file-uid', 'B', 'rec'])
    assert args.file_uid == ['A', 'B']


def test_only_requested_file_is_downloaded(tmp_path):
    a, b = _atta('A'), _atta('B')
    _run(tmp_path, ['B'], [a, b])
    b.download_to_file.assert_called_once()
    a.download_to_file.assert_not_called()


def test_unknown_file_uid_is_an_error(tmp_path):
    with pytest.raises(base.CommandError, match='MISSING'):
        _run(tmp_path, ['MISSING'], [_atta('A')])


def test_title_equal_to_other_uid_is_not_selected(tmp_path):
    decoy = _atta('A')
    decoy.title = 'B'
    wanted = _atta('B')
    _run(tmp_path, ['B'], [decoy, wanted])
    decoy.download_to_file.assert_not_called()
    wanted.download_to_file.assert_called_once()
