from unittest.mock import MagicMock

import pytest

from tronverify.sftp import upload_backup
from tronverify.vault import derive, seal


@pytest.fixture
def encrypted():
    salt = b"s" * 16
    return seal({"test": "Synthetic private data"}, derive("TestPasswordOnly!", salt), salt)


def test_sftp_requires_known_host_and_uploads_only_encrypted_data(monkeypatch, encrypted):
    paramiko = pytest.importorskip("paramiko")
    client = MagicMock()
    sftp = client.open_sftp.return_value.__enter__.return_value
    sftp.stat.return_value.st_size = len(encrypted)
    monkeypatch.setattr(paramiko, "SSHClient", lambda: client)
    result = upload_backup(encrypted, "backup.example", "user", "key", "known_hosts", "/backups")
    client.load_host_keys.assert_called_once_with("known_hosts")
    assert isinstance(client.set_missing_host_key_policy.call_args.args[0], paramiko.RejectPolicy)
    assert client.connect.call_args.kwargs["allow_agent"] is False
    assert client.connect.call_args.kwargs["look_for_keys"] is False
    stream = sftp.open.return_value.__enter__.return_value
    stream.write.assert_called_once_with(encrypted)
    assert result["remote_path"].endswith(".tvault")
    assert sftp.rename.call_count == 1
    client.close.assert_called_once()


def test_sftp_unknown_host_failure_closes_connection(monkeypatch, encrypted):
    paramiko = pytest.importorskip("paramiko")
    client = MagicMock()
    client.connect.side_effect = paramiko.SSHException("Unknown host")
    monkeypatch.setattr(paramiko, "SSHClient", lambda: client)
    with pytest.raises(ValueError, match="host-key"):
        upload_backup(encrypted, "backup.example", "user", "key", "known_hosts", "/backups")
    client.open_sftp.assert_not_called()
    client.close.assert_called_once()


def test_sftp_rejects_plaintext_and_unsafe_remote_paths(encrypted):
    pytest.importorskip("paramiko")
    with pytest.raises(ValueError):
        upload_backup(b'{"password":"secret"}', "h", "u", "k", "known", "/backups")
    with pytest.raises(ValueError):
        upload_backup(encrypted, "h", "u", "k", "known", "/backups/../private")
