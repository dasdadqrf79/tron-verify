"""Upload already encrypted backups using explicit SSH host-key trust."""

import posixpath
import uuid
import base64

from .bundles import strict_json
from .vault import HEADER


def upload_backup(blob, host, user, identity, known_hosts, remote_directory, port=22, passphrase=None):
    try:
        import paramiko
    except ImportError:
        raise ValueError('Install the optional SFTP extra: pip install ".[sftp]"') from None
    if len(blob) > 12 * 1024 * 1024:
        raise ValueError("Backup exceeds the size limit")
    value = strict_json(blob)
    if (
        not isinstance(value, dict)
        or set(value) != set(HEADER) | {"salt", "nonce", "ciphertext"}
        or any(value.get(k) != v for k, v in HEADER.items())
    ):
        raise ValueError("Only encrypted TRON Verify backups can be uploaded")
    if (
        len(base64.b64decode(value["salt"], validate=True)) != 16
        or len(base64.b64decode(value["nonce"], validate=True)) != 12
        or len(base64.b64decode(value["ciphertext"], validate=True)) < 16
    ):
        raise ValueError("Invalid encrypted backup parameters")
    if not remote_directory.startswith("/") or ".." in remote_directory.split("/") or "\0" in remote_directory:
        raise ValueError("Use an absolute remote directory without parent traversal")
    client = paramiko.SSHClient()
    client.load_host_keys(str(known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(
            hostname=host,
            port=port,
            username=user,
            key_filename=str(identity),
            look_for_keys=False,
            allow_agent=False,
            timeout=10,
            auth_timeout=10,
            banner_timeout=10,
            passphrase=passphrase,
        )
        with client.open_sftp() as sftp:
            name = "tron-verify-" + uuid.uuid4().hex + ".tvault"
            final = posixpath.join(remote_directory, name)
            temp = final + ".uploading"
            try:
                # Create with restrictive permissions before sending encrypted bytes.
                with sftp.open(temp, "wx") as stream:
                    sftp.chmod(temp, 0o600)
                    stream.write(blob)
                    stream.flush()
                if sftp.stat(temp).st_size != len(blob):
                    raise ValueError("Remote backup size does not match")
                sftp.rename(temp, final)
            except Exception:
                try:
                    sftp.remove(temp)
                except OSError:
                    pass
                raise
            return {"remote_path": final, "bytes": len(blob), "host_key_checked": True}
    except paramiko.SSHException as exc:
        raise ValueError("SSH connection or host-key verification failed") from exc
    finally:
        client.close()
