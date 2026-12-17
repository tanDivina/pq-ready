"""Nightly export of merchant statements to partner banks over SFTP."""

from __future__ import annotations

import os
from pathlib import Path

import paramiko

PARTNER_HOST = os.environ.get("PARTNER_SFTP_HOST", "sftp.partner-bank.example")
PARTNER_USER = os.environ.get("PARTNER_SFTP_USER", "harborpay")
KEY_PATH = os.environ.get("PARTNER_SFTP_KEY", "/etc/harbor/sftp/id_rsa")


def _client() -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    key = paramiko.RSAKey.from_private_key_file(KEY_PATH)
    client.connect(
        PARTNER_HOST,
        username=PARTNER_USER,
        pkey=key,
        # The partner appliance only speaks the old SHA-1 RSA signature scheme.
        disabled_algorithms={"pubkeys": ["rsa-sha2-256", "rsa-sha2-512"]},
    )
    return client


def push_statements(outbox: Path) -> int:
    sent = 0
    with _client() as client:
        sftp = client.open_sftp()
        for statement in sorted(outbox.glob("*.csv.gpg")):
            sftp.put(str(statement), f"/inbound/{statement.name}")
            sent += 1
    return sent
