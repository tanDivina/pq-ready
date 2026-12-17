"""Transactional email. No cryptography here beyond what the SMTP client does."""

from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

from jinja2 import Environment, PackageLoader, select_autoescape

_env = Environment(loader=PackageLoader("notifications"), autoescape=select_autoescape())


def send_receipt(to: str, merchant: str, amount: str) -> None:
    msg = EmailMessage()
    msg["From"] = "receipts@harbor-pay.example"
    msg["To"] = to
    msg["Subject"] = f"Your receipt from {merchant}"
    msg.set_content(_env.get_template("receipt.txt").render(merchant=merchant, amount=amount))
    with smtplib.SMTP(os.environ.get("SMTP_HOST", "localhost"), 587) as smtp:
        smtp.starttls()
        smtp.send_message(msg)
