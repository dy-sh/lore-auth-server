"""Letters with invitation and password links, through the mail server of the configuration."""

from __future__ import annotations

import logging
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import parseaddr

from .config import MailConfig

log = logging.getLogger(__name__)

TIMEOUT = 15  # seconds a mail server may take to answer
_ADDRESS_RE = re.compile(r"^[^\s@<>\",;:\\()\[\]\x00-\x1f\x7f]+@[^\s@<>\",;:\\()\[\]\x00-\x1f\x7f]+\.[^\s@.<>\",;:\\()\[\]\x00-\x1f\x7f]+$")


class MailError(Exception):
    """The letter was not accepted; the message is safe to show to an administrator."""


def check_address(address: str) -> str:
    address = address.strip()
    if len(address) > 254 or not _ADDRESS_RE.match(address):
        raise ValueError(f"not an email address: {address!r}")
    return address


def send(config: MailConfig, to: str, subject: str, text: str) -> None:
    letter = EmailMessage()
    letter["From"] = config.sender
    letter["To"] = check_address(to)
    letter["Subject"] = " ".join(subject.split())
    letter["Auto-Submitted"] = "auto-generated"
    letter.set_content(text)
    context = ssl.create_default_context()
    try:
        if config.security == "tls":
            server = smtplib.SMTP_SSL(config.host, config.port, timeout=TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(config.host, config.port, timeout=TIMEOUT)
        with server:
            if config.security == "starttls":
                server.starttls(context=context)
            if config.username:
                server.login(config.username, config.password())
            server.send_message(letter, from_addr=parseaddr(config.sender)[1])
    except smtplib.SMTPAuthenticationError:
        raise MailError("the mail server refused the user name or password") from None
    except smtplib.SMTPRecipientsRefused:
        raise MailError("the mail server refused this address") from None
    except (OSError, smtplib.SMTPException) as e:
        raise MailError(f"the mail server did not take the letter: {e or type(e).__name__}") from None
