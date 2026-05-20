import smtplib
from email.mime.text import MIMEText
from typing import Iterable, List, Optional


class EmailNotifier:

    def __init__(
        self,
        smtp_host: Optional[str] = None,
        smtp_port: int = 587,
        username: Optional[str] = None,
        password: Optional[str] = None,
        sender: str = "threat-intel@localhost",
        use_tls: bool = True,
        max_retries: int = 2,
    ) -> None:
        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.username = username
        self.password = password
        self.sender = sender
        self.use_tls = use_tls

        self.max_retries = max(0, max_retries)

    @staticmethod
    def format_nca_subject(severity: str, timeframe: str, description: str) -> str:
        return f"[NCA {severity.title()} \u2014 {timeframe}] {description}"

    def send(self, recipients: Iterable[str], subject: str, body: str) -> bool:
        recipient_list: List[str] = [r for r in recipients if r]
        if not recipient_list:
            return False

        if not self.smtp_host:
            print("[DRY-RUN EMAIL]")
            print("To:", ", ".join(recipient_list))
            print("Subject:", subject)
            print(body)
            return True

        message = MIMEText(body)
        message["Subject"] = subject
        message["From"] = self.sender
        message["To"] = ", ".join(recipient_list)

        for attempt in range(self.max_retries + 1):
            try:
                with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=30) as server:
                    if self.use_tls:
                        server.starttls()
                    if self.username and self.password:
                        server.login(self.username, self.password)
                    server.sendmail(self.sender, recipient_list, message.as_string())
                return True
            except Exception as exc:
                if attempt >= self.max_retries:
                    print(
                        f"[EMAIL ERROR] Failed after {self.max_retries + 1} attempt(s): {exc}"
                    )
                    return False
        return False
