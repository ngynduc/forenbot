import ipaddress
from pathlib import Path
from urllib.parse import urlparse

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from forenbot.errors import ForenbotError


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="FORENBOT_", env_file=".env", extra="ignore", hide_input_in_errors=True
    )
    data_dir: Path = Path(".forenbot")
    model_base_url: str = ""
    model_name: str = ""
    model_api_key: SecretStr = SecretStr("")
    ssh_host: str = ""
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_user: str = ""
    ssh_key: str = ""
    ssh_known_hosts: str = "~/.ssh/known_hosts"
    sift_root: str = "/var/tmp/forenbot"
    sift_python: str = "/usr/bin/python3"
    archive_password: SecretStr = SecretStr("")
    forenotes_url: str = ""
    forenotes_token: SecretStr = SecretStr("")
    case_name: str = "Demo"
    case_id: str = ""
    incident_id: str = ""
    lab_url: str = ""
    login_url: str = "https://cyberdefenders.org/login/"
    browser_username: str = ""
    browser_password: SecretStr = SecretStr("")
    browser_encryption_key: SecretStr = SecretStr("")
    browser_allowed_domains: str = "cyberdefenders.org,*.cyberdefenders.org"
    browser_adapter: str = ""
    browser_no_sandbox: bool = False
    browser_socket_dir: str = ""
    max_seconds: int = Field(default=14400, gt=0)
    max_turns: int = Field(default=300, gt=0)
    command_timeout: int = Field(default=600, gt=0)
    max_submissions: int = Field(default=3, gt=0)
    max_archive_bytes: int = Field(default=8 * 1024**3, gt=0)
    max_archive_files: int = Field(default=100000, gt=0)
    max_expansion_ratio: int = Field(default=1000, gt=0)
    max_output_bytes: int = Field(default=100 * 1024**2, gt=0)
    excerpt_chars: int = Field(default=12000, ge=100, le=50000)
    context_chars: int = Field(default=300000, ge=50000)
    keep_messages: int = Field(default=10, ge=0)
    focus_turns: int = Field(default=25, gt=0)
    focus_journals: int = Field(default=3, gt=0)

    @field_validator("sift_root", "sift_python")
    @classmethod
    def absolute_remote_path(cls, value: str) -> str:
        if not value.startswith("/") or ".." in value.split("/") or "\n" in value:
            raise ValueError("must be an absolute remote path without traversal")
        if value == "/":
            raise ValueError("must not be the filesystem root")
        return value.rstrip("/")

    def validate_required(self) -> None:
        required = (
            "model_base_url",
            "model_name",
            "model_api_key",
            "ssh_host",
            "ssh_user",
            "ssh_key",
            "archive_password",
            "forenotes_url",
            "forenotes_token",
            "browser_username",
            "browser_password",
            "browser_encryption_key",
        )
        missing = []
        for name in required:
            value = getattr(self, name)
            if isinstance(value, SecretStr):
                value = value.get_secret_value()
            if not value:
                missing.append("FORENBOT_" + name.upper())
        if missing:
            raise ForenbotError("Missing configuration: " + ", ".join(missing))
        if self.ssh_user == "root":
            raise ForenbotError("SIFT must use an unprivileged SSH account")
        for name in ("ssh_key", "ssh_known_hosts"):
            if not Path(getattr(self, name)).expanduser().is_file():
                raise ForenbotError(f"FORENBOT_{name.upper()} must name an existing file")
        key = self.browser_encryption_key.get_secret_value()
        if len(key) != 64 or any(c not in "0123456789abcdefABCDEF" for c in key):
            raise ForenbotError("FORENBOT_BROWSER_ENCRYPTION_KEY must be 64 hexadecimal characters")
        for url in (self.model_base_url, self.forenotes_url, self.login_url):
            validate_url(url)

    def validate_local_required(self) -> None:
        required = (
            "model_base_url",
            "model_name",
            "model_api_key",
            "ssh_host",
            "ssh_user",
            "ssh_key",
            "archive_password",
        )
        missing = []
        for name in required:
            value = getattr(self, name)
            if isinstance(value, SecretStr):
                value = value.get_secret_value()
            if not value:
                missing.append("FORENBOT_" + name.upper())
        if missing:
            raise ForenbotError("Missing configuration: " + ", ".join(missing))
        if self.ssh_user == "root":
            raise ForenbotError("SIFT must use an unprivileged SSH account")
        for name in ("ssh_key", "ssh_known_hosts"):
            if not Path(getattr(self, name)).expanduser().is_file():
                raise ForenbotError(f"FORENBOT_{name.upper()} must name an existing file")
        validate_url(self.model_base_url)

    def validate_solve_required(self) -> None:
        self.validate_local_required()
        missing = []
        for name in ("forenotes_url", "forenotes_token"):
            value = getattr(self, name)
            if isinstance(value, SecretStr):
                value = value.get_secret_value()
            if not value:
                missing.append("FORENBOT_" + name.upper())
        if missing:
            raise ForenbotError("Missing configuration: " + ", ".join(missing))
        validate_url(self.forenotes_url)


def validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.username or parsed.password or not parsed.hostname:
        raise ForenbotError("URLs must have a hostname and no embedded credentials")
    private_host = False
    try:
        address = ipaddress.ip_address(parsed.hostname)
        private_host = (
            address.is_private
            or address.is_loopback
            or address.is_link_local
            or address in ipaddress.ip_network("100.64.0.0/10")
        )
    except ValueError:
        private_host = parsed.hostname == "localhost"
    if parsed.scheme != "https" and not (parsed.scheme == "http" and private_host):
        raise ForenbotError("Use HTTPS endpoints, or private-address HTTP for local services")
