# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import email
import hashlib
import json
import mimetypes
import re
import time
import unicodedata
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.message import Message
from html import unescape
from ipaddress import IPv4Address
from itertools import batched
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

from bs4 import BeautifulSoup, UnicodeDammit
from httpx2 import HTTPError, HTTPStatusError
from requests.structures import CaseInsensitiveDict
from soar_sdk.abstract import SOARClient
from soar_sdk.exceptions import ActionFailure, SoarAPIError
from soar_sdk.extras.email import EmailProcessor, ProcessEmailContext
from soar_sdk.extras.email.processor import (
    HASH_REGEX,
    PROC_EMAIL_CONTENT_TYPE_MESSAGE,
    PROC_EMAIL_JSON_BODIES,
    PROC_EMAIL_JSON_DOMAINS,
    PROC_EMAIL_JSON_EMAIL_HEADERS,
    PROC_EMAIL_JSON_FILES,
    PROC_EMAIL_JSON_HASHES,
    PROC_EMAIL_JSON_IPS,
    PROC_EMAIL_JSON_SUBJECT,
    PROC_EMAIL_JSON_URLS,
)
from soar_sdk.extras.email.utils import (
    FILE_EXTENSIONS,
    clean_url,
    get_file_contains,
    is_ip,
)
from soar_sdk.logging import getLogger
from soar_sdk.shims.phantom import app as phantom
from soar_sdk.shims.phantom.vault import PhantomVault

from .helper import ArtifactSaveResult, InvalidInput, save_artifacts
from .parser_methods import is_http_url, refang_url

if TYPE_CHECKING:
    from .app import ExtractIocParams

logger = getLogger()
EMAIL_URI_REGEX = re.compile(r"(?i:h(?:tt|xx)ps?://)[^\s<>\"]+")
# Preserve the legacy bounds for addresses and RFC 2047 encoded words.
EMAIL_ADDRESS_PATTERNS = (
    re.compile(r"\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,255}\.[A-Z]{2,63}\b", re.I),
    re.compile(r'"[^"\r\n]{0,64}"@[A-Z0-9.-]{1,255}\.[A-Z]{2,63}\b', re.I),
)
ENCODED_WORD_PATTERN = re.compile(
    r"=\?(?=[!-~]{1,71}\?=)[^? \x00-\x1f\x7f]+\?[BQ]\?[\x21-\x3e\x40-\x7e]+\?=",
    re.I,
)
MAX_EMAIL_ATTACHMENTS = 100
MAX_VAULT_FILE_BYTES = 30 * 1024 * 1024


def _strip_format_controls(value: str) -> str:
    return "".join(
        character for character in value if unicodedata.category(character) != "Cf"
    )


def _sanitize_filename(value: str) -> str:
    name = "".join(
        character
        for character in _strip_format_controls(value)
        if unicodedata.category(character) != "Cc"
    )
    name = name.replace("/", "_").replace("\\", "_")
    return name.encode()[:255].decode("utf-8", "ignore")


def _decode_header_value(value: str, fallback: str) -> str:
    try:
        return str(make_header(decode_header(value)))
    except (HeaderParseError, LookupError, ValueError):
        pass

    decoded_words = []
    for word in ENCODED_WORD_PATTERN.findall(value):
        try:
            data, charset = decode_header(word)[0]
        except (HeaderParseError, ValueError):
            return fallback
        if isinstance(data, bytes) and charset:
            with suppress(LookupError, UnicodeError):
                data = data.decode(charset)
        decoded = UnicodeDammit(data).unicode_markup
        if not decoded:
            return fallback
        decoded_words.append(decoded)
    return "".join(decoded_words) or fallback


def _get_string(value: str, charset: str | None) -> str:
    if not value or not charset:
        return value
    try:
        return value.encode(charset).decode(charset)
    except (LookupError, UnicodeError):
        return _decode_header_value(value, value)


def _read_body(file_path: str) -> str | None:
    path = Path(file_path)
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return UnicodeDammit(path.read_bytes()).unicode_markup


def _find_email_urls(text: str) -> Iterator[str]:
    for match in EMAIL_URI_REGEX.finditer(text):
        url = clean_url(match.group())
        if match.start() and text[match.start() - 1] == "'":
            # Remove a surrounding quote without dropping apostrophes in the URL.
            url = url.removesuffix("'")
        yield url


def _is_fips_enabled() -> bool:
    # SOAR's FIPS module is optional in standalone SDK environments.
    try:
        from phantom_common.install_info import is_fips_enabled  # noqa: PLC0415
    except ImportError:
        return False
    return is_fips_enabled()


def _normalize_email_url(url: str) -> str:
    # Keep the browser-style host normalization introduced in legacy Parser.
    url = re.sub(r"[\t\r\n]", "", url)
    url = re.sub(r"^[\x00-\x20]+|[\x00-\x20]+$", "", url)
    if url.lower().startswith(("hxxp://", "hxxps://")):
        url = refang_url(url)
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host or ":" in host:
        return url
    decoded_host = unquote(host)
    if any(ord(char) <= 32 or char in "\x7f#/:<>?@[\\]^|" for char in decoded_host):
        raise ValueError("Invalid URL host")
    normalized_host = _normalize_ipv4_host(decoded_host) or decoded_host
    if normalized_host == host:
        return url
    userinfo, separator, _ = parsed.netloc.rpartition("@")
    port = f":{parsed.port}" if parsed.port is not None else ""
    return parsed._replace(
        netloc=f"{userinfo}{separator}{normalized_host}{port}"
    ).geturl()


def _normalize_ipv4_host(host: str) -> str | None:
    parts = host.removesuffix(".").split(".")
    if len(parts) > 4:
        return None
    octets = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                octets.append(int(part[2:] or "0", 16))
            elif part.startswith("0"):
                octets.append(int(part, 8))
            else:
                octets.append(int(part, 10))
        except ValueError:
            return None
    leading, last = octets[:-1], octets[-1]
    if any(not 0 <= value <= 255 for value in leading) or not 0 <= last < 256 ** (
        5 - len(parts)
    ):
        return None
    return str(
        IPv4Address(
            last + sum(value << (24 - 8 * index) for index, value in enumerate(leading))
        )
    )


def _create_email_container(soar: SOARClient, container: dict[str, Any]) -> int:
    try:
        return soar.container.create(container)
    except SoarAPIError as error:
        cause = error.__cause__
        if isinstance(cause, HTTPStatusError) and cause.response.status_code == 400:
            # The SDK can raise before reading SOAR's duplicate-container response.
            with suppress(ValueError):
                body = cause.response.json()
                if isinstance(body, dict):
                    existing_id = body.get("existing_container_id")
                    if type(existing_id) is int and existing_id > 0:
                        return existing_id
        raise


def _existing_email_artifact_ids(
    soar: SOARClient, container_id: int, identifiers: set[str]
) -> set[str]:
    existing: set[str] = set()
    # Match SDIs explicitly because the SDK adds fields that affect SOAR's body hash.
    for batch in batched(sorted(identifiers), 50, strict=False):
        filters = {
            "_filter_container_id": container_id,
            "_filter_source_data_identifier__in": json.dumps(batch),
            "page_size": len(batch),
        }
        page = 0
        while True:
            response = soar.get(
                "rest/artifact", params={**filters, "page": page}
            ).json()
            existing.update(item["source_data_identifier"] for item in response["data"])
            page += 1
            if page >= response["num_pages"]:
                break
    return existing


@dataclass
class ProcessedEmail:
    headers: dict[str, Any]
    container_id: int
    artifacts_found: int
    attachments_uploaded: int
    saved: ArtifactSaveResult


class ParserEmailProcessor(EmailProcessor):
    def _get_container_name(self, parsed_mail: dict[str, Any], email_id: str) -> str:
        fallback = f"Email ID: {email_id}"
        subject = parsed_mail.get(PROC_EMAIL_JSON_SUBJECT)
        return (
            _strip_format_controls(_decode_header_value(subject, fallback))
            if subject
            else fallback
        )

    def _parse_email_headers(
        self,
        parsed_mail: dict[str, Any],
        part: Message,
        charset: str | None = None,
        add_email_id: str | None = None,
    ) -> int:
        charset = charset or part.get_content_charset() or "utf-8"
        headers = CaseInsensitiveDict()
        received = []
        for name, value in part.items():
            header_value = _get_string(value, charset)
            headers[name] = header_value
            if name.lower() == "received":
                received.append(header_value)
        if received:
            headers["Received"] = received
        if subject := headers.get("Subject"):
            headers["decodedSubject"] = _decode_header_value(subject, subject)

        cef = {
            field: value
            for header, field in (("From", "fromEmail"), ("To", "toEmail"))
            if (value := headers.get(header))
        }
        if not cef and not headers.get("Message-ID"):
            return 0

        cef["emailHeaders"] = dict(headers)
        cef_types = {"fromEmail": ["email"], "toEmail": ["email"]}
        if add_email_id:
            cef["emailId"] = add_email_id
            if self._email_id_contains:
                cef_types["emailId"] = self._email_id_contains
        artifacts = parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS]
        artifacts.append({"name": "Email Artifact", "cef": cef, "cef_types": cef_types})
        return len(artifacts)

    @staticmethod
    def _add_body_to_header(
        parsed_mail: dict[str, Any],
        file_path: str,
        charset: str | None,
        content_type: str,
    ) -> None:
        artifacts = parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS]
        if not artifacts:
            return
        text = _read_body(file_path)
        if text is None:
            return
        body = _get_string(text.replace("\x00", ""), charset)
        cef = artifacts[-1]["cef"]
        if "text/plain" in content_type:
            cef["bodyText"] = body
        elif "text/html" in content_type:
            cef["bodyHtml"] = body
        else:
            cef.setdefault("bodyOther", {})[content_type] = body

    def _handle_body(
        self,
        body: dict[str, Any],
        parsed_mail: dict[str, Any],
        index: int,
        email_id: str,
    ) -> int:
        # The SDK stages the single-part message directly, without _handle_part.
        if Path(body["file_path"]).name == "part_1.text":
            self._add_body_to_header(
                parsed_mail, body["file_path"], body["charset"], "text/plain"
            )
        file_data = _read_body(body["file_path"])
        if not file_data:
            return phantom.APP_ERROR

        self._parse_email_headers_as_inline(
            file_data, parsed_mail, body.get("charset"), email_id
        )
        domains = parsed_mail[PROC_EMAIL_JSON_DOMAINS]
        if self._config["extract_domains"]:
            for pattern in EMAIL_ADDRESS_PATTERNS:
                for address in pattern.findall(file_data):
                    domain = address.rsplit("@", 1)[-1]
                    if not is_ip(domain):
                        domains.add(domain)

        self._extract_urls_domains(
            file_data, parsed_mail[PROC_EMAIL_JSON_URLS], domains
        )
        if self._config["extract_ips"]:
            self._get_ips(file_data, parsed_mail[PROC_EMAIL_JSON_IPS])
        if self._config["extract_hashes"]:
            parsed_mail[PROC_EMAIL_JSON_HASHES].update(
                re.findall(HASH_REGEX, file_data)
            )
        return phantom.APP_SUCCESS

    def _handle_mail_object(
        self,
        mail: Message,
        email_id: str,
        rfc822_email: str,
        tmp_dir: str,
        start_time_epoch: float,
    ) -> int:
        status = super()._handle_mail_object(
            mail, email_id, rfc822_email, tmp_dir, start_time_epoch
        )
        if not mail.is_multipart() and not self._parsed_mail[PROC_EMAIL_JSON_BODIES]:
            headers = self._parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS]
            if headers:
                # The SDK skips staging an empty body. Legacy includes it in the CEF.
                headers[-1]["cef"]["bodyText"] = ""
        return status

    def _handle_part(
        self,
        part: Message,
        part_index: int,
        tmp_dir: str,
        extract_attach: bool,
        parsed_mail: dict[str, Any],
    ) -> int:
        file_name = part.get_filename()
        content_type = part.get("Content-Type")
        content_disposition = part.get("Content-Disposition")
        content_id = part.get("Content-ID")
        if file_name is None:
            extension = (
                mimetypes.guess_extension(part.get_content_type())
                if content_type
                else f".{part_index}"
            )
            file_name = f"{content_id or f'part_{part_index}'}{extension}"
        else:
            file_name = _decode_header_value(file_name, file_name)
        file_name = _sanitize_filename(file_name) or f"part_{part_index}"
        prefix = f"{part_index}_"
        staged_name = file_name.translate(str.maketrans("", "", "<> "))
        if len((prefix + staged_name).encode()) > 255:
            suffix = Path(staged_name).suffix
            staged_name = f"part{suffix}" if len(suffix.encode()) <= 32 else "part"
        file_path = str(Path(tmp_dir) / (prefix + staged_name))

        files = parsed_mail[PROC_EMAIL_JSON_FILES]
        is_inline_image = (
            content_disposition is None
            and content_type
            and any(
                mime_type in content_type for mime_type in ("image/jpeg", "image/png")
            )
        )
        if is_inline_image and extract_attach:
            self._stage_attachment(part, file_name, file_path, files)
            if files and files[-1]["file_path"] == file_path:
                parsed_mail[PROC_EMAIL_JSON_BODIES].append(
                    {"file_path": file_path, "charset": part.get_content_charset()}
                )
            return phantom.APP_SUCCESS

        bodies = parsed_mail[PROC_EMAIL_JSON_BODIES]
        body_count = len(bodies)
        status, process_further = self._handle_if_body(
            content_disposition, content_id, content_type, part, bodies, file_path
        )
        if len(bodies) > body_count and content_type:
            self._add_body_to_header(
                parsed_mail, file_path, part.get_content_charset(), content_type
            )
        if (
            process_further
            and extract_attach
            and PROC_EMAIL_CONTENT_TYPE_MESSAGE not in (content_type or "")
        ):
            self._stage_attachment(part, file_name, file_path, files)
        return status

    @staticmethod
    def _stage_attachment(
        part: Message, file_name: str, file_path: str, files: list[dict[str, Any]]
    ) -> None:
        if len(files) >= MAX_EMAIL_ATTACHMENTS:
            logger.debug(
                "Skipping attachment because the email attachment limit was reached"
            )
            return
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes) or not payload:
            return
        if len(payload) >= MAX_VAULT_FILE_BYTES:
            logger.debug(
                "Skipping attachment because vault uploads must be under 30 MiB"
            )
            return
        Path(file_path).write_bytes(payload)
        files.append({"file_name": file_name, "file_path": file_path})

    def _extract_urls_domains(
        self, file_data: str, urls: set[str], domains: set[str]
    ) -> None:
        # SDK 6.1.2 calls a missing phantom.get_host_from_url shim here.
        soup = BeautifulSoup(file_data, "html.parser")
        uris = []
        mailtos = []
        for attribute in ("href", "src", "action"):
            for tag in soup.find_all(True, attrs={attribute: True}):
                uri = tag[attribute]
                if not isinstance(uri, str):
                    continue
                uris.append(clean_url(tag.get_text()))
                if attribute == "href" and uri.startswith("mailto:"):
                    mailtos.append(uri)
                else:
                    uris.append(uri)
        for meta in soup.find_all("meta", attrs={"http-equiv": True, "content": True}):
            directive, content = meta["http-equiv"], meta["content"]
            if (
                isinstance(directive, str)
                and directive.lower() == "refresh"
                and isinstance(content, str)
            ):
                uris.extend(_find_email_urls(content))
        uris.extend(_find_email_urls(unescape(file_data)))

        for candidate in uris:
            try:
                uri = _normalize_email_url(candidate)
                if not is_http_url(uri):
                    continue
                domain = urlsplit(uri).hostname
            except ValueError:
                continue
            if self._config["extract_urls"]:
                urls.add(uri)
            if self._config["extract_domains"] and domain and not is_ip(domain):
                domains.add(domain)
        if self._config["extract_domains"]:
            for uri in mailtos:
                domain = uri.partition("@")[2].partition("?")[0]
                if domain and not is_ip(domain):
                    domains.add(domain)

    def attachment_artifact(
        self, attachment: dict[str, Any], container_id: int
    ) -> dict[str, Any]:
        file_path = attachment["file_path"]
        file_name = attachment.get("file_name") or Path(file_path).name
        contains = get_file_contains(file_path) or FILE_EXTENSIONS.get(
            Path(file_path).suffix
        )
        vault_id = self.context.soar.vault.add_attachment(
            container_id=container_id,
            file_location=file_path,
            file_name=file_name,
            metadata={"action": self.context.action_name or "extract ioc"},
        )
        if not vault_id:
            raise ValueError("Attachment creation did not return a vault ID")
        cef = {
            "fileName": file_name,
            "vaultId": vault_id,
            "cs6": vault_id,
            "cs6Label": "Vault ID",
        }
        try:
            vault_items = self.context.soar.vault.get_attachment(vault_id=vault_id)
        except Exception as error:
            logger.debug(f"Could not retrieve attachment hashes: {error}")
            vault_items = []
        if vault_items:
            metadata = vault_items[0].metadata
            for name, key in (
                ("fileHashSha256", "sha256"),
                ("fileHashSha1", "sha1"),
                ("fileHashMd5", "md5"),
            ):
                if metadata.get(key):
                    cef[name] = metadata[key]
        artifact = {"name": "Vault Artifact", "cef": cef}
        if contains:
            artifact["cef_types"] = {"vaultId": contains, "cs6": contains}
        return artifact


def process_email(
    soar: SOARClient,
    params: "ExtractIocParams",
    file_path: str,
    app_id: str,
    tags: list[str],
) -> ProcessedEmail:
    vault_id = params.vault_id
    if not vault_id:
        raise InvalidInput("A vault ID is required to process email")
    email_text = UnicodeDammit(Path(file_path).read_bytes()).unicode_markup
    if not email_text:
        raise InvalidInput("Could not read email file contents from the vault")
    message = email.message_from_string(email_text)
    message_headers = message.items()
    if not message_headers:
        raise InvalidInput(
            "Could not extract header info from email object data. Does not seem to be valid email"
        )
    headers: dict[str, Any] = {}
    normalized: dict[str, str] = {}
    for key, value in message_headers:
        name = normalized.setdefault(key.lower(), key)
        if name not in headers:
            headers[name] = value
        elif isinstance(headers[name], list):
            headers[name].append(value)
        else:
            headers[name] = [headers[name], value]

    context = ProcessEmailContext(
        soar=soar,
        vault=PhantomVault(soar),
        app_id=app_id,
        folder_name="parser",
        is_hex=False,
        action_name="extract ioc",
    )
    processor = ParserEmailProcessor(
        context,
        {
            "extract_attachments": True,
            "extract_domains": params.parse_domains,
            "extract_hashes": True,
            "extract_ips": True,
            "extract_urls": True,
        },
    )
    try:
        processor._set_email_id_contains(vault_id)
        status, error, results = processor._int_process_email(
            email_text, vault_id, time.time()
        )
        if not status or not results:
            raise InvalidInput(error or "Failed to process email")
        result = results[0]
        container_id = params.container_id
        if container_id is None:
            container = result["container"]
            # Parser historically deduplicates email containers by vault ID alone.
            container.update(
                {
                    "source_data_identifier": vault_id,
                    "label": params.label,
                    "severity": params.severity.lower(),
                    "run_automation": False,
                }
            )
            container_id = _create_email_container(soar, container)

        files = result.get("files", [])
        artifacts = result.get("artifacts", [])
        artifacts_found = len(files) + len(artifacts)
        if params.max_artifacts is not None:
            files = files[: params.max_artifacts]
            artifacts = artifacts[: params.max_artifacts - len(files)]
        upload_errors = []
        artifacts_to_save = []
        for attachment in files:
            try:
                artifacts_to_save.append(
                    processor.attachment_artifact(attachment, container_id)
                )
            except (ActionFailure, HTTPError, OSError, ValueError) as error:
                upload_errors.append(f"Attachment {attachment['file_name']!r}: {error}")
        attachments_uploaded = len(artifacts_to_save)
        artifacts_to_save.extend(artifacts)
        make_digest = hashlib.sha256 if _is_fips_enabled() else hashlib.md5  # nosemgrep
        identifiers = set()
        for artifact in artifacts_to_save:
            # Hash exactly the fields that legacy Parser used for deduplication.
            identity = {
                "name": artifact["name"],
                "cef": artifact["cef"],
                "container_id": container_id,
                "tags": tags,
            }
            if "cef_types" in artifact:
                identity["cef_types"] = artifact["cef_types"]
            serialized = json.dumps(identity, sort_keys=True).encode()
            identifier = make_digest(serialized, usedforsecurity=False).hexdigest()
            identifiers.add(identifier)
            artifact.update(
                {
                    "source_data_identifier": identifier,
                    "container_id": container_id,
                    "tags": tags,
                    "severity": params.severity.lower(),
                    "run_automation": params.run_automation,
                }
            )
        try:
            existing_ids = _existing_email_artifact_ids(soar, container_id, identifiers)
        except (ActionFailure, HTTPError, KeyError, TypeError, ValueError) as error:
            saved = ArtifactSaveResult(
                errors=[f"Could not check existing email artifacts: {error}"]
            )
        else:
            new_artifacts = [
                artifact
                for artifact in artifacts_to_save
                if artifact["source_data_identifier"] not in existing_ids
            ]
            saved = save_artifacts(soar, new_artifacts, container_id)
            saved.existing += len(artifacts_to_save) - len(new_artifacts)
        saved.errors[:0] = upload_errors
        return ProcessedEmail(
            headers, container_id, artifacts_found, attachments_uploaded, saved
        )
    finally:
        processor._del_tmp_dirs()
