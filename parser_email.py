# File: parser_email.py
#
# Copyright (c) 2017-2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under
# the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
# either express or implied. See the License for the specific language governing permissions
# and limitations under the License.
import email
import hashlib
import json
import mimetypes
import operator
import os
import re
import shutil
import socket
import tempfile
import unicodedata
from collections import OrderedDict
from email.header import decode_header, make_header
from html import unescape
from typing import TYPE_CHECKING, Any, TypedDict, cast
from urllib.parse import unquote, urlparse

import magic
import phantom.app as phantom
import phantom.rules as ph_rules
import phantom.utils as ph_utils
from bs4 import BeautifulSoup
from bs4.dammit import UnicodeDammit
from django.core.validators import URLValidator
from phantom.vault import Vault
from requests.structures import CaseInsensitiveDict


if TYPE_CHECKING:
    from email.message import Message

    from phantom.app import BaseConnector

    _base_connector: "BaseConnector" = BaseConnector()
else:
    _base_connector = None


class ParserState:
    """Encapsulates the parser state to avoid global variables."""

    def __init__(self):
        self.base_connector = None
        self.config = {}
        self.container = {}
        self.artifacts = []
        self.attachments = []
        self.tmp_dirs = []
        self.email_id_contains = []
        self.attachment_count = 0


# Global state instance
_parser_state = ParserState()

_container_common = {
    "run_automation": False
}  # Don't run any playbooks, when this container is added


class ParsedMail(TypedDict):
    ips: set[str]
    hashes: set[str]
    urls: set[str]
    domains: set[str]
    email_headers: list[dict[str, Any]]
    files: list[dict[str, Any]]
    bodies: list[dict[str, Any]]
    subject: str
    to: str
    date: str
    message_id: str
    start_time: int
    # from: str


FILE_EXTENSIONS = {
    ".vmsn": ["os memory dump", "vm snapshot file"],
    ".vmss": ["os memory dump", "vm suspend file"],
    ".js": ["javascript"],
    ".doc": ["doc"],
    ".docx": ["doc"],
    ".xls": ["xls"],
    ".xlsx": ["xls"],
}

MAGIC_FORMATS = [
    (re.compile("^PE.* Windows"), ["pe file", "hash"]),
    (re.compile("^MS-DOS executable"), ["pe file", "hash"]),
    (re.compile("^PDF "), ["pdf"]),
    (re.compile("^MDMP crash"), ["process dump"]),
    (re.compile("^Macromedia Flash"), ["flash"]),
]

PARSER_DEFAULT_ARTIFACT_COUNT = 100
PARSER_DEFAULT_CONTAINER_COUNT = 100
PARSER_MAX_VAULT_FILE_BYTES = 30 * 1024 * 1024
HASH_FIXED_PHANTOM_VERSION = "2.0.201"

OFFICE365_APP_ID = "a73f6d32-c9d5-4fec-b024-43876700daa6"
EXCHANGE_ONPREM_APP_ID = "badc5252-4a82-4a6d-bc53-d1e503857124"
IMAP_APP_ID = "9f2e9f72-b0e5-45d6-92a7-09ef820476c1"

PROC_EMAIL_JSON_FILES = "files"
PROC_EMAIL_JSON_BODIES = "bodies"
PROC_EMAIL_JSON_DATE = "date"
PROC_EMAIL_JSON_FROM = "from"
PROC_EMAIL_JSON_SUBJECT = "subject"
PROC_EMAIL_JSON_TO = "to"
PROC_EMAIL_JSON_START_TIME = "start_time"
PROC_EMAIL_JSON_EXTRACT_ATTACHMENTS = "extract_attachments"
PROC_EMAIL_JSON_EXTRACT_URLS = "extract_urls"
PROC_EMAIL_JSON_EXTRACT_IPS = "extract_ips"
PROC_EMAIL_JSON_EXTRACT_DOMAINS = "extract_domains"
PROC_EMAIL_JSON_EXTRACT_HASHES = "extract_hashes"
PROC_EMAIL_JSON_RUN_AUTOMATION = "run_automation"
PROC_EMAIL_JSON_IPS = "ips"
PROC_EMAIL_JSON_HASHES = "hashes"
PROC_EMAIL_JSON_URLS = "urls"
PROC_EMAIL_JSON_DOMAINS = "domains"
PROC_EMAIL_JSON_MSG_ID = "message_id"
PROC_EMAIL_JSON_EMAIL_HEADERS = "email_headers"
PROC_EMAIL_CONTENT_TYPE_MESSAGE = "message/rfc822"

# WHATWG URL code points include non-ASCII scalar values. Keep the existing
# ASCII/percent behavior and admit Unicode without also admitting C0 controls.
URI_REGEX = (
    r"h(?:tt|xx)p[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+#]|[!*\(\),]|"
    r"(?:%[0-9a-fA-F][0-9a-fA-F])|[~`|{}]|[\u00A0-\uD7FF\uE000-\U0010FFFD])+"
)
# Fixed bounds prevent attacker-controlled text from driving unbounded regex
# backtracking. They cover SMTP's 64-octet local part and 255-octet domain.
EMAIL_REGEX = r"\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,255}\.[A-Z]{2,63}\b"
EMAIL_REGEX2 = r'"[^"\r\n]{0,64}"@[A-Z0-9.-]{1,255}\.[A-Z]{2,63}\b'
HASH_REGEX = r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b"
IP_REGEX = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
IPV6_REGEX = r"\s*((([0-9A-Fa-f]{1,4}:){7}([0-9A-Fa-f]{1,4}|:))|"
IPV6_REGEX += r"(([0-9A-Fa-f]{1,4}:){6}(:[0-9A-Fa-f]{1,4}|((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV6_REGEX += r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))"
IPV6_REGEX += r"|(([0-9A-Fa-f]{1,4}:){5}(((:[0-9A-Fa-f]{1,4}){1,2})"
IPV6_REGEX += r"|:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|"
IPV6_REGEX += r"(([0-9A-Fa-f]{1,4}:){4}(((:[0-9A-Fa-f]{1,4}){1,3})"
IPV6_REGEX += r"|((:[0-9A-Fa-f]{1,4})?:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
IPV6_REGEX += r"(([0-9A-Fa-f]{1,4}:){3}(((:[0-9A-Fa-f]{1,4}){1,4})"
IPV6_REGEX += r"|((:[0-9A-Fa-f]{1,4}){0,2}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV6_REGEX += r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
IPV6_REGEX += r"(([0-9A-Fa-f]{1,4}:){2}(((:[0-9A-Fa-f]{1,4}){1,5})"
IPV6_REGEX += r"|((:[0-9A-Fa-f]{1,4}){0,3}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV6_REGEX += r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
IPV6_REGEX += r"(([0-9A-Fa-f]{1,4}:){1}(((:[0-9A-Fa-f]{1,4}){1,6})"
IPV6_REGEX += r"|((:[0-9A-Fa-f]{1,4}){0,4}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
IPV6_REGEX += r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
IPV6_REGEX += (
    r"(:(((:[0-9A-Fa-f]{1,4}){1,7})|((:[0-9A-Fa-f]{1,4}){0,5}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
)
IPV6_REGEX += r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:)))(%.+)?\s*"

DEFAULT_SINGLE_PART_EML_FILE_NAME = "part_1.text"


def _get_string(input_str: str, charset: str | None) -> str:
    try:
        if input_str and charset:
            input_str = UnicodeDammit(input_str).unicode_markup.encode(charset).decode(charset)
    except Exception:
        try:
            input_str = str(make_header(decode_header(input_str)))
        except Exception:
            input_str = _decode_uni_string(input_str, input_str)
        _parser_state.base_connector.error_print(
            f"Error occurred while converting to string with specific encoding {input_str}"
        )

    return input_str


def _get_error_message_from_exception(e: Exception) -> tuple[str, str]:
    """This method is used to get appropriate error message from the exception.
    :param e: Exception object
    :return: error message
    """
    error_code = "Error code unavailable"
    error_msg = (
        "Error message unavailable. Please check the asset configuration and|or action parameters."
    )

    try:
        if e.args:
            if len(e.args) > 1:
                error_code = e.args[0]
                error_msg = e.args[1]
            elif len(e.args) == 1:
                error_msg = e.args[0]
    except Exception:
        pass

    return error_code, error_msg


def _is_ip(input_ip: str) -> bool:
    if ph_utils.is_ip(input_ip):
        return True

    if is_ipv6(input_ip):
        return True

    return False


def _refang_url(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme

    # Replace hxxp/hxxps with http/https
    if scheme == "hxxp":
        parsed = parsed._replace(scheme="http")
    elif scheme == "hxxps":
        parsed = parsed._replace(scheme="https")

    refang_url = parsed.geturl()
    return refang_url


def _clean_url(url: str) -> str:
    url = url.strip(">),.]\r\n")

    # Check before splicing, find returns -1 if not found
    # _and_ you will end up splicing on -1 (incorrectly)
    if "<" in url:
        url = url[: url.find("<")]

    if ">" in url:
        url = url[: url.find(">")]

    url = _refang_url(url)
    return url


def _normalize_browser_url(url: str) -> str:
    """Apply the WHATWG parser's input whitespace normalization."""
    url = re.sub(r"[\t\r\n]", "", url)
    return re.sub(r"^[\x00-\x20]+|[\x00-\x20]+$", "", url)


def _parse_whatwg_ipv4(host: str) -> str | None:
    parts = host.split(".")
    if parts and not parts[-1]:
        parts.pop()
    if not parts or len(parts) > 4:
        return None

    numbers = []
    for part in parts:
        try:
            if part.casefold().startswith("0x"):
                number = int(part[2:] or "0", 16)
            elif len(part) > 1 and part.startswith("0"):
                number = int(part[1:] or "0", 8)
            else:
                number = int(part, 10)
        except ValueError:
            return None
        if number < 0:
            return None
        numbers.append(number)

    if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        return None
    address = numbers.pop()
    for index, number in enumerate(numbers):
        address += number * 256 ** (3 - index)
    return ".".join(str((address >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def _normalize_url_host(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        if not host:
            return url
        decoded_host = unquote(host)
        if any(
            ord(character) <= 0x20 or character == "\x7f" or character in "#/:<>?@[\\]^|"
            for character in decoded_host
        ):
            return url
        normalized_host = _parse_whatwg_ipv4(decoded_host) or decoded_host
        if normalized_host == host:
            return url
        userinfo, separator, _ = parsed.netloc.rpartition("@")
        port = f":{parsed.port}" if parsed.port is not None else ""
        netloc = f"{userinfo}{separator}{normalized_host}{port}"
        return parsed._replace(netloc=netloc).geturl()
    except Exception:
        return url


def is_ipv6(input_ip: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6, input_ip)
    except Exception:  # not a valid v6 address
        return False

    return True


uri_regexc = re.compile(URI_REGEX)
email_regexc = re.compile(EMAIL_REGEX, re.IGNORECASE)
email_regexc2 = re.compile(EMAIL_REGEX2, re.IGNORECASE)
hash_regexc = re.compile(HASH_REGEX)
ip_regexc = re.compile(IP_REGEX)
ipv6_regexc = re.compile(IPV6_REGEX)
encoded_word_regexc = re.compile(
    r"=\?(?=[!-~]{1,71}\?=)[^? \x00-\x1f\x7f]+\?[BQ]\?[\x21-\x3e\x40-\x7e]+\?=",
    re.IGNORECASE,
)


def _get_file_contains(file_path: str) -> list[str]:
    contains = []
    ext = os.path.splitext(file_path)[1]
    contains.extend(FILE_EXTENSIONS.get(ext, []))
    magic_str = magic.from_file(file_path)
    for regex, cur_contains in MAGIC_FORMATS:
        if regex.match(magic_str):
            contains.extend(cur_contains)

    return contains


def _debug_print(*args: Any) -> None:
    if _parser_state.base_connector and hasattr(_parser_state.base_connector, "debug_print"):
        _parser_state.base_connector.debug_print(*args)


def _error_print(*args: Any) -> None:
    if _parser_state.base_connector and hasattr(_parser_state.base_connector, "error_print"):
        _parser_state.base_connector.error_print(*args)


def _dump_error_log(error: Exception, message: str = "Exception occurred.") -> None:
    if _parser_state.base_connector and hasattr(_parser_state.base_connector, "error_print"):
        _parser_state.base_connector.error_print(message, dump_object=error)


def _extract_urls_domains(file_data: str, urls: set[str], domains: set[str]) -> None:
    if (not _parser_state.config[PROC_EMAIL_JSON_EXTRACT_DOMAINS]) and (
        not _parser_state.config[PROC_EMAIL_JSON_EXTRACT_URLS]
    ):
        return

    # try to load the email
    try:
        soup = BeautifulSoup(file_data, "html.parser")
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        _error_print("Handled exception", error_text)
        return

    uris = []
    # get all tags that have hrefs and srcs
    links = soup.find_all(href=True)
    srcs = soup.find_all(src=True)

    if links or srcs:
        uri_text = []
        if links:
            for x in links:
                # work on the text part of the link, they might be http links different from the href
                # and were either missed by the uri_regexc while parsing text or there was no text counterpart
                # in the email
                uri_text.append(_clean_url(x.get_text()))
                # it's html, so get all the urls
                if not x["href"].startswith("mailto:"):
                    uris.append(x["href"])

        if srcs:
            for x in srcs:
                uri_text.append(_clean_url(x.get_text()))
                # it's html, so get all the urls
                uris.append(x["src"])

        if uri_text:
            uri_text = [x for x in uri_text if x.startswith("http")]
            if uri_text:
                uris.extend(uri_text)
    # Scan body text even when href/src attributes exist. Messages commonly
    # contain browser-copyable links only in prose alongside unrelated tags.
    text_uris = re.findall(uri_regexc, unescape(file_data))
    uris.extend(_clean_url(uri) for uri in text_uris)

    validate_url = URLValidator(schemes=["http", "https"])
    validated_urls = list()
    for url in uris:
        url = _normalize_browser_url(url)
        url = _normalize_url_host(url)
        try:
            validate_url(url)
            validated_urls.append(url)
        except Exception:
            pass

    if _parser_state.config[PROC_EMAIL_JSON_EXTRACT_URLS]:
        # add the uris to the urls
        urls |= set(validated_urls)

    if _parser_state.config[PROC_EMAIL_JSON_EXTRACT_DOMAINS]:
        for uri in validated_urls:
            domain = phantom.get_host_from_url(uri)
            if domain and not _is_ip(domain):
                domains.add(domain)
        # work on any mailto urls if present
        if links:
            mailtos = [x["href"] for x in links if x["href"].startswith("mailto:")]
            for curr_email in mailtos:
                domain = curr_email[curr_email.find("@") + 1 :]
                if domain and not _is_ip(domain):
                    domains.add(domain)

    return


def _get_ips(file_data: str, ips: set[str]) -> None:
    # First extract what looks like an IP from the file, this is a faster operation
    ips_in_mail = re.findall(ip_regexc, file_data)
    ip6_in_mail = re.findall(ipv6_regexc, file_data)

    if ip6_in_mail:
        for ip6_tuple in ip6_in_mail:
            ip6s = [x for x in ip6_tuple if x]
            ips_in_mail.extend(ip6s)

    # Now validate them
    if ips_in_mail:
        ips_in_mail = set(ips_in_mail)
        # match it with a slower and difficult regex.
        # TODO: Fix this with a one step approach.
        ips_in_mail = [x for x in ips_in_mail if _is_ip(x)]
        if ips_in_mail:
            ips |= set(ips_in_mail)


def _handle_body(body: dict[str, str], parsed_mail: ParsedMail, email_id: str) -> bool:
    local_file_path = body["file_path"]
    charset = body.get("charset")

    ips = parsed_mail[PROC_EMAIL_JSON_IPS]
    hashes = parsed_mail[PROC_EMAIL_JSON_HASHES]
    urls = parsed_mail[PROC_EMAIL_JSON_URLS]
    domains = parsed_mail[PROC_EMAIL_JSON_DOMAINS]

    file_data = None

    try:
        with open(local_file_path) as f:
            file_data = f.read()
    except Exception:
        with open(local_file_path, "rb") as f:
            file_data = f.read()
        _error_print("Reading file data using binary mode")

    if (file_data is None) or (len(file_data) == 0):
        return phantom.APP_ERROR

    file_data = UnicodeDammit(file_data).unicode_markup.encode("utf-8").decode("utf-8")

    _parse_email_headers_as_inline(file_data, parsed_mail, charset, email_id)

    if _parser_state.config[PROC_EMAIL_JSON_EXTRACT_DOMAINS]:
        emails = []
        emails.extend(re.findall(email_regexc, file_data))
        emails.extend(re.findall(email_regexc2, file_data))

        for curr_email in emails:
            domain = curr_email[curr_email.rfind("@") + 1 :]
            if domain and not ph_utils.is_ip(domain):
                domains.add(domain)

    _extract_urls_domains(file_data, urls, domains)

    if _parser_state.config[PROC_EMAIL_JSON_EXTRACT_IPS]:
        _get_ips(file_data, ips)

    if _parser_state.config[PROC_EMAIL_JSON_EXTRACT_HASHES]:
        hashs_in_mail = re.findall(hash_regexc, file_data)
        if hashs_in_mail:
            hashes |= set(hashs_in_mail)

    return phantom.APP_SUCCESS


def _add_artifacts(
    cef_key: str,
    input_set: set[str],
    artifact_name: str,
    start_index: int,
    artifacts: list[dict[str, Any]],
) -> int:
    added_artifacts = 0
    for entry in input_set:
        # ignore empty entries
        if not entry:
            continue

        artifact = {}
        artifact["source_data_identifier"] = start_index + added_artifacts
        artifact["cef"] = {cef_key: entry}
        artifact["name"] = artifact_name
        _debug_print("Artifact:", artifact)
        artifacts.append(artifact)
        added_artifacts += 1

    return added_artifacts


def _parse_email_headers_as_inline(
    file_data: str,
    parsed_mail: ParsedMail,
    charset: str | None,
    email_id: str,
) -> bool:
    # remove the 'Forwarded Message' from the email text and parse it
    p = re.compile(r"(?<=\r\n).*Forwarded Message.*\r\n", re.IGNORECASE)
    email_text = p.sub("", file_data.strip())

    mail = email.message_from_string(email_text)

    # Get the array
    # email_headers = parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS]

    _parse_email_headers(parsed_mail, mail, charset, add_email_id=email_id)

    # email_headers.append(mail.items())

    return phantom.APP_SUCCESS


def _add_email_header_artifacts(
    email_header_artifacts: list[dict[str, Any]],
    start_index: int,
    artifacts: list[dict[str, Any]],
) -> int:
    added_artifacts = 0
    for artifact in email_header_artifacts:
        artifact["source_data_identifier"] = start_index + added_artifacts
        artifacts.append(artifact)
        added_artifacts += 1

    return added_artifacts


def _create_artifacts(parsed_mail: ParsedMail) -> bool:
    # get all the artifact data in their own list objects
    ips = parsed_mail[PROC_EMAIL_JSON_IPS]
    hashes = parsed_mail[PROC_EMAIL_JSON_HASHES]
    urls = parsed_mail[PROC_EMAIL_JSON_URLS]
    domains = parsed_mail[PROC_EMAIL_JSON_DOMAINS]
    email_headers = parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS]

    # set the default artifact dict

    artifact_id = 0

    # add artifacts
    added_artifacts = _add_artifacts(
        "sourceAddress", ips, "IP Artifact", artifact_id, _parser_state.artifacts
    )
    artifact_id += added_artifacts

    added_artifacts = _add_artifacts(
        "fileHash", hashes, "Hash Artifact", artifact_id, _parser_state.artifacts
    )
    artifact_id += added_artifacts

    added_artifacts = _add_artifacts(
        "requestURL", urls, "URL Artifact", artifact_id, _parser_state.artifacts
    )
    artifact_id += added_artifacts

    # domains = [x.decode('idna') for x in domains]

    added_artifacts = _add_artifacts(
        "destinationDnsDomain", domains, "Domain Artifact", artifact_id, _parser_state.artifacts
    )
    artifact_id += added_artifacts

    added_artifacts = _add_email_header_artifacts(
        email_headers, artifact_id, _parser_state.artifacts
    )
    artifact_id += added_artifacts

    return phantom.APP_SUCCESS


def _decode_uni_string(input_str: str, def_name: str) -> str:
    # try to find all the decoded strings, we could have multiple decoded strings
    # or a single decoded string between two normal strings separated by \r\n
    # YEAH...it could get that messy
    encoded_strings = encoded_word_regexc.findall(input_str)

    # return input_str as is, no need to do any conversion
    if not encoded_strings:
        return input_str

    # get the decoded strings
    try:
        decoded_strings = [decode_header(x)[0] for x in encoded_strings]
        decoded_strings = [{"value": x[0], "encoding": x[1]} for x in decoded_strings]
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        _error_print(
            f"Decoding: {encoded_strings}. Error code: {error_code}. Error message: {error_message}"
        )
        return def_name

    # convert to dict for safe access, if it's an empty list, the dict will be empty
    decoded_strings = dict(enumerate(decoded_strings))

    new_str = ""
    new_str_create_count = 0
    for i, encoded_string in enumerate(encoded_strings):
        decoded_string = decoded_strings.get(i)

        if not decoded_string:
            # nothing to replace with
            continue

        value = decoded_string.get("value")
        encoding = decoded_string.get("encoding")

        if not encoding or not value:
            # nothing to replace with
            continue

        try:
            if encoding != "utf-8":
                value = str(value, encoding)
        except Exception:
            pass

        try:
            # commenting the existing approach due to a new approach being deployed below
            # substitute the encoded string with the decoded one
            # input_str = input_str.replace(encoded_string, value)
            # make new string insted of replacing in the input string because issue find in PAPP-9531
            if value:
                new_str += UnicodeDammit(value).unicode_markup
                new_str_create_count += 1
        except Exception:
            pass
    # replace input string with new string because issue find in PAPP-9531
    if new_str and new_str_create_count == len(encoded_strings):
        _debug_print(
            "Creating a new string entirely from the encoded_strings and assiging into input_str"
        )
        input_str = new_str

    return input_str


def _strip_format_controls(value: str) -> str:
    return "".join(ch for ch in value if unicodedata.category(ch) != "Cf")


def _sanitize_filename(file_name: str) -> str:
    sanitized_name = "".join(
        ch for ch in _strip_format_controls(file_name) if unicodedata.category(ch) != "Cc"
    )
    sanitized_name = sanitized_name.replace("/", "_").replace("\\", "_")
    return sanitized_name.encode("utf-8")[:255].decode("utf-8", "ignore")


def _get_container_name(parsed_mail: ParsedMail, email_id: str) -> str:
    # Create the default name
    def_cont_name = f"Email ID: {email_id}"

    # get the subject from the parsed mail
    subject = parsed_mail.get(PROC_EMAIL_JSON_SUBJECT)

    # if no subject then return the default
    if not subject:
        return def_cont_name
    try:
        subject = str(make_header(decode_header(subject)))
    except Exception:
        subject = _decode_uni_string(subject, def_cont_name)

    return _strip_format_controls(subject)


def _handle_if_body(
    content_disp: str | None,
    content_type: str | None,
    part: "Message",
    bodies: list[dict[str, Any]],
    file_path: str,
    parsed_mail: ParsedMail,
    file_name: str,
) -> tuple[bool, bool]:
    process_as_body = False

    # if content disposition is None then assume that it is
    if content_disp is None:
        process_as_body = True
    # if content disposition is inline
    elif content_disp.lower().strip() == "inline" and content_type is not None:
        if ("text/html" in content_type) or ("text/plain" in content_type):
            process_as_body = True

    if not process_as_body:
        return phantom.APP_SUCCESS, True

    part_payload = part.get_payload(decode=True)
    if isinstance(part_payload, list):
        part_payload = b"".join(part_payload)
    part_payload = cast(bytes, part_payload)

    if not part_payload:
        return phantom.APP_SUCCESS, False

    charset = part.get_content_charset()

    with open(file_path, "wb") as f:
        f.write(part_payload)

    bodies.append({"file_path": file_path, "charset": charset, "content-type": content_type})

    _add_body_in_email_headers(parsed_mail, file_path, charset, content_type, file_name)
    return phantom.APP_SUCCESS, False


def _handle_part(
    part: "Message",
    part_index: int,
    tmp_dir: str,
    extract_attach: bool,
    parsed_mail: ParsedMail,
) -> bool:
    bodies = parsed_mail[PROC_EMAIL_JSON_BODIES]

    # get the file_name
    file_name = part.get_filename()
    content_disp = part.get("Content-Disposition")
    content_type = part.get("Content-Type")
    content_id = part.get("Content-ID")

    if file_name is None:
        # init name and extension to default values
        name = f"part_{part_index}"
        extension = f".{part_index}"

        # Try to create an extension from the content type if possible
        if content_type is not None:
            extension = mimetypes.guess_extension(re.sub(";.*", "", content_type))

        # Try to create a name from the content id if possible
        if content_id is not None:
            name = content_id

        file_name = f"{name}{extension}"
    else:
        try:
            file_name = str(make_header(decode_header(file_name)))
        except Exception:
            file_name = _decode_uni_string(file_name, file_name)

    file_name = _sanitize_filename(file_name)

    # Remove any chars that we don't want in the name
    file_path = "{}/{}_{}".format(
        tmp_dir,
        part_index,
        file_name.translate(file_name.maketrans("", "", "<> ")),
    )
    _debug_print(f"file_path: {file_path}")

    # is the part representing the body of the email
    _status, process_further = _handle_if_body(
        content_disp,
        content_type,
        part,
        bodies,
        file_path,
        parsed_mail,
        file_name,
    )

    if not process_further:
        return phantom.APP_SUCCESS

    # is this another email as an attachment
    if (content_type is not None) and (content_type.find(PROC_EMAIL_CONTENT_TYPE_MESSAGE) != -1):
        return phantom.APP_SUCCESS
    # # This is an attachment, first check if it is another email or not
    if extract_attach:
        _handle_attachment(part, file_name, file_path, parsed_mail)
    return phantom.APP_SUCCESS


def _handle_attachment(
    part: "Message", file_name: str, file_path: str, parsed_mail: ParsedMail
) -> bool:
    files = parsed_mail[PROC_EMAIL_JSON_FILES]
    if not _parser_state.config[PROC_EMAIL_JSON_EXTRACT_ATTACHMENTS]:
        return phantom.APP_SUCCESS

    part_base64_encoded = cast(str, part.get_payload())

    email_headers = _get_email_headers_from_part(part)
    attach_meta_info = dict()

    if email_headers:
        attach_meta_info = {"headers": dict(email_headers)}

    for curr_attach in _parser_state.attachments:
        if curr_attach.get("should_ignore", False):
            continue

        try:
            attach_content = curr_attach["content"]
        except Exception:
            continue

        if attach_content.strip().replace("\r\n", "") == part_base64_encoded.strip().replace(
            "\r\n", ""
        ):
            attach_meta_info.update(dict(curr_attach))
            del attach_meta_info["content"]
            curr_attach["should_ignore"] = True

    part_payload = cast(bytes, part.get_payload(decode=True))
    if not part_payload:
        return phantom.APP_SUCCESS
    if len(part_payload) >= PARSER_MAX_VAULT_FILE_BYTES:
        _debug_print(f"Skipping attachment '{file_name}': SOAR vault uploads must be under 30 MB")
        return phantom.APP_SUCCESS
    if _parser_state.attachment_count >= PARSER_DEFAULT_ARTIFACT_COUNT:
        _debug_print(f"Skipping attachment '{file_name}': parsed email attachment limit reached")
        return phantom.APP_SUCCESS
    try:
        with open(file_path, "wb") as f:
            f.write(part_payload)
    except OSError as e:
        _error_code, error_message = _get_error_message_from_exception(e)
        try:
            if "File name too long" in error_message:
                new_file_name = "ph_long_file_name_temp"
                file_path = "{}{}".format(
                    remove_child_info(file_path).rstrip(
                        file_name.replace("<", "").replace(">", "").replace(" ", "")
                    ),
                    new_file_name,
                )
                _debug_print(f"Original filename: {file_name}")
                _parser_state.base_connector.debug_print(f"Modified filename: {new_file_name}")
                with open(file_path, "wb") as long_file:
                    long_file.write(part_payload)
            else:
                _debug_print(
                    f"Error occurred while adding file to Vault. Error Details: {error_message}"
                )
                return phantom.APP_ERROR
        except Exception as e:
            _error_code, error_message = _get_error_message_from_exception(e)
            _error_print(
                f"Error occurred while adding file to Vault. Error Details: {error_message}"
            )
            return phantom.APP_ERROR
    except Exception as e:
        _error_code, error_message = _get_error_message_from_exception(e)
        _error_print(f"Error occurred while adding file to Vault. Error Details: {error_message}")
        return phantom.APP_ERROR

    file_hash = hashlib.sha1(part_payload).hexdigest()  # nosemgrep
    _parser_state.attachment_count += 1
    files.append(
        {
            "file_name": file_name,
            "file_path": file_path,
            "file_hash": file_hash,
            "meta_info": attach_meta_info,
        }
    )
    return phantom.APP_SUCCESS


def remove_child_info(file_path: str) -> str:
    if file_path.endswith("_True"):
        return file_path.rstrip("_True")
    else:
        return file_path.rstrip("_False")


def _get_email_headers_from_part(part: "Message", charset: str | None = None) -> dict[str, str]:
    email_headers = list(part.items())

    # TODO: the next 2 ifs can be condensed to use 'or'
    if charset is None:
        charset = part.get_content_charset()

    if charset is None:
        charset = "utf8"

    if not email_headers:
        return {}

    # Convert the header tuple into a dictionary
    email_headers_dict = CaseInsensitiveDict()
    try:
        [email_headers_dict.update({x[0]: _get_string(x[1], charset)}) for x in email_headers]
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = "Error occurred while converting the header tuple into a dictionary"
        _error_print(f"{error_text}. {error_code}. {error_message}")

    # Handle received seperately
    try:
        received_headers = [
            _get_string(x[1], charset) for x in email_headers if x[0].lower() == "received"
        ]
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = "Error occurred while handling the received header tuple separately"
        _error_print(f"{error_text}. {error_code}. {error_message}")

    if received_headers:
        email_headers_dict["Received"] = received_headers

    # handle the subject string, if required add a new key
    subject = email_headers_dict.get("Subject")

    if subject:
        try:
            email_headers_dict["decodedSubject"] = str(make_header(decode_header(subject)))
        except Exception:
            email_headers_dict["decodedSubject"] = _decode_uni_string(subject, subject)
    return dict(email_headers_dict)


def _parse_email_headers(
    parsed_mail: ParsedMail,
    part: "Message",
    charset: str | None = None,
    add_email_id: str | None = None,
) -> int:
    global _parser_state

    email_header_artifacts = parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS]

    # some .eml files do not create email artifact because case sensitive 'To' and 'From' fields - PAPP-34685
    email_headers = CaseInsensitiveDict(data=_get_email_headers_from_part(part, charset))

    if not email_headers:
        return 0

    # Parse email keys first
    cef_artifact = {}
    cef_types = {}

    if email_headers.get("From"):
        emails = email_headers["From"]
        if emails:
            cef_artifact.update({"fromEmail": emails})

    if email_headers.get("To"):
        emails = email_headers["To"]
        if emails:
            cef_artifact.update({"toEmail": emails})

    message_id = email_headers.get("Message-ID")
    # if the header did not contain any email addresses and message ID then ignore this artifact
    if not cef_artifact and not message_id:
        return 0

    cef_types.update({"fromEmail": ["email"], "toEmail": ["email"]})

    if email_headers:
        cef_artifact["emailHeaders"] = dict(email_headers)

    # Adding the email id as a cef artifact crashes the UI when trying to show the action dialog box
    # so not adding this right now. All the other code to process the emailId is there, but the refraining
    # from adding the emailId
    # add_email_id = False
    if add_email_id:
        cef_artifact["emailId"] = add_email_id
        if _parser_state.email_id_contains:
            cef_types.update({"emailId": _parser_state.email_id_contains})

    artifact = {}
    artifact["name"] = "Email Artifact"
    artifact["cef"] = cef_artifact
    artifact["cef_types"] = cef_types
    email_header_artifacts.append(artifact)

    return len(email_header_artifacts)


def _add_body_in_email_headers(
    parsed_mail: ParsedMail,
    file_path: str,
    charset: str | None,
    content_type: str | None,
    file_name: str,
) -> None:
    if not content_type:
        _debug_print(f"Unable to update email headers with the invalid content_type {content_type}")
        return

    # Add email_bodies to email_headers
    email_headers = parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS]

    try:
        with open(file_path) as f:
            body_content = f.read()
    except Exception:
        with open(file_path, "rb") as f:
            body_content = f.read()
        _error_print("Reading file data using binary mode")
    # Add body to the last added Email artifact
    body_content = (
        UnicodeDammit(body_content)
        .unicode_markup.encode("utf-8")
        .decode("utf-8")
        .replace("\u0000", "")
    )

    _debug_print(f"Processing email part with content_type: {content_type}")

    IMAGE_CONTENT_TYPES = ["image/jpeg", "image/png"]

    if any(t for t in IMAGE_CONTENT_TYPES if t in content_type):
        _debug_print(f"Saving image {file_name} to files")

        try:
            file_hash = hashlib.sha1(body_content.encode()).hexdigest()  # nosemgrep
            files = parsed_mail[PROC_EMAIL_JSON_FILES]
            files.append({"file_name": file_name, "file_path": file_path, "file_hash": file_hash})
        except Exception as e:
            _error_print(
                f"Error occurred while adding file {file_name} to files. Error Details: {e}"
            )
        return

    if "text/plain" in content_type:
        try:
            email_headers[-1]["cef"]["bodyText"] = _get_string(body_content, charset)
        except Exception as e:
            try:
                email_headers[-1]["cef"]["bodyText"] = str(make_header(decode_header(body_content)))
            except Exception:
                email_headers[-1]["cef"]["bodyText"] = _decode_uni_string(
                    body_content, body_content
                )
            error_code, error_message = _get_error_message_from_exception(e)
            error_text = (
                "Error occurred while parsing text/plain body content for creating artifacts"
            )
            _error_print(f"{error_text}. {error_code}. {error_message}")

    elif "text/html" in content_type:
        try:
            email_headers[-1]["cef"]["bodyHtml"] = _get_string(body_content, charset)
        except Exception as e:
            try:
                email_headers[-1]["cef"]["bodyHtml"] = str(make_header(decode_header(body_content)))
            except Exception:
                email_headers[-1]["cef"]["bodyHtml"] = _decode_uni_string(
                    body_content, body_content
                )
            error_code, error_message = _get_error_message_from_exception(e)
            error_text = (
                "Error occurred while parsing text/html body content for creating artifacts"
            )
            _error_print(f"{error_text}. {error_code}. {error_message}")

    else:
        if not email_headers[-1]["cef"].get("bodyOther"):
            email_headers[-1]["cef"]["bodyOther"] = {}
        try:
            email_headers[-1]["cef"]["bodyOther"][content_type] = _get_string(body_content, charset)
        except Exception as e:
            try:
                email_headers[-1]["cef"]["bodyOther"][content_type] = str(
                    make_header(decode_header(body_content))
                )
            except Exception:
                email_headers[-1]["cef"]["bodyOther"][content_type] = _decode_uni_string(
                    body_content, body_content
                )
            error_code, error_message = _get_error_message_from_exception(e)
            error_text = "Error occurred while parsing bodyOther content for creating artifacts"
            _error_print(f"{error_text}. {error_code}. {error_message}")


def _handle_mail_object(
    mail: "Message",
    email_id: str,
    rfc822_email: str,
    tmp_dir: str,
    start_time_epoch: int,
) -> bool:
    parsed_mail = OrderedDict()

    # Create a tmp directory for this email, will extract all files here
    tmp_dir = tmp_dir
    if not os.path.exists(tmp_dir):
        os.makedirs(tmp_dir)

    extract_attach = _parser_state.config[PROC_EMAIL_JSON_EXTRACT_ATTACHMENTS]

    charset = mail.get_content_charset()
    _debug_print(f"mail file_name: {mail.get_filename()}")
    _debug_print(f"mail charset: {charset}")
    _debug_print("mail subject: {}".format(mail.get("Subject", "")))

    if charset is None:
        charset = "utf8"

    # Extract fields and place it in a dictionary
    parsed_mail[PROC_EMAIL_JSON_SUBJECT] = mail.get("Subject", "")
    parsed_mail[PROC_EMAIL_JSON_FROM] = mail.get("From", "")
    parsed_mail[PROC_EMAIL_JSON_TO] = mail.get("To", "")
    parsed_mail[PROC_EMAIL_JSON_DATE] = mail.get("Date", "")
    parsed_mail[PROC_EMAIL_JSON_MSG_ID] = mail.get("Message-ID", "")
    parsed_mail[PROC_EMAIL_JSON_FILES] = files = []
    parsed_mail[PROC_EMAIL_JSON_BODIES] = bodies = []
    parsed_mail[PROC_EMAIL_JSON_START_TIME] = start_time_epoch
    parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS] = []
    parsed_mail = cast(ParsedMail, parsed_mail)

    # parse the parts of the email
    if mail.is_multipart():
        for i, part in enumerate(mail.walk()):
            add_email_id = None
            if i == 0:
                add_email_id = email_id

            _parse_email_headers(parsed_mail, part, add_email_id=add_email_id)

            # parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS].append(part.items())

            if part.is_multipart():
                continue
            try:
                ret_val = _handle_part(part, i, tmp_dir, extract_attach, parsed_mail)
            except Exception as e:
                error_code, error_message = _get_error_message_from_exception(e)
                error_text = f"Error Code: {error_code}. Error Message: {error_message}"
                _error_print(f"ErrorExp in _handle_part # {i}", error_text)
                continue

            if phantom.is_fail(ret_val):
                continue

    else:
        _parse_email_headers(parsed_mail, mail, add_email_id=email_id)
        # parsed_mail[PROC_EMAIL_JSON_EMAIL_HEADERS].append(mail.items())
        file_path = f"{tmp_dir}/{DEFAULT_SINGLE_PART_EML_FILE_NAME}"
        file_name = mail.get_filename() or mail.get("Subject", DEFAULT_SINGLE_PART_EML_FILE_NAME)

        with open(file_path, "wb") as f:
            f.write(cast(bytes, mail.get_payload(decode=True)))
        bodies.append(
            {
                "file_path": file_path,
                "charset": mail.get_content_charset(),
                "content-type": "text/plain",
            }
        )
        _add_body_in_email_headers(
            parsed_mail, file_path, mail.get_content_charset(), "text/plain", file_name
        )

    # get the container name
    container_name = _get_container_name(parsed_mail, email_id)

    if container_name is None:
        return phantom.APP_ERROR

    # Add the container
    # first save the container, to do that copy things from parsed_mail to a new object
    container = {}
    container_data = dict(parsed_mail)

    # delete the header info, we don't make it a part of the container json
    del container_data[PROC_EMAIL_JSON_EMAIL_HEADERS]
    container.update(_container_common)
    _parser_state.container["source_data_identifier"] = email_id
    _parser_state.container["name"] = container_name
    _parser_state.container["data"] = {"raw_email": rfc822_email}

    # Create the sets before handling the bodies If both the bodies add the same ip
    # only one artifact should be created
    parsed_mail[PROC_EMAIL_JSON_IPS] = set()
    parsed_mail[PROC_EMAIL_JSON_HASHES] = set()
    parsed_mail[PROC_EMAIL_JSON_URLS] = set()
    parsed_mail[PROC_EMAIL_JSON_DOMAINS] = set()

    # For bodies
    for i, body in enumerate(bodies):
        if not body:
            continue

        try:
            _handle_body(body, parsed_mail, email_id)
        except Exception as e:
            error_code, error_message = _get_error_message_from_exception(e)
            error_text = f"Error Code: {error_code}. Error Message: {error_message}"
            _error_print(f"ErrorExp in _handle_body # {i}: {error_text}")
            continue

    # Files
    _parser_state.attachments.extend(files)

    _create_artifacts(parsed_mail)

    return phantom.APP_SUCCESS


def _init() -> None:
    global _parser_state

    if TYPE_CHECKING:
        _parser_state.base_connector = BaseConnector()
    else:
        _parser_state.base_connector = None

    _parser_state.email_id_contains = []
    _parser_state.config = {}
    _parser_state.container = {}
    _parser_state.artifacts = []
    _parser_state.attachments = []
    _parser_state.attachment_count = 0


def _set_email_id_contains(email_id: str) -> None:
    global _parser_state

    if not _parser_state.base_connector:
        return

    try:
        email_id = _get_string(email_id, "utf-8")
    except Exception:
        email_id = str(email_id)

    _parser_state.base_connector.debug_print(email_id)

    if _parser_state.base_connector.get_app_id() == EXCHANGE_ONPREM_APP_ID and email_id.endswith(
        "="
    ):
        _parser_state.email_id_contains = ["exchange email id"]
    elif _parser_state.base_connector.get_app_id() == OFFICE365_APP_ID and email_id.endswith("="):
        _parser_state.email_id_contains = ["office 365 email id"]
    elif _parser_state.base_connector.get_app_id() == IMAP_APP_ID and email_id.isdigit():
        _parser_state.email_id_contains = ["imap email id"]
    elif ph_utils.is_sha1(email_id):
        _parser_state.email_id_contains = ["vault id"]
    _parser_state.base_connector.debug_print(_parser_state.email_id_contains)


def _del_tmp_dirs() -> None:
    """Remove any tmp_dirs that were created."""
    global _parser_state
    for tmp_dir in _parser_state.tmp_dirs:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _int_process_email(
    rfc822_email: str, email_id: str, start_time_epoch: int
) -> tuple[bool, str, list[dict[str, Any]]]:
    global _parser_state

    try:
        mail = email.message_from_string(rfc822_email)
    except RecursionError as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        message = f"Error in email.message_from_string: {error_text}"
        _error_print(message)
        _dump_error_log(e)
        return phantom.APP_ERROR, message, []

    ret_val = phantom.APP_SUCCESS

    phantom_home_dir = _parser_state.base_connector.get_phantom_home()

    if os.path.isdir(phantom_home_dir) and phantom_home_dir == "/home/phanru/phantomcyber":
        tmp_dir = tempfile.mkdtemp(prefix="ph_email_phparser", dir=Vault.get_vault_tmp_dir())
    else:
        tmp_dir = tempfile.mkdtemp(prefix="ph_email_phparser")

    _parser_state.tmp_dirs.append(tmp_dir)

    try:
        ret_val = _handle_mail_object(mail, email_id, rfc822_email, tmp_dir, start_time_epoch)
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        message = f"ErrorExp in _handle_mail_object: {error_text}"
        _error_print(message)
        _dump_error_log(e)
        return phantom.APP_ERROR, message, []

    results = [
        {
            "container": _parser_state.container,
            "artifacts": _parser_state.artifacts,
            "files": _parser_state.attachments,
            "temp_directory": tmp_dir,
        }
    ]

    return ret_val, "Email Parsed", results


def process_email(
    base_connector: "BaseConnector",
    rfc822_email: str,
    email_id: str,
    config: dict[str, Any],
    label: str,
    container_id: int,
    epoch: int,
) -> tuple[bool, dict[str, Any]]:
    try:
        _init()
    except Exception as e:
        return phantom.APP_ERROR, {"message": str(e), "content_id": None}

    global _parser_state

    _parser_state.base_connector = base_connector
    _parser_state.config = config

    try:
        _set_email_id_contains(email_id)
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        _parser_state.base_connector.error_print(
            "Handled Exception while setting contains for email ID", error_text
        )
        pass

    ret_val, message, results = _int_process_email(rfc822_email, email_id, epoch)

    if not ret_val:
        _del_tmp_dirs()
        return phantom.APP_ERROR, {"message": message, "content_id": None}

    try:
        cid, artifacts, successful_artifacts = _parse_results(
            results,
            label,
            container_id,
            _parser_state.config[PROC_EMAIL_JSON_RUN_AUTOMATION],
            _parser_state.config["tags"],
        )
    except Exception:
        _del_tmp_dirs()
        raise

    return (
        phantom.APP_SUCCESS,
        {
            "message": "Email Processed",
            "container_id": cid,
            "artifacts": artifacts,
            "successful_artifacts": successful_artifacts,
        },
    )


def _parse_results(
    results: list[dict[str, Any]],
    label: str,
    update_container_id: int | None,
    run_automation: bool = True,
    tags: list[str] | None = None,
) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    global _parser_state
    if tags is None:
        tags = []

    param = _parser_state.base_connector.get_current_param()

    container_count = PARSER_DEFAULT_CONTAINER_COUNT
    artifact_count = None
    if param:
        container_count = param.get(phantom.APP_JSON_CONTAINER_COUNT, container_count)
        artifact_count = param.get("max_artifacts")

    results = results[:container_count]
    total_artifacts = []
    successful_artifacts = []
    for result in results:
        if not update_container_id:
            container = result.get("container")

            if not container:
                continue

            container.update(_container_common)
            container["label"] = label
            try:
                (ret_val, message, container_id) = cast(
                    tuple[bool, str, int], _parser_state.base_connector.save_container(container)
                )
            except Exception as e:
                error_code, error_message = _get_error_message_from_exception(e)
                error_text = f"Error Code: {error_code}. Error Message: {error_message}"
                _parser_state.base_connector.error_print(
                    "Handled Exception while saving container", error_text
                )
                continue

            _parser_state.base_connector.debug_print(
                f"save_container returns, value: {ret_val}, reason: {message}, id: {container_id}"
            )

            if phantom.is_fail(ret_val):
                message = "Failed to add Container for id: {}, error msg: {}".format(
                    container["source_data_identifier"], message
                )
                _parser_state.base_connector.debug_print(message)
                continue

            if not container_id:
                message = "save_container did not return a container_id"
                _parser_state.base_connector.debug_print(message)
                continue
        else:
            container_id = update_container_id

        files = result.get("files", [])
        _debug_print(f"# of files to process: {len(files)}")

        vault_artifacts = []
        vault_ids = list()

        artifacts = result.get("artifacts", [])
        total_artifacts.extend(artifacts)
        total_artifacts.extend(files)
        # Generate and save Vault artifacts from files
        vault_artifacts_count = 0
        if artifact_count:
            files = files[:artifact_count]
        for curr_file in files:
            # Generate a new Vault artifact for the file and save it to a container
            ret_val, vault_artifact = _handle_file(
                curr_file,
                vault_ids,
                container_id,
                vault_artifacts_count,
                run_automation=run_automation,
                tags=tags,
            )
            vault_artifacts_count += 1
            if phantom.is_fail(ret_val):
                continue
            vault_artifacts.append(vault_artifact)

        if artifact_count:
            artifact_count -= vault_artifacts_count
            if not _parser_state.base_connector.is_poll_now():
                artifacts = artifacts[:artifact_count]

        len_artifacts = len(artifacts)
        _parser_state.base_connector.debug_print(len_artifacts)

        for j, artifact in enumerate(artifacts):
            if not artifact:
                continue

            # add the container id to the artifact
            artifact["container_id"] = container_id
            _parser_state.base_connector.debug_print(artifact["container_id"])
            artifact["tags"] = tags
            _set_sdi((j + vault_artifacts_count), artifact)
            artifact["run_automation"] = run_automation

        artifacts_total = []
        artifacts_total.extend(vault_artifacts)
        artifacts_total.extend(artifacts)
        if artifacts_total:
            ret_val, status_string, successful_artifacts = (
                _parser_state.base_connector.save_artifacts(artifacts_total)
            )
            _parser_state.base_connector.debug_print(
                f"save_artifact returns, value: {ret_val}, reason: {status_string}, ids: {successful_artifacts}"
            )

        # artifacts should represent all found artifacts from the email
        _debug_print(f"total # of artifacts to process: {len(artifacts_total)}")
        _debug_print(f"# of successful processed artifacts: {len(successful_artifacts)}")
        _debug_print(f"failed artifacts: {len(artifacts_total) - len(successful_artifacts)}")

    # delete any temp directories that were created by the email parsing function
    [
        shutil.rmtree(x["temp_directory"], ignore_errors=True)
        for x in results
        if x.get("temp_directory")
    ]

    return container_id, total_artifacts, successful_artifacts


def _add_vault_hashes_to_dictionary(
    cef_artifact: dict[str, Any], vault_id: str
) -> tuple[bool, str]:
    _, _, vault_info = ph_rules.vault_info(vault_id=vault_id)
    vault_info = list(vault_info)

    if not vault_info:
        return phantom.APP_ERROR, "Vault ID not found"

    # The return value is a list, each item represents an item in the vault
    # matching the vault id, the info that we are looking for (the hashes)
    # will be the same for every entry, so just access the first one
    try:
        metadata = vault_info[0].get("metadata")
    except Exception:
        return phantom.APP_ERROR, "Failed to get vault item metadata"

    try:
        cef_artifact["fileHashSha256"] = metadata["sha256"]
    except Exception:
        pass

    try:
        cef_artifact["fileHashMd5"] = metadata["md5"]
    except Exception:
        pass

    try:
        cef_artifact["fileHashSha1"] = metadata["sha1"]
    except Exception:
        pass

    return phantom.APP_SUCCESS, "Mapped hash values"


def _handle_file(
    curr_file: dict[str, str],
    vault_ids: list[str],
    container_id: int,
    artifact_id: int,
    run_automation: bool = False,
    tags: list[str] | None = None,
) -> tuple[bool, dict[str, Any]]:
    if tags is None:
        tags = []

    file_name = curr_file.get("file_name")

    local_file_path = curr_file["file_path"]

    contains = _get_file_contains(local_file_path)

    # lets move the data into the vault
    vault_attach_dict = {}

    if not file_name:
        file_name = os.path.basename(local_file_path)

    _parser_state.base_connector.debug_print(f"Vault file name: {file_name}")
    _parser_state.base_connector.debug_print(f"Vault file path: {local_file_path}")

    vault_attach_dict[phantom.APP_JSON_ACTION_NAME] = _parser_state.base_connector.get_action_name()
    vault_attach_dict[phantom.APP_JSON_APP_RUN_ID] = _parser_state.base_connector.get_app_run_id()

    file_name = _sanitize_filename(_decode_uni_string(file_name, file_name))
    if not file_name:
        file_name = os.path.basename(local_file_path)

    try:
        success, message, vault_id = ph_rules.vault_add(
            file_location=local_file_path,
            container=container_id,
            file_name=file_name,
            metadata=vault_attach_dict,
        )
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        _parser_state.base_connector.error_print(
            phantom.APP_ERR_FILE_ADD_TO_VAULT.format(error_text)
        )
        return phantom.APP_ERROR, phantom.APP_ERROR

    if not success:
        _parser_state.base_connector.debug_print(
            f"Failed to add file to Vault: {json.dumps(message)}"
        )
        return phantom.APP_ERROR, phantom.APP_ERROR

    # add the vault id artifact to the container
    cef_artifact = {}
    if file_name:
        cef_artifact.update({"fileName": file_name})

    if vault_id:
        cef_artifact.update({"vaultId": vault_id, "cs6": vault_id, "cs6Label": "Vault ID"})

        # now get the rest of the hashes and add them to the cef artifact
        _add_vault_hashes_to_dictionary(cef_artifact, vault_id)

    if not cef_artifact:
        return phantom.APP_SUCCESS, phantom.APP_ERROR

    artifact = {}
    artifact["container_id"] = container_id
    artifact["name"] = "Vault Artifact"
    artifact["cef"] = cef_artifact
    artifact["tags"] = tags
    if contains:
        artifact["cef_types"] = {"vaultId": contains, "cs6": contains}
    _set_sdi(artifact_id, artifact)
    artifact["run_automation"] = run_automation

    return phantom.APP_SUCCESS, artifact


def _set_sdi(default_id: int, input_dict: dict[str, str]) -> bool:
    input_dict.pop("source_data_identifier", None)
    dict_hash = None

    # first get the phantom version
    phantom_version = _parser_state.base_connector.get_product_version()

    if not phantom_version:
        dict_hash = _create_dict_hash(input_dict)
    else:
        ver_cmp = operator.eq(phantom_version, HASH_FIXED_PHANTOM_VERSION)

        if ver_cmp is False:
            dict_hash = _create_dict_hash(input_dict)

    if dict_hash:
        input_dict["source_data_identifier"] = dict_hash
    else:
        # Remove this code once the backend has fixed PS-4216 _and_ it has been
        # merged into next so that 2.0 and 2.1 has the code
        input_dict["source_data_identifier"] = _create_dict_hash(input_dict) or ""

    return phantom.APP_SUCCESS


def _get_fips_enabled() -> bool:
    try:
        from phantom_common.install_info import is_fips_enabled
    except ImportError:
        return False

    fips_enabled = is_fips_enabled()
    if fips_enabled:
        _debug_print("FIPS is enabled")
    else:
        _debug_print("FIPS is not enabled")
    return fips_enabled


def _create_dict_hash(input_dict: dict[str, Any]) -> str | None:
    input_dict_str = None

    if not input_dict:
        return None

    try:
        input_dict_str = json.dumps(input_dict, sort_keys=True)
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        _parser_state.base_connector.error_print(
            "Handled exception in _create_dict_hash", error_text
        )
        return None

    fips_enabled = _get_fips_enabled()

    # if fips is not enabled, we should continue with our existing md5 usage for generating hashes
    # to not impact existing customers
    dict_hash = UnicodeDammit(input_dict_str).unicode_markup.encode()
    if not fips_enabled:
        dict_hash = hashlib.md5(dict_hash)  # nosemgrep
    else:
        dict_hash = hashlib.sha256(dict_hash)
    return dict_hash.hexdigest()
