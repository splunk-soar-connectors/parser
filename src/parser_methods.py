# File: parser_methods.py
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
import csv
import re
import struct
import threading
import unicodedata
import zipfile
from collections.abc import Callable
from html import unescape
from io import StringIO
from ipaddress import ip_address
from typing import Any, NotRequired, TypedDict, cast
from urllib.parse import urlparse

import docx
from soar_sdk.shims.phantom import utils as ph_utils
from bs4 import BeautifulSoup
from bs4.dammit import UnicodeDammit
from docx.opc.constants import RELATIONSHIP_TYPE as REL_TYPE
from docx.opc.part import Part as DocxPart
from pdfminer.converter import TextConverter
from pdfminer.layout import LAParams
from pdfminer.pdfdocument import PDFDocument, PDFEncryptionError, PDFPasswordIncorrect
from pdfminer.pdfinterp import PDFPageInterpreter, PDFResourceManager
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser
from pdfminer.pdftypes import PDFObjectNotFound, PDFObjRef, PDFStream
from pdfminer.psparser import PSKeyword, PSLiteral
from pdfminer.utils import isnumber
from soar_sdk.exceptions import ActionFailure


# WHATWG URL code points include non-ASCII scalar values. Keep the existing
# ASCII/percent behavior and admit Unicode without also admitting C0 controls.
URI_REGEX = (
    r"h(?:tt|xx)p[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+#]|[!*\(\),]|"
    r"(?:%[0-9a-fA-F][0-9a-fA-F])|[\u00A0-\uD7FF\uE000-\U0010FFFD])+"
)
# Fixed bounds prevent attacker-controlled text from driving unbounded regex
# backtracking. They cover SMTP's 64-octet local part and 255-octet domain.
EMAIL_REGEX = r"\b[A-Z0-9._%+-]{1,64}@[A-Z0-9.-]{1,255}\.[A-Z]{2,63}\b"
EMAIL_REGEX2 = r'"[^"\r\n]{0,64}"@[A-Z0-9.-]{1,255}\.[A-Z]{2,63}\b'
HASH_REGEX = r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b"
IP_REGEX = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
IPV6_REGEX = (
    r"\s*((([0-9A-Fa-f]{1,4}:){7}([0-9A-Fa-f]{1,4}|:))|"
    r"(([0-9A-Fa-f]{1,4}:){6}(:[0-9A-Fa-f]{1,4}|((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))"
    r"|(([0-9A-Fa-f]{1,4}:){5}(((:[0-9A-Fa-f]{1,4}){1,2})"
    r"|:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})|:))|"
    r"(([0-9A-Fa-f]{1,4}:){4}(((:[0-9A-Fa-f]{1,4}){1,3})"
    r"|((:[0-9A-Fa-f]{1,4})?:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
    r"(([0-9A-Fa-f]{1,4}:){3}(((:[0-9A-Fa-f]{1,4}){1,4})"
    r"|((:[0-9A-Fa-f]{1,4}){0,2}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
    r"(([0-9A-Fa-f]{1,4}:){2}(((:[0-9A-Fa-f]{1,4}){1,5})"
    r"|((:[0-9A-Fa-f]{1,4}){0,3}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
    r"(([0-9A-Fa-f]{1,4}:){1}(((:[0-9A-Fa-f]{1,4}){1,6})"
    r"|((:[0-9A-Fa-f]{1,4}){0,4}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:))|"
    r"(:(((:[0-9A-Fa-f]{1,4}){1,7})|((:[0-9A-Fa-f]{1,4}){0,5}:((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}))|:)))(%.+)?\s*"
)
DOMAIN_REGEX = (
    r"(?!:\/\/)((?:[a-zA-Z0-9-_]+\.)*[a-zA-Z0-9][a-zA-Z0-9-_]+\.[a-zA-Z]{2,11})"
)

ESCAPE = set(map(ord, '&<>"'))
HOST_LABEL = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII | re.IGNORECASE
)
HOST_SUFFIX = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]+)", re.ASCII | re.IGNORECASE)


class Artifact(TypedDict):
    source_data_identifier: NotRequired[int]
    cef: dict[str, Any]
    name: str


class FileInfo(TypedDict):
    type: str
    path: str
    name: str
    id: str | None


def _extract_domain_from_url(url: str) -> str | None:
    domain = urlparse(url).hostname
    if domain and not _is_ip(domain):
        return domain
    return None


def _is_ip(input_ip: str) -> bool:
    if ph_utils.is_ip(input_ip):
        return True

    if is_ipv6(input_ip):
        return True

    return False


def is_http_url(input_url: str) -> bool:
    try:
        parsed_url = urlparse(input_url)
        host = parsed_url.hostname
        if parsed_url.scheme not in {"http", "https"} or not host:
            return False
        # Accessing the port checks its syntax and range.
        _port = parsed_url.port
        authority = parsed_url.netloc.rsplit("@", 1)[-1]
        if "\\" in parsed_url.netloc:
            return False
        if authority.startswith("["):
            return ip_address(host).version == 6 and bool(
                re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", authority)
            )
        if authority.endswith(":"):
            return False
        if host == "localhost":
            return True
        host = host.encode("idna").decode("ascii").removesuffix(".")
    except (UnicodeError, ValueError):
        return False
    labels = host.split(".")
    if labels[-1].isdigit():
        try:
            return ip_address(host).version == 4
        except ValueError:
            return False
    return (
        len(host) <= 253
        and len(labels) >= 2
        and all(HOST_LABEL.fullmatch(label) for label in labels)
        and bool(HOST_SUFFIX.fullmatch(labels[-1]))
    )


def is_ipv6(input_ip: str) -> bool:
    return bool(re.match(IPV6_REGEX, input_ip))


def refang_url(url: str) -> str:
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
    url = url.strip(">),.\r\n")
    if url.endswith("]") and url.count("]") > url.count("["):
        url = url.rstrip("]")

    # Check before splicing, find returns -1 if not found
    # _and_ you will end up splicing on -1 (incorrectly)
    if "<" in url:
        url = url[: url.find("<")]

    if ">" in url:
        url = url[: url.find(">")]

    try:
        return refang_url(url)
    except ValueError:
        return ""


def _get_error_message_from_exception(e: Exception) -> tuple[str | int, str]:
    """This method is used to get appropriate error message from the exception.
    :param e: Exception object
    :return: error message
    """
    error_msg = "Unknown error occured. Please check asset configuration and/or action parameters"
    error_code = "Error code unavailable"
    try:
        if hasattr(e, "args"):
            if len(e.args) > 1:
                error_code = e.args[0]
                error_msg = e.args[1]
            elif len(e.args) == 1:
                error_code = "Error code unavailable"
                error_msg = e.args[0]
            else:
                error_msg = "Unknown error occured. Please check asset configuration and/or action parameters"
                error_code = "Error code unavailable"
        else:
            error_code = "Error code unavailable"
            error_msg = "Error message unavailable. Please check the action parameters."
    except Exception:
        error_code = "Error code unavailable"
        error_msg = "Error message unavailable. Please check the action parameters."

    return error_code, error_msg


class TextIOCParser:
    BASE_PATTERNS = [
        {
            "cef": "sourceAddress",  # Name of CEF field
            "pattern": IP_REGEX,  # Regex to match
            "name": "IP Artifact",  # Name of artifact
            "validator": _is_ip,  # Additional function to verify matched string (Should return true or false)
        },
        {
            "cef": "sourceAddress",
            "pattern": IPV6_REGEX,
            "name": "IP Artifact",
            "validator": _is_ip,
        },
        {
            "cef": "requestURL",
            "pattern": URI_REGEX,
            "name": "URL Artifact",
            "clean": _clean_url,  # Additional cleaning of data from regex (Should return a string)
            "validator": is_http_url,
        },
        {"cef": "fileHash", "pattern": HASH_REGEX, "name": "Hash Artifact"},
        {"cef": "email", "pattern": EMAIL_REGEX, "name": "Email Artifact"},
        {"cef": "email", "pattern": EMAIL_REGEX2, "name": "Email Artifact"},
    ]
    DOMAIN_PATTERN = {
        "cef": "destinationDnsDomain",
        "pattern": DOMAIN_REGEX,
        "name": "Domain Artifact",
    }  # Name of CEF field  # Regex to match

    URL_DOMAIN_SUBTYPES_DICT = {
        "subtypes": [  # Additional IOCs to find in a matched one
            # If you really wanted to, you could also have subtypes in the subtypes
            {
                "cef": "destinationDnsDomain",
                "name": "Domain Artifact",
                "callback": _extract_domain_from_url,
            }  # Method to extract substring
        ]
    }

    EMAILS_DOMAIN_SUBTYPES_DICT = {
        "subtypes": [
            {
                "cef": "destinationDnsDomain",
                "name": "Domain Artifact",
                "callback": lambda x: x[x.rfind("@") + 1 :],
                "validator": lambda x: not _is_ip(x),
            }
        ]
    }

    def __init__(
        self, parse_domains: bool, patterns: list[dict[str, Any]] | None = None
    ):
        pattern_definitions = self.BASE_PATTERNS if patterns is None else patterns
        self.patterns = [dict(pattern) for pattern in pattern_definitions]
        self.found_values = set()

        if parse_domains:
            # Add the subtypes somain parsing functions only if parse_domains is True
            is_email = True
            for pattern_dict in self.patterns:
                if (
                    pattern_dict.get("cef") == "requestURL"
                    and pattern_dict.get("pattern") == URI_REGEX
                ):
                    pattern_dict.update(self.URL_DOMAIN_SUBTYPES_DICT)
                    is_email = False
                elif pattern_dict.get("cef") == "email" and pattern_dict.get(
                    "pattern"
                ) in [EMAIL_REGEX, EMAIL_REGEX2]:
                    pattern_dict.update(self.EMAILS_DOMAIN_SUBTYPES_DICT)
            if is_email:
                self.patterns.append(self.DOMAIN_PATTERN)
        self.added_artifacts = 0

    def _create_artifact(
        self, artifacts: list[Artifact], value: Any, cef: str, name: str
    ) -> None:
        artifact = Artifact(
            source_data_identifier=self.added_artifacts,
            cef={cef: value},
            name=name,
        )
        artifacts.append(artifact)
        self.added_artifacts += 1
        self.found_values.add(value)

    def _parse_ioc_subtype(
        self, artifacts: list[Artifact], value: Any, subtype: dict[str, Any]
    ) -> None:
        callback = subtype.get("callback")
        if callback:
            sub_val = callback(value)
            self._pass_over_value(artifacts, sub_val, subtype)

    def _pass_over_value(
        self, artifacts: list[Artifact], value: Any, ioc: dict[str, Any]
    ) -> None:
        validator = ioc.get("validator")
        clean = ioc.get("clean")
        subtypes = ioc.get("subtypes", [])
        if not value:
            return
        if value in self.found_values:
            return
        if clean:
            value = clean(value)
        if validator and not validator(value):
            return
        self._create_artifact(artifacts, value, ioc["cef"], ioc["name"])
        for st in subtypes:
            self._parse_ioc_subtype(artifacts, value, st)

    def parse_to_artifacts(self, text: str) -> list[Artifact]:
        artifacts = []
        for ioc in self.patterns:
            found = re.findall(ioc["pattern"], text, flags=re.IGNORECASE)
            for match in found:
                if isinstance(match, tuple):
                    for x in match:
                        self._pass_over_value(artifacts, x, ioc)
                else:
                    self._pass_over_value(artifacts, match, ioc)
        return artifacts

    def add_artifact(self, text: str) -> Artifact:
        artifact = Artifact(
            source_data_identifier=self.added_artifacts,
            cef={"message": text},
            name="Raw Text Artifact",
        )
        self.added_artifacts += 1
        self.found_values.add(text)
        return artifact


def _grab_raw_text(txt_file: str) -> str:
    """This function will actually really work for any file which is basically raw text.
    html, rtf, and the list could go on
    """
    try:
        with open(txt_file, "rb") as fp:
            text = UnicodeDammit(fp.read()).unicode_markup
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        raise ActionFailure(
            f"Error Code: {error_code}. Error Message: {error_message}"
        ) from e
    if text is None:
        raise ActionFailure("Failed to parse input")
    return text


class PDFXrefObjectsToXML:
    """
    Class contains the methods to Convert the PDF cross reference table(xref) objects to XML
    The xref is the index by which all of the indirect objects, in the PDF file are located.
    https://labs.appligent.com/pdfblog/pdf_cross_reference_table/
    """

    @classmethod
    def encode(cls, data: bytes) -> str:
        """Encode characters of text"""
        buf = StringIO()
        for byte in data:
            if byte < 32 or 127 <= byte or byte in ESCAPE:
                buf.write(f"&#{byte};")
            else:
                buf.write(chr(byte))
        return buf.getvalue()

    @classmethod
    def _append_xml(cls, parts: list[str], obj: Any) -> None:
        """Append one PDF xref object as XML fragments."""
        if obj is None:
            parts.append("<null />")
            return

        if isinstance(obj, dict):
            parts.append(f'<dict size="{len(obj)}">\n')
            for key, value in obj.items():
                parts.append(f"<key>\n{key}\n</key>\n")
                parts.append("<value>")
                cls._append_xml(parts, value)
                parts.append("</value>\n")
            parts.append("</dict>")
            return

        if isinstance(obj, list):
            parts.append(f'<list size="{len(obj)}">\n')
            for value in obj:
                cls._append_xml(parts, value)
                parts.append("\n")
            parts.append("</list>")
            return

        if isinstance(obj, bytes):
            parts.append(f'<string size="{len(obj)}">\n{cls.encode(obj)}\n</string>')
            return

        if isinstance(obj, PDFStream):
            parts.append("<stream>\n<props>\n")
            cls._append_xml(parts, obj.attrs)
            parts.append("\n</props>\n")
            parts.append("</stream>")
            return

        if isinstance(obj, PDFObjRef):
            parts.append(f'<ref id="{obj.objid}" />')
            return

        if isinstance(obj, PSKeyword):
            parts.append(f"<keyword>\n{obj.name}\n</keyword>")
            return

        if isinstance(obj, PSLiteral):
            parts.append(f"<literal>\n{obj.name}\n</literal>")
            return

        if isnumber(obj):
            parts.append(f"<number>\n{obj}\n</number>")
            return

        raise TypeError(f"Unable to extract the object from PDF. Reason: {obj}")

    @classmethod
    def dump_xml(cls, text: str, obj: Any) -> str:
        """Convert PDF xref object to XML."""
        parts = [text]
        cls._append_xml(parts, obj)
        return "".join(parts)

    @classmethod
    def dump_trailers(cls, text: str, doc: PDFDocument) -> str:
        """Iterate trough xrefs and convert trailer of xref to XML"""
        for xref in doc.xrefs:
            if trailer := getattr(xref, "trailer"):
                text += "<trailer>\n"
                cls.dump_xml(text, trailer)
                text += "\n</trailer>\n\n"
        return text

    @classmethod
    def convert_objects_to_xml_text(cls, text: str, doc: PDFDocument) -> str:
        """Iterate trough xrefs and convert objects of xref to XML"""
        visited = set()
        parts = [text, "<pdf>"]
        for xref in doc.xrefs:
            for obj_id in xref.get_objids():
                if obj_id in visited:
                    continue
                visited.add(obj_id)
                try:
                    obj = doc.getobj(obj_id)
                    if obj is None:
                        continue
                    parts.append(f'<object id="{obj_id}">\n')
                    cls._append_xml(parts, obj)
                    parts.append("\n</object>\n\n")
                except PDFObjectNotFound as e:
                    raise PDFObjectNotFound(
                        f"While converting PDF to xml objects PDF object not found. Reason: {e}"
                    )
        # dump_trailers historically discarded its serialized trailer value,
        # and convert_objects_to_xml_text discarded its return value. Preserve
        # the existing output while avoiding that wasted traversal.
        parts.append("</pdf>")
        return "".join(parts)

    @classmethod
    def pdf_xref_objects_to_xml(cls, pdf_file: str) -> str:
        """Converts PDF cross reference table(xref) objects to XML
        The xref is the index by which all of the indirect objects, in the PDF file are located.
        https://labs.appligent.com/pdfblog/pdf_cross_reference_table/
        """
        text = ""
        with open(pdf_file, "rb") as fp:
            parser = PDFParser(fp)
            doc = PDFDocument(parser)
            text = cls.convert_objects_to_xml_text(text, doc)
        return text


def _pdf_to_text(pdf_file: str) -> str:
    try:
        pagenums = set()
        output = StringIO()
        manager = PDFResourceManager()
        converter = TextConverter(manager, output, laparams=LAParams())
        interpreter = PDFPageInterpreter(manager, converter)
        with open(pdf_file, "rb") as infile:
            for page in PDFPage.get_pages(infile, pagenums):
                interpreter.process_page(page)
        converter.close()
        text = output.getvalue()
        output.close()
        text += PDFXrefObjectsToXML.pdf_xref_objects_to_xml(pdf_file)
        return text
    except PDFPasswordIncorrect as e:
        raise ActionFailure(
            "Failed to parse pdf: The provided pdf is password protected"
        ) from e
    except PDFEncryptionError as e:
        raise ActionFailure("Failed to parse pdf: The provided pdf is encrypted") from e
    except struct.error as e:
        raise ActionFailure(
            "Failed to parse pdf: The provided pdf is password protected or is in different format"
        ) from e
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        raise ActionFailure(f"Failed to parse pdf: {error_text}") from e


def _docx_to_text(docx_file: str) -> str:
    try:
        doc = docx.Document(docx_file)
    except zipfile.BadZipfile as e:
        raise ActionFailure(
            "Failed to parse docx: The file might be corrupted or password protected or not a docx file"
        ) from e
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        raise ActionFailure(f"Failed to parse docx: {error_text}") from e

    full_text = []

    # First, render the text in the doc into a string
    for paragraph in doc.paragraphs:
        para_text = "".join(run.text.strip() for run in paragraph.runs).strip()
        # Add the processed paragraph to the full text
        if para_text:
            full_text.append(para_text)

    # Next, expand and append relationship targets present in the document, for searching later
    for rel in doc.part.rels.values():
        # Simple hyperlink, make sure its target is present in the text
        if rel.reltype == REL_TYPE.HYPERLINK:
            full_text.append(rel._target)
        # This is like an embedded HTML within a docx file, stored as bytes
        elif rel.reltype == REL_TYPE.A_F_CHUNK:
            target = cast(DocxPart, rel._target)
            full_text.extend(target.blob.decode(errors="replace").splitlines())

    return "\n".join(full_text)


def _read_csv_text(csv_file: str) -> str:
    with open(csv_file, "rb") as raw_file:
        raw_text = raw_file.read()
    decoded_text = UnicodeDammit(raw_text).unicode_markup
    if decoded_text is None:
        decoded_text = raw_text.decode("utf-8", errors="replace")
    return decoded_text.lstrip("\ufeff")


def _strip_csv_format_controls(value: Any) -> Any:
    if isinstance(value, str):
        return "".join(
            character
            for character in value
            if character != "\x00" and unicodedata.category(character) != "Cf"
        )
    if isinstance(value, list):
        return [_strip_csv_format_controls(item) for item in value]
    return value


def _csv_to_text(csv_file: str) -> str:
    """This function really only exists due to a misunderstanding on how word boundaries (\b) work
    As it turns out, only word characters can invalidate word boundaries. So stuff like commas,
    brackets, gt and lt signs, etc. do not
    """
    text = ""
    try:
        with StringIO(_read_csv_text(csv_file), newline="") as fp:
            reader = csv.reader(fp)
            for row in reader:
                text += " ".join(row)
                text += " "  # The humanity of always having a trailing space

        return text
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        raise ActionFailure(f"Failed to parse csv: {error_text}") from e


def _html_to_text(
    html_file: str | None,
    text_val: str | None = None,
) -> str:
    """Similar to CSV, this is also unnecessary. It will trim /some/ of that fat from a normal HTML, however"""
    try:
        if text_val is None and html_file is not None:
            with open(html_file, "rb") as fp:
                html_text = UnicodeDammit(fp.read()).unicode_markup
        else:
            html_text = text_val

        # To unescape html escaped body
        html_text = unescape(html_text or "")

        soup = BeautifulSoup(html_text, "html.parser")
        read_text = [str(value) for value in soup.find_all(string=True)]
        url_values = [tag.get("href") for tag in soup.find_all(href=True)]
        url_values.extend(tag.get("src") for tag in soup.find_all(src=True))
        url_values.extend(tag.get("action") for tag in soup.find_all(action=True))
        url_values.extend(
            tag.get("formaction") for tag in soup.find_all(formaction=True)
        )
        url_values.extend(tag.get("data") for tag in soup.find_all("object", data=True))
        url_values.extend(
            tag.get("content")
            for tag in soup.find_all("meta", content=True)
            if str(tag.get("http-equiv", "")).strip().casefold() == "refresh"
        )
        normalized_urls = [
            re.sub(r"[\t\r\n]", "", str(value)).strip() for value in url_values if value
        ]
        text = " ".join(read_text + normalized_urls)
        return text
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        raise ActionFailure(f"Failed to parse html: {error_text}") from e


def _report_pdf_progress(
    report_progress: Callable[[str], None], done: threading.Event
) -> None:
    dots = 1
    while not done.wait(1):
        report_progress("Parsing PDF document" + "." * dots)
        dots = dots % 5 + 1


def _extract_artifacts(
    text: str,
    parse_domains: bool,
    report_progress: Callable[[str], None],
    *,
    keep_raw: bool = False,
) -> list[Artifact]:
    try:
        parser = TextIOCParser(parse_domains)
    except Exception as e:
        raise ActionFailure(str(e)) from e

    report_progress("Parsing for IOCs")
    try:
        artifacts = parser.parse_to_artifacts(text)
        if keep_raw:
            report_progress("Saving Raw Text")
            artifacts.append(parser.add_artifact(text))
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        raise ActionFailure(
            f"Error Code: {error_code}. Error Message: {error_message}"
        ) from e
    return artifacts


def parse_file(
    file_info: FileInfo,
    parse_domains: bool = True,
    keep_raw: bool = False,
    *,
    report_progress: Callable[[str], None],
) -> list[Artifact]:
    """Extract artifacts from a non-email file."""

    if file_info["type"] == "pdf":
        report_progress("Parsing PDF document")
        done = threading.Event()
        thread = threading.Thread(
            target=_report_pdf_progress, args=(report_progress, done)
        )
        thread.start()
        try:
            raw_text = _pdf_to_text(file_info["path"])
        finally:
            done.set()
            thread.join()
    elif file_info["type"] == "txt":
        raw_text = _grab_raw_text(file_info["path"])
    elif file_info["type"] == "docx":
        raw_text = _docx_to_text(file_info["path"])
    elif file_info["type"] == "csv":
        raw_text = _csv_to_text(file_info["path"])
    elif file_info["type"] == "html":
        raw_text = _html_to_text(file_info["path"])
    else:
        raise ActionFailure("Unexpected file type")

    return _extract_artifacts(
        raw_text, parse_domains, report_progress, keep_raw=keep_raw
    )


def parse_structured_file(file_info: FileInfo) -> list[Artifact]:
    if file_info["type"] != "csv":
        raise ActionFailure("Structured extraction only supported for CSV files")
    artifacts: list[Artifact] = []
    try:
        with StringIO(_read_csv_text(file_info["path"]), newline="") as fp:
            reader = csv.DictReader(fp, restkey="other")
            for row in reader:
                row["source_file"] = file_info["name"]
                artifacts.append(
                    {
                        "name": "CSV entry",
                        "cef": {
                            _strip_csv_format_controls(k): _strip_csv_format_controls(v)
                            for k, v in row.items()
                        },
                    }
                )
    except Exception as e:
        error_code, error_message = _get_error_message_from_exception(e)
        error_text = f"Error Code: {error_code}. Error Message: {error_message}"
        raise ActionFailure(f"Failed to parse structured CSV: {error_text}") from e
    return artifacts


def parse_text(
    file_type: str | None,
    text_val: str,
    parse_domains: bool = True,
    *,
    report_progress: Callable[[str], None],
) -> list[Artifact]:
    """Extract artifacts from raw text."""

    if file_type == "html":
        raw_text = _html_to_text(None, text_val=text_val)
    elif file_type in {"txt", "csv"}:
        raw_text = text_val
    else:
        raise ActionFailure("Unexpected file type")

    return _extract_artifacts(raw_text, parse_domains, report_progress)
