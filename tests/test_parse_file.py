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
import json
from copy import deepcopy
from email.message import EmailMessage
from importlib.metadata import version
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from httpx2 import HTTPStatusError, ReadTimeout, Request, Response
from soar_sdk.apis.container import Container
from soar_sdk.exceptions import SoarAPIError

from src.app import ExtractIocParams, app, parse_file
from src.email_processor import ParserEmailProcessor
from src.parser_methods import parse_file as parse_vault_file

VAULT_ID = "a" * 40
ATTACHMENT_ID = "b" * 40
FILE_HASH = "1234567890abcdef1234567890abcdef"  # pragma: allowlist secret


@pytest.fixture
def client(tmp_path):
    email_path = tmp_path / "sample.eml"
    attachment = SimpleNamespace(metadata={"sha256": "c" * 64})
    source = SimpleNamespace(
        path=str(email_path),
        name="sample.eml",
        metadata={},
        container_id=77,
        vault_id=VAULT_ID,
    )
    saved = []

    def save(endpoint, *, json):
        assert endpoint == "rest/artifact"
        saved.extend(deepcopy(json))
        return Response(200, json=[{"id": index} for index in range(1, len(json) + 1)])

    client = SimpleNamespace(
        get=Mock(return_value=Response(200, json={"data": [], "num_pages": 0})),
        get_executing_container_id=Mock(return_value=77),
        container=SimpleNamespace(create=Mock(return_value=77)),
        post=Mock(side_effect=save),
        vault=SimpleNamespace(
            get_attachment=Mock(
                side_effect=lambda vault_id, **_filters: (
                    [source] if vault_id == VAULT_ID else [attachment]
                )
            ),
            add_attachment=Mock(return_value=ATTACHMENT_ID),
        ),
        get_summary=Mock(return_value=None),
        get_message=Mock(return_value=""),
        result=None,
        saved=saved,
        email_path=email_path,
    )
    return client


def write_email(client, attachments=0, headers=True, body=None):
    mail = EmailMessage()
    if headers:
        mail["From"] = "a@example.com"
        mail["To"] = "b@example.org"
    mail["Subject"] = "sample"
    mail.set_content(
        body if body is not None else f"https://example.com 1.2.3.4 {FILE_HASH}"
    )
    for index in range(attachments):
        mail.add_attachment(
            f"contents {index}".encode(),
            maintype="application",
            subtype="octet-stream",
            filename=f"sample{index}.bin",
        )
    client.email_path.write_text(mail.as_string())


def email_params(**overrides):
    return ExtractIocParams(
        **{"vault_id": VAULT_ID, "file_type": "email", "container_id": 77, **overrides}
    )


def run_action(params, client):
    client.result = parse_file(params, client)
    return client.result


def summary(client):
    return client.result.get_summary()


def test_omitted_defaults_are_optional_in_manifest_and_applied_at_runtime():
    params = ExtractIocParams()
    schema = ExtractIocParams._to_json_schema()
    for name, expected in {
        "parse_domains": True,
        "run_automation": True,
        "is_structured": False,
        "return_artifacts": False,
        "keep_raw": False,
        "severity": "medium",
        "custom_remap_json": "{}",
        "remap_cef_fields": "Do not apply CEF -> CIM remapping, only apply custom remap",
    }.items():
        assert getattr(params, name) == expected
        assert schema[name]["default"] == expected
        assert schema[name]["required"] is False


@pytest.mark.parametrize(
    ("file_type", "text"),
    [
        ("txt", "Indicators: 192.0.2.42 and 198.51.100.42"),
        ("html", "<p>Indicators: 192.0.2.42 and 198.51.100.42</p>"),
    ],
)
def test_return_artifacts_caps_results_and_preserves_remapped_cef(
    client, file_type, text
):
    params = ExtractIocParams(
        text=text,
        file_type=file_type,
        return_artifacts=True,
        max_artifacts=1,
        custom_remap_json='{"sourceAddress": "custom_ip"}',
    )

    result = run_action(params, client)

    assert result.get_status()
    [artifact] = result.get_data()
    assert artifact["name"] == "IP Artifact"
    assert artifact["cef"]["custom_ip"] in {"192.0.2.42", "198.51.100.42"}
    assert summary(client) == {
        "artifacts_found": 2,
        "artifacts_ingested": 0,
        "artifacts_created": 0,
    }
    client.get.assert_not_called()
    client.container.create.assert_not_called()
    client.post.assert_not_called()
    client.vault.get_attachment.assert_not_called()
    client.vault.add_attachment.assert_not_called()


def test_return_artifacts_accepts_text_with_no_indicators(client):
    params = ExtractIocParams(
        text="Nothing to report", file_type="txt", return_artifacts=True
    )

    result = run_action(params, client)

    assert result.get_status()
    assert result.get_data() == []
    assert summary(client) == {
        "artifacts_found": 0,
        "artifacts_ingested": 0,
        "artifacts_created": 0,
    }
    client.container.create.assert_not_called()
    client.post.assert_not_called()


@pytest.mark.parametrize(
    "overrides", [{"text": None}, {"vault_id": VAULT_ID}, {"container_id": 77}]
)
def test_return_artifacts_requires_text_without_vault_or_container(client, overrides):
    args = {"text": "192.0.2.42", "file_type": "txt", "return_artifacts": True}

    result = run_action(ExtractIocParams(**(args | overrides)), client)

    assert not result.get_status()
    assert (
        result.get_message()
        == "Returning artifacts requires text without a Vault ID or container ID"
    )
    client.get.assert_not_called()
    client.container.create.assert_not_called()
    client.vault.get_attachment.assert_not_called()
    client.post.assert_not_called()


@pytest.mark.parametrize("overrides", [{}, {"return_artifacts": False}])
def test_return_artifacts_defaults_to_saving(client, overrides):
    params = ExtractIocParams(
        text="192.0.2.42", file_type="txt", label="events", **overrides
    )

    result = run_action(params, client)

    assert result.get_status()
    assert result.get_data() == []
    client.container.create.assert_called_once_with(
        {"name": "Parser Text Parse Results", "label": "events", "severity": "medium"}
    )
    client.post.assert_called_once_with("rest/artifact", json=client.saved)
    [artifact] = client.saved
    assert artifact["container_id"] == 77
    assert artifact["severity"] == "medium"
    assert artifact["cef"] == {"sourceAddress": "192.0.2.42"}
    assert summary(client) == {
        "artifacts_found": 1,
        "artifacts_ingested": 1,
        "artifacts_created": 1,
        "container_id": 77,
    }


@pytest.mark.parametrize("enabled", [True, False])
def test_text_domain_and_automation_flags(client, enabled):
    overrides = {} if enabled else {"parse_domains": False, "run_automation": False}
    run_action(
        ExtractIocParams(
            text="https://example.com",
            file_type="txt",
            container_id=77,
            artifact_tags="\t first tag \t,\t, second\t tag ",
            **overrides,
        ),
        client,
    )
    assert (
        any(
            artifact["cef"].get("destinationDnsDomain") == "example.com"
            for artifact in client.saved
        )
        is enabled
    )
    assert all(artifact["run_automation"] is enabled for artifact in client.saved)
    for artifact in client.saved:
        assert artifact["tags"] == ["firsttag", "second\ttag"]
        assert artifact["description"] == "Artifact added by Parser"
        assert list(artifact) == [
            "source_data_identifier",
            "cef",
            "name",
            "container_id",
            "severity",
            "tags",
            "run_automation",
            "label",
            "type",
            "description",
        ]
    client.post.assert_called_once_with("rest/artifact", json=client.saved)


@pytest.mark.parametrize("enabled", [True, False])
def test_email_extracts_all_body_iocs_and_honors_automation_and_tags(client, enabled):
    write_email(client, attachments=1)
    run_action(
        email_params(
            parse_domains=enabled,
            run_automation=enabled,
            artifact_tags="review, second-tag",
        ),
        client,
    )
    cef = [artifact["cef"] for artifact in client.saved]
    assert any(item.get("requestURL") == "https://example.com" for item in cef)
    assert any(item.get("sourceAddress") == "1.2.3.4" for item in cef)
    assert any(item.get("fileHash") == FILE_HASH for item in cef)
    assert (
        any(item.get("destinationDnsDomain") == "example.com" for item in cef)
        is enabled
    )
    assert any(
        item.get("vaultId") == ATTACHMENT_ID and item.get("fileHashSha256") == "c" * 64
        for item in cef
    )
    assert all(
        artifact["run_automation"] is enabled
        and artifact["tags"] == ["review", "second-tag"]
        for artifact in client.saved
    )
    assert summary(client) == {
        "artifacts_found": len(client.saved),
        "artifacts_ingested": len(client.saved),
        "artifacts_created": len(client.saved),
        "attachments_uploaded": 1,
        "container_id": 77,
    }
    client.post.assert_called_once_with("rest/artifact", json=client.saved)


@pytest.mark.parametrize("limit", [1, 2, 3, 50])
def test_email_limit_is_shared_by_attachments_and_iocs(client, limit):
    write_email(client, attachments=2)
    run_action(email_params(max_artifacts=limit, run_automation=False), client)
    counts = summary(client)
    assert len(client.saved) == min(limit, counts["artifacts_found"])
    assert counts["artifacts_ingested"] == len(client.saved)
    assert counts["artifacts_found"] > 3
    assert client.vault.add_attachment.call_count == min(limit, 2)
    assert all(
        artifact["name"] == "Vault Artifact"
        for artifact in client.saved[: min(limit, 2)]
    )


def test_email_attachment_without_iocs_is_saved_and_counted(client):
    write_email(client, attachments=1, headers=False, body="No indicators here")
    run_action(email_params(), client)
    upload_metadata = client.vault.add_attachment.call_args.kwargs["metadata"]
    assert upload_metadata["action"] == "extract ioc"
    assert "action_name" not in upload_metadata
    assert len(client.saved) == 1
    assert client.saved[0]["name"] == "Vault Artifact"
    assert summary(client) == {
        "artifacts_found": 1,
        "artifacts_ingested": 1,
        "artifacts_created": 1,
        "attachments_uploaded": 1,
        "container_id": 77,
    }


@pytest.mark.parametrize(
    ("received_headers", "expected_received"),
    [
        ("", {}),
        ("Received: first\n", {"Received": ["first"]}),
        ("received: first\n", {"received": ["first"]}),
        (
            "Received: first\nreceived: second\nRECEIVED: third\n",
            {"Received": ["first", "second", "third"]},
        ),
    ],
)
def test_email_received_headers_are_lists(
    client, mocker, received_headers, expected_received
):
    warning = mocker.patch("soar_sdk.action_results.warning")
    client.email_path.write_text(
        f"from: a@example.com\nTo: b@example.com\n{received_headers}"
        "X-Custom-Header: retained\n\nbody\n"
    )
    (result,) = run_action(email_params(), client).get_data()
    assert result == {
        "from": "a@example.com",
        "To": "b@example.com",
        "X-Custom-Header": "retained",
        **expected_received,
    }
    warning.assert_not_called()


def test_email_artifact_preserves_explicit_decoded_address_headers(client):
    client.email_path.write_text(
        "From: sender@example.org\n"
        "To: receiver@example.org\n"
        "Cc: copy@example.org\n"
        "decodedFrom: original from\n"
        "decodedTo: original to\n"
        "decodedCC: original cc\n"
        "\nMessage body.\n"
    )

    run_action(email_params(), client)

    (cef,) = (item["cef"] for item in client.saved if item["name"] == "Email Artifact")
    assert cef["fromEmail"] == "sender@example.org"
    assert cef["toEmail"] == "receiver@example.org"
    assert cef["emailHeaders"]["decodedFrom"] == "original from"
    assert cef["emailHeaders"]["decodedTo"] == "original to"
    assert cef["emailHeaders"]["decodedCC"] == "original cc"


def test_empty_email_body_preserves_legacy_artifact_identifier(client, monkeypatch):
    monkeypatch.setattr("src.email_processor._is_fips_enabled", lambda: False)
    client.email_path.write_text(
        "From: sender@example.org\nTo: receiver@example.org\nSubject: Empty message\n\n"
    )

    run_action(email_params(), client)

    (artifact,) = client.saved
    assert artifact["cef"]["bodyText"] == ""
    # Recorded from Parser 2.10.9 for this fixture in container 77.
    legacy_id = "43df6422112fe8241b31f5138b435a70"  # pragma: allowlist secret
    assert artifact["source_data_identifier"] == legacy_id


def test_email_header_fallback_only_decodes_bounded_encoded_words(client):
    client.email_path.write_text(
        "From: sender@example.org\n"
        "Subject: =?unknown?q?valid_word?= =?unknown?q?" + "a" * 76 + "?=\n"
        "\nMessage body.\n"
    )

    run_action(email_params(), client)

    (cef,) = (item["cef"] for item in client.saved if item["name"] == "Email Artifact")
    assert cef["emailHeaders"]["decodedSubject"] == "valid word"


@pytest.mark.parametrize(
    "overrides",
    [{}, {"severity": "high"}],
    ids=["severity-omitted", "severity-explicit"],
)
def test_email_saves_with_legacy_container_identity_and_default_severity(
    client, overrides
):
    write_email(client, attachments=1)
    result = run_action(
        email_params(container_id=None, label="events", **overrides), client
    )
    assert result.get_status()
    assert client.container.create.call_count == 1
    container = client.container.create.call_args.args[0]
    assert container["source_data_identifier"] == VAULT_ID
    assert container["run_automation"] is False
    assert "artifacts" not in container
    assert "severity" not in container
    assert any(artifact["name"] == "Vault Artifact" for artifact in client.saved)
    assert all(artifact["container_id"] == 77 for artifact in client.saved)
    assert all("severity" not in artifact for artifact in client.saved)


def test_email_replay_uses_existing_container_from_http_400(client):
    write_email(client)
    client.client = SimpleNamespace(headers={"X-CSRFToken": "test"})
    client.container = Container(client)
    client.container.set_executing_asset("1")
    save_artifacts = client.post.side_effect
    request = Request("POST", "https://example.com/rest/container")
    responses = iter(
        [
            Response(200, request=request, json={"id": 92}),
            Response(
                400, request=request, json={"failed": True, "existing_container_id": 92}
            ),
        ]
    )

    def post(endpoint, *, json):
        if endpoint == "rest/container":
            assert json["source_data_identifier"] == VAULT_ID
            response = next(responses)
            response.raise_for_status()
            return response
        return save_artifacts(endpoint, json=json)

    client.post.side_effect = post
    params = email_params(container_id=None, label="events")
    first_result = run_action(params, client)
    assert first_result.get_status()
    assert first_result.get_summary()["container_id"] == 92
    client.saved.clear()

    tagged = params.model_copy(update={"artifact_tags": "tag1, tag2"})
    result = run_action(tagged, client)
    assert result.get_status()
    assert result.get_summary()["container_id"] == 92
    assert client.saved
    assert all(
        artifact["container_id"] == 92 and artifact["tags"] == ["tag1", "tag2"]
        for artifact in client.saved
    )
    assert [call.args[0] for call in client.post.call_args_list] == [
        "rest/container",
        "rest/artifact",
        "rest/container",
        "rest/artifact",
    ]


@pytest.mark.parametrize(
    ("status", "body"),
    [
        (400, '{"message":"Invalid label"}'),
        (400, '{"existing_container_id":true}'),
        (400, "not JSON"),
        (403, '{"existing_container_id":92}'),
    ],
)
def test_email_container_creation_preserves_other_http_errors(client, status, body):
    write_email(client)
    request = Request("POST", "https://example.com/rest/container")
    response = Response(status, request=request, text=body)
    original = SoarAPIError("Failed to add container")
    original.__cause__ = HTTPStatusError(
        "Container API rejected the request", request=request, response=response
    )
    client.container.create.side_effect = original

    with pytest.raises(SoarAPIError) as error:
        run_action(email_params(container_id=None, label="events"), client)

    assert error.value is original
    client.post.assert_not_called()


def test_reprocessing_email_uses_stable_artifact_identifiers(client):
    write_email(client, attachments=1)
    run_action(email_params(), client)
    first = {artifact["source_data_identifier"] for artifact in client.saved}
    client.saved.clear()
    run_action(email_params(), client)
    assert {artifact["source_data_identifier"] for artifact in client.saved} == first


@pytest.mark.parametrize(
    ("fips", "legacy_url_id", "legacy_email_id", "legacy_vault_id"),
    [
        (
            False,
            "ec725886a497f5e10cb2cd14c15c51fd",  # pragma: allowlist secret
            "2e8471282a8e55b69991315f97028bd8",  # pragma: allowlist secret
            "662367560a381c57ff6182110b33b6c4",  # pragma: allowlist secret
        ),
        (
            True,
            "5fce9d0f908cdc7ce021a51505712d0790088d6d90571e83ceacaddf68c415aa",  # pragma: allowlist secret
            "fecb8c90aa8c634dd29df845dde99588571431ac00353e581fa3daad030d2760",  # pragma: allowlist secret
            "a8fe0421d364fd4b2670eb322b2f2d607efebe9ab081b8a4602025c13905a675",  # pragma: allowlist secret
        ),
    ],
)
def test_email_replay_recognizes_legacy_ids(
    client, monkeypatch, fips, legacy_url_id, legacy_email_id, legacy_vault_id
):
    # SDIs recorded from Parser 2.10.9 for these fixtures in container 77.
    monkeypatch.setattr("src.email_processor._is_fips_enabled", lambda: fips)
    legacy_ids = {legacy_url_id, legacy_email_id, legacy_vault_id}
    seen_ids = set()

    def get(endpoint, *, params=None):
        if endpoint == "rest/container/77":
            return Response(200, json={"id": 77})
        assert endpoint == "rest/artifact"
        assert params["_filter_container_id"] == 77
        batch = set(json.loads(params["_filter_source_data_identifier__in"]))
        seen_ids.update(batch)
        return Response(
            200,
            json={
                "data": [
                    {"source_data_identifier": artifact_id}
                    for artifact_id in batch & legacy_ids
                ],
                "num_pages": 1,
            },
        )

    client.get.side_effect = get
    expect_new = {"IP Artifact", "Hash Artifact", "Domain Artifact"}
    write_email(client)
    run_action(email_params(artifact_tags="\t fixture \t,\t"), client)
    assert seen_ids & legacy_ids == {legacy_url_id, legacy_email_id}
    assert {item["name"] for item in client.saved} == expect_new
    assert summary(client)["artifacts_ingested"] == 5

    write_email(client, attachments=1)
    client.saved.clear()
    run_action(email_params(artifact_tags="fixture"), client)
    assert seen_ids & legacy_ids == legacy_ids
    assert {item["name"] for item in client.saved} == expect_new | {"Email Artifact"}


def test_email_attachment_limits_apply_before_writing(client, monkeypatch):
    monkeypatch.setattr("src.email_processor.MAX_VAULT_FILE_BYTES", 8)
    monkeypatch.setattr("src.email_processor.MAX_EMAIL_ATTACHMENTS", 2)
    mail = EmailMessage()
    mail["From"] = "sender@example.com"
    mail.set_content("No indicators")
    for name, content in (
        ("too-big.bin", b"12345678"),
        ("first.bin", b"1"),
        ("second.bin", b"2"),
        ("too-many.bin", b"3"),
    ):
        mail.add_attachment(
            content, maintype="application", subtype="octet-stream", filename=name
        )
    client.email_path.write_text(mail.as_string())

    write_bytes = Path.write_bytes
    staged = []

    def record_write(path, content):
        staged.append(path.name)
        return write_bytes(path, content)

    monkeypatch.setattr(Path, "write_bytes", record_write)
    run_action(email_params(max_artifacts=1), client)
    assert staged == ["3_first.bin", "4_second.bin"]
    assert client.vault.add_attachment.call_count == 1


def test_headerless_email_fails_before_parsing_or_saving(client, monkeypatch):
    client.email_path.write_text("See https://example.com for details")
    parse_email = Mock()
    monkeypatch.setattr(ParserEmailProcessor, "_int_process_email", parse_email)
    params = email_params(container_id=None, label="events")
    result = run_action(params, client)
    assert not result.get_status()
    assert result.get_message().startswith("Could not extract header info")
    assert result.get_param() == params.model_dump()
    parse_email.assert_not_called()
    client.container.create.assert_not_called()
    client.post.assert_not_called()
    client.vault.add_attachment.assert_not_called()


def test_vault_lookup_uses_executing_container_even_with_a_different_target(
    client, tmp_path
):
    current = tmp_path / "current.txt"
    current.write_text("5.6.7.8")
    client.get_executing_container_id.return_value = 33
    client.vault.get_attachment.side_effect = None
    client.vault.get_attachment.return_value = [
        SimpleNamespace(container_id=77, vault_id=VAULT_ID),
        SimpleNamespace(container_id=33, vault_id=ATTACHMENT_ID),
        SimpleNamespace(
            container_id=33, vault_id=VAULT_ID, name=current.name, path=str(current)
        ),
    ]
    run_action(ExtractIocParams(vault_id=VAULT_ID, container_id=77), client)
    client.vault.get_attachment.assert_called_once_with(
        vault_id=VAULT_ID, container_id=33
    )
    assert client.saved[0]["cef"] == {"sourceAddress": "5.6.7.8"}
    assert client.saved[0]["container_id"] == 77


@pytest.mark.parametrize("returns_cross_container_record", [True, False])
def test_vault_lookup_fails_without_a_match_in_executing_container(
    client, returns_cross_container_record
):
    client.vault.get_attachment.side_effect = None
    client.vault.get_attachment.return_value = (
        [SimpleNamespace(container_id=88, vault_id=VAULT_ID)]
        if returns_cross_container_record
        else []
    )
    result = run_action(ExtractIocParams(vault_id=VAULT_ID, label="events"), client)
    assert not result.get_status()
    assert (
        result.get_message() == "Could not retrieve file from the vault in container 77"
    )
    client.vault.get_attachment.assert_called_once_with(
        vault_id=VAULT_ID, container_id=77
    )
    client.container.create.assert_not_called()
    client.post.assert_not_called()


def test_missing_target_container_fails_even_without_iocs(client):
    request = Request("GET", "https://example.com/rest/container/99")
    client.get.side_effect = HTTPStatusError(
        "Missing container", request=request, response=Response(404, request=request)
    )
    params = ExtractIocParams(text="No indicators", file_type="txt", container_id=99)
    result = run_action(params, client)
    assert not result.get_status()
    assert result.get_message() == "Unable to find container: 99"
    assert result.get_param() == params.model_dump()
    client.get.assert_called_once_with("rest/container/99")
    client.post.assert_not_called()


@pytest.mark.parametrize(
    ("params", "message"),
    [
        (
            ExtractIocParams(text="No indicators", file_type="txt"),
            "A label must be specified if no container ID is provided",
        ),
        (
            ExtractIocParams(
                text="No indicators", file_type="txt", container_id=77, max_artifacts=0
            ),
            "Please provide a valid non-zero positive integer value in max_artifacts",
        ),
        (
            ExtractIocParams(
                text="No indicators",
                file_type="txt",
                container_id=77,
                custom_remap_json="{",
            ),
            "Error: custom_remap_json parameter is not valid json.",
        ),
    ],
)
def test_registered_action_returns_clean_input_failure(
    client, monkeypatch, params, message
):
    capture_result = Mock()
    monkeypatch.setattr(app.actions_manager, "add_result", capture_result)
    assert not app.get_actions()["parse_file"](params, soar=client)

    capture_result.assert_called_once()
    result = capture_result.call_args.args[0]
    assert result.get_message().startswith(message)
    assert result.get_param() == params.model_dump()
    assert result.get_data() == []
    assert result.get_summary() == {}
    client.container.create.assert_not_called()
    client.post.assert_not_called()


def test_registered_action_has_empty_non_email_data_and_email_header_datapaths(
    client, monkeypatch
):
    action = app.get_actions()["parse_file"]
    capture_result = Mock()
    monkeypatch.setattr(app.actions_manager, "add_result", capture_result)
    assert action(
        ExtractIocParams(text="No indicators", file_type="txt", container_id=77),
        soar=client,
    )
    result = capture_result.call_args.args[0]
    assert result.get_data() == []
    assert result.get_summary() == {
        "artifacts_found": 0,
        "artifacts_ingested": 0,
        "artifacts_created": 0,
        "container_id": 77,
    }
    datapaths = {field["data_path"] for field in action.meta.model_dump()["output"]}
    assert "action_result.data" not in datapaths
    assert "action_result.data.*.From" in datapaths
    assert "action_result.data.*.Received.*" in datapaths
    assert "action_result.data.*.Received" not in datapaths
    assert "action_result.data.*.cef.sourceAddress" in datapaths
    client.post.assert_not_called()


def test_text_publishes_only_valid_url_and_domain_artifacts(client):
    run_action(
        ExtractIocParams(
            text=(
                "https://-example.com/path https://example.org:abc/path "
                "https://name..example.net/path https://[bad]/path "
                "https://[2001:db8::1] https://bücher.example:443/path"
            ),
            file_type="txt",
            container_id=77,
        ),
        client,
    )
    assert {
        item["cef"]["requestURL"]
        for item in client.saved
        if "requestURL" in item["cef"]
    } == {"https://[2001:db8::1]", "https://bücher.example:443/path"}
    assert {
        item["cef"]["destinationDnsDomain"]
        for item in client.saved
        if "destinationDnsDomain" in item["cef"]
    } == {"bücher.example"}


def test_email_retains_normalized_ipv4_hosts_and_complete_paths(client):
    write_email(
        client, body="See https://192.0.513/path|detail and https://example.org/a{b}"
    )
    run_action(email_params(), client)
    assert {
        item["cef"]["requestURL"]
        for item in client.saved
        if "requestURL" in item["cef"]
    } == {"https://192.0.2.1/path|detail", "https://example.org/a{b}"}


@pytest.mark.parametrize(
    ("subtype", "body"),
    [
        (
            "plain",
            "See https://example.org/team/o'reilly and 'https://example.net/doc'.",
        ),
        (
            "html",
            """<a href='https://example.org/team/o&#39;reilly'>Team</a> 'https://example.net/doc'""",
        ),
    ],
)
def test_email_retains_apostrophes_in_urls_without_including_outer_quotes(
    client, subtype, body
):
    mail = EmailMessage()
    mail["From"] = "sender@example.org"
    mail.set_content(body, subtype=subtype)
    client.email_path.write_text(mail.as_string())

    run_action(email_params(), client)

    assert {
        item["cef"]["requestURL"]
        for item in client.saved
        if "requestURL" in item["cef"]
    } == {"https://example.org/team/o'reilly", "https://example.net/doc"}


def test_email_address_extraction_retains_legacy_length_limits(client):
    write_email(
        client,
        body=(
            'valid@example.org "valid local part"@quoted.example.org\n'
            f'{"a" * 65}@too-long.example.net "{"b" * 65}"@quoted-too-long.example.net'
        ),
    )

    run_action(email_params(), client)

    assert {
        item["cef"]["destinationDnsDomain"]
        for item in client.saved
        if "destinationDnsDomain" in item["cef"]
    } == {"example.org", "quoted.example.org"}


def test_pdf_reports_progress_until_parsing_ends(monkeypatch):
    heartbeat = Event()

    def report(message):
        if message == "Parsing PDF document.":
            heartbeat.set()

    def read_pdf(_path):
        assert heartbeat.wait(5)
        return "No indicators"

    monkeypatch.setattr("src.parser_methods._pdf_to_text", read_pdf)
    report_progress = Mock(side_effect=report)
    artifacts = parse_vault_file(
        {"type": "pdf", "path": "sample.pdf", "name": "sample.pdf", "id": None},
        report_progress=report_progress,
    )
    assert not artifacts
    assert [call.args[0] for call in report_progress.call_args_list] == [
        "Parsing PDF document",
        "Parsing PDF document.",
        "Parsing for IOCs",
    ]


@pytest.mark.parametrize("fail_at", ["parse", "container", "vault", "artifact", None])
def test_email_cleans_temporary_files_on_success_and_failures(
    client, tmp_path, monkeypatch, fail_at
):
    write_email(client, attachments=1)
    mime_dir = tmp_path / "mime"
    mime_dir.mkdir()
    monkeypatch.setattr(
        "soar_sdk.extras.email.processor.tempfile.mkdtemp",
        lambda **kwargs: str(mime_dir),
    )
    if fail_at == "parse":
        monkeypatch.setattr(
            "src.email_processor.ParserEmailProcessor._handle_mail_object",
            Mock(side_effect=ValueError("failed")),
        )
    elif fail_at == "container":
        client.container.create.side_effect = ValueError("failed")
    elif fail_at == "vault":
        client.vault.add_attachment.side_effect = ValueError("failed")
    elif fail_at == "artifact":
        client.post.side_effect = ReadTimeout("failed")
    if fail_at == "container":
        with pytest.raises(ValueError, match="failed"):
            run_action(email_params(container_id=None, label="events"), client)
    else:
        result = run_action(email_params(container_id=None, label="events"), client)
        assert result.get_status() == (fail_at is None)
    assert not mime_dir.exists()


@pytest.mark.parametrize("email", [True, False])
def test_artifact_api_failure_reports_container_after_creation(client, email):
    client.client = SimpleNamespace(headers={"X-CSRFToken": "test"})
    client.container = Container(client)
    client.container.set_executing_asset("1")

    def post(endpoint, *, json):
        if endpoint == "rest/container":
            return Response(200, json={"id": 77})
        return Response(
            200, json=[{"failed": True, "message": "invalid artifact"} for _ in json]
        )

    client.post.side_effect = post
    if email:
        write_email(client, body="1.2.3.4")
        params = email_params(container_id=None, label="events")
    else:
        params = ExtractIocParams(text="1.2.3.4", file_type="txt", label="events")
    result = run_action(params, client)
    assert not result.get_status()
    assert "invalid artifact" in result.get_message()
    assert result.get_summary()["container_id"] == 77
    assert result.get_summary()["artifacts_created"] == 0
    assert [call.args[0] for call in client.post.call_args_list] == [
        "rest/container",
        "rest/artifact",
    ]
    assert "artifacts" not in client.post.call_args_list[0].kwargs["json"]


def test_existing_artifact_response_counts_as_a_successful_save(client):
    client.post.side_effect = None
    client.post.return_value = Response(200, json=[{"existing_artifact_id": 88}])
    result = run_action(
        ExtractIocParams(text="1.2.3.4", file_type="txt", container_id=77), client
    )
    assert result.get_status()
    assert summary(client)["artifacts_ingested"] == 1
    assert summary(client)["artifacts_created"] == 0


def test_partial_email_upload_failure_preserves_result_and_continues(
    client, monkeypatch
):
    write_email(client, attachments=3, body="1.2.3.4")
    client.vault.add_attachment.side_effect = [
        ATTACHMENT_ID,
        SoarAPIError("second upload failed"),
        ATTACHMENT_ID,
    ]
    capture_result = Mock()
    monkeypatch.setattr(app.actions_manager, "add_result", capture_result)

    assert not app.get_actions()["parse_file"](
        email_params(container_id=None, label="events"), soar=client
    )
    capture_result.assert_called_once()
    result = capture_result.call_args.args[0]
    assert not result.get_status()
    assert "second upload failed" in result.get_message()
    assert result.get_data()[0]["Subject"] == "sample"
    assert result.get_summary() == {
        "container_id": 77,
        "attachments_uploaded": 2,
        "artifacts_found": 5,
        "artifacts_ingested": 4,
        "artifacts_created": 4,
    }
    assert [
        c.kwargs["file_name"] for c in client.vault.add_attachment.call_args_list
    ] == ["sample0.bin", "sample1.bin", "sample2.bin"]
    client.post.assert_called_once_with("rest/artifact", json=client.saved)
    assert [
        a["cef"]["fileName"] for a in client.saved if a["name"] == "Vault Artifact"
    ] == ["sample0.bin", "sample2.bin"]
    assert any(a["cef"].get("sourceAddress") == "1.2.3.4" for a in client.saved)


def test_email_partial_failure_can_retry_in_the_same_container(client):
    write_email(client, attachments=2, body="1.2.3.4")
    client.vault.add_attachment.side_effect = [
        ATTACHMENT_ID,
        SoarAPIError("second upload failed"),
    ]
    failed = run_action(email_params(container_id=None, label="events"), client)
    assert not failed.get_status()
    container_id = failed.get_summary()["container_id"]

    def get(endpoint, *, params=None):
        if endpoint == f"rest/container/{container_id}":
            return Response(200, json={"id": container_id})
        assert endpoint == "rest/artifact"
        assert params["_filter_container_id"] == container_id
        identifiers = set(json.loads(params["_filter_source_data_identifier__in"]))
        return Response(
            200,
            json={
                "num_pages": 1,
                "data": [
                    {"source_data_identifier": item["source_data_identifier"]}
                    for item in client.saved
                    if item["source_data_identifier"] in identifiers
                ],
            },
        )

    client.get.side_effect = get
    client.post.reset_mock()
    client.vault.add_attachment.side_effect = None
    retry = run_action(email_params(container_id=container_id), client)
    assert retry.get_status()
    assert retry.get_summary()["artifacts_created"] == 1
    assert retry.get_summary()["artifacts_ingested"] == 4
    assert client.post.call_count == 1
    (new_artifact,) = client.post.call_args.kwargs["json"]
    assert new_artifact["cef"]["fileName"] == "sample1.bin"

    client.post.reset_mock()
    replay = run_action(email_params(container_id=container_id), client)
    assert replay.get_status()
    assert replay.get_summary()["artifacts_ingested"] == 4
    assert replay.get_summary()["artifacts_created"] == 0
    client.post.assert_not_called()
    assert client.container.create.call_count == 1


def test_mixed_artifact_batch_failure_reports_confirmed_saves(client):
    client.post.side_effect = None
    client.post.return_value = Response(
        200,
        json=[
            {"id": 11},
            {"failed": True, "message": "rejected artifact"},
            {"existing_artifact_id": 13},
            {"id": 14},
        ],
    )
    result = run_action(
        ExtractIocParams(
            text="192.0.2.1 192.0.2.2 192.0.2.3 192.0.2.4",
            file_type="txt",
            container_id=77,
        ),
        client,
    )
    assert not result.get_status()
    assert result.get_summary() == {
        "container_id": 77,
        "artifacts_found": 4,
        "artifacts_ingested": 3,
        "artifacts_created": 2,
    }
    assert "Artifact 2: rejected artifact" in result.get_message()
    assert len(client.post.call_args.kwargs["json"]) == 4
    assert client.post.call_count == 1


def test_unconfirmed_batch_is_not_retried_and_reports_known_progress(client):
    write_email(client, attachments=1, body="1.2.3.4")
    client.post.side_effect = ReadTimeout("request timed out")
    result = run_action(email_params(), client)
    assert not result.get_status()
    assert "outcome could not be confirmed" in result.get_message()
    assert result.get_summary() == {
        "container_id": 77,
        "attachments_uploaded": 1,
        "artifacts_found": 3,
        "artifacts_ingested": 0,
        "artifacts_created": 0,
    }
    assert client.post.call_count == 1


@pytest.mark.parametrize("parse_domains", [True, False])
def test_html_email_extracts_link_image_and_refresh_urls(client, parse_domains):
    mail = EmailMessage()
    mail["From"] = "a@example.com"
    mail.set_content(
        """<html><head><meta http-equiv="refresh" content="0; url=https://refresh.example.net"></head><body><a href="https://link.example.org">link</a><img src="https://image.example.org/a.png"><a href="mailto:person@mail.example.net?subject=test">mail</a>1.2.3.4</body></html>""",
        subtype="html",
    )
    client.email_path.write_text(mail.as_string())
    run_action(email_params(parse_domains=parse_domains), client)
    urls = {
        artifact["cef"]["requestURL"]
        for artifact in client.saved
        if "requestURL" in artifact["cef"]
    }
    domains = {
        artifact["cef"]["destinationDnsDomain"]
        for artifact in client.saved
        if "destinationDnsDomain" in artifact["cef"]
    }
    assert {
        "https://link.example.org",
        "https://image.example.org/a.png",
        "https://refresh.example.net",
    } <= urls
    assert any(
        artifact["cef"].get("sourceAddress") == "1.2.3.4" for artifact in client.saved
    )
    if parse_domains:
        assert {
            "link.example.org",
            "image.example.org",
            "refresh.example.net",
            "mail.example.net",
        } <= domains
    else:
        assert not domains


@pytest.mark.parametrize(
    ("subtype", "body"),
    [
        (
            "plain",
            "hxxp://one.example.org/ hxxps://two.example.net/ http://one.example.org/ hxxps://blocked[.]example/",
        ),
        (
            "html",
            (
                '<a href="hxxp://one.example.org/">one</a> '
                '<a href="hxxps://two.example.net/">two</a> '
                '<a href="http://one.example.org/">same URL</a> '
                '<a href="hxxps://blocked[.]example/">blocked</a>'
            ),
        ),
    ],
)
def test_email_extracts_defanged_urls_and_domains(client, subtype, body):
    mail = EmailMessage()
    mail["From"] = "a@example.com"
    mail.set_content(body, subtype=subtype)
    client.email_path.write_text(mail.as_string())

    run_action(email_params(), client)

    assert {
        artifact["cef"]["requestURL"]
        for artifact in client.saved
        if "requestURL" in artifact["cef"]
    } == {"http://one.example.org/", "https://two.example.net/"}
    assert {
        artifact["cef"]["destinationDnsDomain"]
        for artifact in client.saved
        if "destinationDnsDomain" in artifact["cef"]
    } == {"one.example.org", "two.example.net"}
    assert summary(client)["artifacts_found"] == 5
    assert summary(client)["artifacts_ingested"] == 5


def test_missing_optional_vault_hash_metadata_does_not_lose_attachment(client):
    write_email(client, attachments=1)
    get_attachment = client.vault.get_attachment.side_effect

    def fail_metadata_lookup(vault_id, **filters):
        if vault_id != VAULT_ID:
            raise SoarAPIError("metadata unavailable")
        return get_attachment(vault_id, **filters)

    client.vault.get_attachment.side_effect = fail_metadata_lookup
    run_action(email_params(), client)
    assert any(
        artifact["cef"].get("vaultId") == ATTACHMENT_ID for artifact in client.saved
    )
    assert summary(client)["artifacts_ingested"] == len(client.saved)


def test_email_attachment_type_is_detected_before_upload_moves_file(client):
    assert version("python-magic")
    pytest.importorskip("magic", reason="The test host must provide native libmagic")
    mail = EmailMessage()
    mail["From"] = "sender@example.org"
    mail.set_content("PDF attached.")
    mail.add_attachment(
        b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n",
        maintype="application",
        subtype="pdf",
        filename="sample.pdf",
    )
    client.email_path.write_text(mail.as_string())

    def move_to_vault(*, file_location, **kwargs):
        Path(file_location).rename(client.email_path.parent / "uploaded.pdf")
        return ATTACHMENT_ID

    client.vault.add_attachment.side_effect = move_to_vault

    run_action(email_params(), client)

    (artifact,) = (item for item in client.saved if item["name"] == "Vault Artifact")
    assert artifact["cef_types"] == {"vaultId": ["pdf"], "cs6": ["pdf"]}
