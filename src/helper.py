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
from dataclasses import dataclass, field
from typing import Any

from httpx2 import HTTPError
from soar_sdk.abstract import SOARClient
from soar_sdk.exceptions import ActionFailure
from soar_sdk.shims.phantom.consts import consts as ph_consts


class InvalidInput(ActionFailure):
    """An input error that should retain the submitted action parameters."""


@dataclass
class ArtifactSaveResult:
    created: int = 0
    existing: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def ingested(self) -> int:
        return self.created + self.existing


def parse_custom_mapping(serialized: str) -> dict[str, Any]:
    try:
        parsed = json.loads(serialized)
    except json.JSONDecodeError as error:
        raise InvalidInput(
            f"Error: custom_remap_json parameter is not valid json. {error}"
        ) from error
    if not isinstance(parsed, dict):
        raise InvalidInput("Error: custom_remap_json parameter is not a dictionary")
    return parsed


def apply_remap(
    artifacts: list[dict[str, Any]], mapping: dict[str, Any]
) -> list[dict[str, Any]]:
    if not mapping:
        return artifacts
    for artifact in artifacts:
        artifact["cef"] = {
            mapping.get(key, key): value for key, value in artifact["cef"].items()
        }
    return artifacts


def save_artifacts(
    soar: SOARClient, artifacts: list[dict[str, Any]], container_id: int
) -> ArtifactSaveResult:
    saved = ArtifactSaveResult()
    if not artifacts:
        return saved

    # Match legacy BaseConnector defaults so SOAR can deduplicate prior writes.
    defaults = {
        "label": ph_consts.APP_DEFAULT_ARTIFACT_LABEL,
        "type": ph_consts.APP_DEFAULT_ARTIFACT_TYPE,
        "description": "Artifact added by Parser",
        "run_automation": False,
    }
    for artifact in artifacts:
        artifact["container_id"] = container_id
        artifact.update(
            {key: value for key, value in defaults.items() if not artifact.get(key)}
        )

    # SOAR's bulk endpoint queues automation once per container after all writes.
    try:
        results = soar.post("rest/artifact", json=artifacts).json()
    except (HTTPError, ActionFailure, TypeError, ValueError) as error:
        saved.errors.append(f"Artifact batch outcome could not be confirmed: {error}")
        return saved
    if not isinstance(results, list):
        detail = results.get("message") if isinstance(results, dict) else None
        saved.errors.append(
            f"Artifact batch outcome could not be confirmed: {detail or 'unexpected response'}"
        )
        return saved
    if len(results) != len(artifacts):
        saved.errors.append(
            f"SOAR returned {len(results)} results for {len(artifacts)} artifacts"
        )
    for index, item in enumerate(results[: len(artifacts)], start=1):
        if isinstance(item, dict) and item.get("existing_artifact_id"):
            saved.existing += 1
        elif isinstance(item, dict) and item.get("id"):
            saved.created += 1
        else:
            detail = item.get("message") if isinstance(item, dict) else None
            saved.errors.append(
                f"Artifact {index}: {detail or 'SOAR returned no artifact ID'}"
            )
    return saved
