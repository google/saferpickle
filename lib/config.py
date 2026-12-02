# Copyright 2025 Google LLC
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

"""Configuration management for the safer_pickle library."""

import json
import threading
from typing import Any, Optional

from absl import logging


class _ConfigStore:
  """Thread-safe loader and cache for SaferPickle JSON config lists."""

  def __init__(self) -> None:
    self._lock = threading.Lock()
    self._config_path: Optional[str] = None
    self._parsed_section: Optional[dict[str, Any]] = None
    self._cache: dict[str, frozenset[str]] = {}

  def set_path(self, path: Optional[str]) -> None:
    """Sets the config file path and invalidates cached entries."""
    with self._lock:
      self._config_path = path
      self._parsed_section = None
      self._cache = {}

  def get_path(self) -> Optional[str]:
    """Returns the currently configured JSON file path, if any."""
    return self._config_path

  def _load_section_locked(self) -> dict[str, Any]:
    """Parses and caches the `safer_pickle` section while holding `_lock`."""
    if self._parsed_section is not None:
      return self._parsed_section

    if not self._config_path:
      self._parsed_section = {}
      return self._parsed_section

    try:
      with open(self._config_path, "r", encoding="utf-8") as f:
        config_data = json.load(f)
    except json.JSONDecodeError as e:
      raise json.JSONDecodeError(
          f"Could not parse SaferPickle config at {self._config_path}: {e.msg}",
          e.doc,
          e.pos,
      ) from e
    except (FileNotFoundError, IOError) as e:
      logging.warning(
          "Could not read SaferPickle config at %s: %s.",
          self._config_path,
          e,
      )
      self._parsed_section = {}
      return self._parsed_section

    if not isinstance(config_data, dict):
      raise TypeError(
          f"Invalid SaferPickle config at {self._config_path}: "
          "The config root must be a JSON object."
      )

    section = config_data.get("safer_pickle", {})
    if not isinstance(section, dict):
      raise TypeError(
          f"Invalid SaferPickle config at {self._config_path}: "
          "The 'safer_pickle' section must be a JSON object."
      )

    self._parsed_section = section
    return section

  def get_list(self, key: str) -> frozenset[str]:
    """Loads and caches an immutable symbol set (`allow_list` or `deny_list`)."""
    cached = self._cache.get(key)
    if cached is not None:
      return cached

    with self._lock:
      cached = self._cache.get(key)
      if cached is not None:
        return cached

      section = self._load_section_locked()
      items = section.get(key, [])
      if not isinstance(items, list):
        raise TypeError(
            f"Invalid SaferPickle config at {self._config_path}: "
            f"The '{key}' in the config must be an array."
        )
      if not all(isinstance(item, str) for item in items):
        raise TypeError(
            f"Invalid SaferPickle config at {self._config_path}: "
            f"All entries in '{key}' must be strings."
        )

      result = frozenset(items)
      self._cache = {**self._cache, key: result}
      return result


_CONFIG_STORE = _ConfigStore()


def set_config_path(path: Optional[str]) -> None:
  """Sets the path for the configuration file and resets the cache."""
  _CONFIG_STORE.set_path(path)


def get_config_path() -> Optional[str]:
  """Returns the currently configured JSON file path, if any."""
  return _CONFIG_STORE.get_path()


def get_allow_list() -> frozenset[str]:
  """Loads the allow-list from the configured JSON file and caches it."""
  return _CONFIG_STORE.get_list("allow_list")


def get_deny_list() -> frozenset[str]:
  """Loads the deny-list from the configured JSON file and caches it."""
  return _CONFIG_STORE.get_list("deny_list")
