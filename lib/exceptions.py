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

"""Custom exceptions for safer_pickle."""


class IllegalArgumentCombinationError(Exception):
  """Custom exception for using allow_unsafe and strict_check together."""


class StrictCheckError(Exception):
  """Custom exception for strict check failures."""


class UnsafePickleDetectedError(Exception):
  """Custom exception for unsafe pickle files."""


class MaxRecursionDepthExceededError(Exception):
  """Custom exception for exceeding maximum recursion depth in archives."""


class UnsafeArchivePathError(Exception):
  """Raised internally when an archive member contains path traversal."""
