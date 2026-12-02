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

"""A CLI script to scan a directory for potentially malicious pickle files using safer pickle."""

import json
import os
from typing import Any, Dict, List, Sequence
from absl import app
from absl import flags
import saferpickle as safer_pickle


def security_scan_with_justifications(
    pickle_bytes: bytes,
) -> Dict[str, Any]:
  """Analyzes pickle byte content and returns a classification with justification.

  Args:
    pickle_bytes: The bytes of the pickle file to analyze.

  Returns:
    Dictionary with `"classification"` (`"unsafe"`, `"suspicious"`, `"unknown"`,
    `"benign"`, or `"Not supported"`) and `"justification"`.
  """
  results = safer_pickle.security_scan_results(pickle_bytes)
  if results is None:
    return {
        "classification": "Not supported",
        "justification": "Not a pickle file",
    }

  if results.unsafe_results:
    unsafe_list = ", ".join(sorted(results.unsafe_results))
    all_results = [f"malicious results: {unsafe_list}"]
    if results.suspicious_results:
      suspicious_list = ", ".join(sorted(results.suspicious_results))
      all_results.append(f"suspicious results: {suspicious_list}")
    return {
        "classification": "unsafe",
        "justification": f"Found {' and '.join(all_results)}",
    }

  for bucket_items, label in (
      (results.suspicious_results, "suspicious"),
      (results.unknown_results, "unknown"),
  ):
    if bucket_items:
      return {
          "classification": label,
          "justification": (
              f"Found {label} results: {', '.join(sorted(bucket_items))}"
          ),
      }

  justification = ""
  if results.safe_results:
    justification = (
        f"Found safe results: {', '.join(sorted(results.safe_results))}"
    )
  return {
      "classification": "benign",
      "justification": justification,
  }


def scan_directory(directory_path: str) -> List[Dict[str, Any]]:
  """Recursively scans a directory for malicious pickle files.

  Args:
    directory_path: The path to the directory to scan.

  Returns:
    List of per-file JSON-serializable result dicts containing `"status"`,
    `"filename"`, and optional `"classification"`, `"justification"`, or
    `"error_msg"`.
  """
  results = []
  try:
    is_valid_dir = os.path.isdir(directory_path)
  except (IOError, OSError):
    is_valid_dir = False

  if not is_valid_dir:
    results.append({
        "status": "error",
        "filename": directory_path,
        "error_msg": "Input path is not a valid directory.",
    })
    return results

  for root, _, files in os.walk(directory_path):
    for filename in files:
      file_path = os.path.join(root, filename)
      try:
        with open(file_path, "rb") as f:
          content = f.read()

        analysis_result = security_scan_with_justifications(content)
        file_result = {
            "status": "success",
            "filename": file_path,
            **analysis_result,
        }

      except (
          safer_pickle.UnsafePickleDetectedError,
          safer_pickle.MaxRecursionDepthExceededError,
      ) as error:
        file_result = {
            "status": "success",
            "filename": file_path,
            "classification": "unsafe",
            "justification": f"Found malicious results: {error}",
        }
      except (
          IOError,
          OSError,
          ValueError,
          EOFError,
          safer_pickle.StrictCheckError,
      ) as error:
        file_result = {
            "status": "error",
            "filename": file_path,
            "error_msg": (
                f"Exception during parsing: {type(error).__name__} - {error}"
            ),
        }
      results.append(file_result)
  return results


_DIRECTORY = flags.DEFINE_string(
    "directory",
    ".",
    "The path to the directory you want to scan.",
)


def main(argv: Sequence[str]) -> None:
  """Defines the command-line interface and executes the scan."""
  if len(argv) > 1:
    raise app.UsageError("Too many command-line arguments.")

  scan_results = scan_directory(_DIRECTORY.value)
  print(json.dumps(scan_results, indent=2))


if __name__ == "__main__":
  app.run(main)
