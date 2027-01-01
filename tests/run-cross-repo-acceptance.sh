#!/bin/sh
# Cross-repo host-free acceptance checks for the generic contracts (GAP-11).
# Offline and deterministic; runs the adapter and helper contract suites when
# their checkouts are available, and reports an explicit skip otherwise.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

find_repo() {
  env_var=$1
  pattern=$2
  eval "value=\${$env_var:-}"
  if [ -n "$value" ] && [ -d "$value" ]; then
    printf '%s\n' "$value"
    return 0
  fi
  for candidate in $pattern; do
    if [ -d "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 0
}

ADAPTER=$(find_repo PAPERCLIP_PODMAN_ADAPTER_DIR ".paperclip-repositories/paperclip-podman-adapter-*")
HELPER=$(find_repo KEYCLOAK_MCP_HELPER_DIR ".paperclip-repositories/keycloak-mcp-helper-*")

if [ -z "$ADAPTER" ] && [ -z "$HELPER" ]; then
  echo "cross_repo_checks=skip reason=repos_not_present"
  exit 0
fi

if [ -n "$ADAPTER" ]; then
  for required in image/tools.json .github/scripts/tool-release-tools.mjs \
    .github/workflows/promote-tool-release.yml environment-plugin/src/opencodeConfig.js \
    environment-plugin/test/opencode-config.test.ts; do
    test -f "$ADAPTER/$required" || { echo "cross_repo_adapter=fail missing=$required" >&2; exit 1; }
  done
  python3 - "$ADAPTER" "$ROOT" <<'PY'
import json, sys, yaml
from pathlib import Path
adapter = Path(sys.argv[1])
provisioning = Path(sys.argv[2])
lock = yaml.safe_load((provisioning / "components.lock.yml").read_text(encoding="utf-8"))
manifest = json.loads((adapter / "image/tools.json").read_text(encoding="utf-8"))
lock_tools = {
    tool["name"]: {
        "version": tool["version"],
        "source_url": tool["source_url"],
        "sha256": tool["sha256"],
        "install_path": tool["install_path"],
        "version_check": tool["version_check"],
    }
    for tool in lock["components"]["adapter"]["runtime_image"]["tools"]
}
manifest_tools = {
    tool["name"]: {
        "version": tool["version"],
        "source_url": tool["source_url"],
        "sha256": tool["sha256"],
        "install_path": tool["install_path"],
        "version_check": tool["version_check"],
    }
    for tool in manifest["tools"]
}
assert lock_tools == manifest_tools, (lock_tools, manifest_tools)
print("cross_repo_adapter_lock_manifest=pass tools=" + ",".join(sorted(lock_tools)))
PY
  (cd "$ADAPTER" && node --test image/offline.test.mjs) >/dev/null
  echo "cross_repo_adapter_image=pass"
  (cd "$ADAPTER" && node --test .github/scripts/tool-release-tools.test.mjs) >/dev/null
  echo "cross_repo_adapter_tool_promotion=pass"
  test -f "$ADAPTER/environment-plugin/test/gap11-acceptance.test.ts" || { echo "cross_repo_adapter=fail missing=gap11-acceptance.test.ts" >&2; exit 1; }
  (cd "$ADAPTER" && node --test environment-plugin/test/gap11-acceptance.test.ts) >/dev/null
  echo "cross_repo_adapter_gap11_acceptance=pass"
  sdk_root=${PAPERCLIP_PACKAGES_ROOT:-$ADAPTER/environment-plugin/node_modules}
  if [ -f "$sdk_root/@paperclipai/plugin-sdk/package.json" ]; then
    (cd "$ADAPTER/environment-plugin" && PAPERCLIP_PACKAGES_ROOT="$sdk_root" \
      node --import ./test/support/register-sdk.mjs --test test/opencode-config.test.ts) >/dev/null
    echo "cross_repo_adapter_multi_alias=pass"
  else
    echo "cross_repo_adapter_multi_alias=skip reason=sdk_not_installed"
  fi
fi

if [ -n "$HELPER" ]; then
  for required in src/llmProfile.ts src/llmProviderFetch.ts test/llmProfile.test.ts \
    test/llmProviderFetch.test.ts test/gap11-acceptance.test.ts; do
    test -f "$HELPER/$required" || { echo "cross_repo_helper=fail missing=$required" >&2; exit 1; }
  done
  python3 - "$HELPER" <<'PY'
import sys
from pathlib import Path
helper = Path(sys.argv[1])
source = (helper / "src/llmProfile.ts").read_text(encoding="utf-8")
assert "aliases" in source
assert "expectedArchitect" not in source
fetch = (helper / "src/llmProviderFetch.ts").read_text(encoding="utf-8")
assert "LLM_MODEL_ALIAS_DENIED" in fetch
print("cross_repo_helper_per_alias_contract=pass")
PY
  (cd "$HELPER" && node --test test/llmProfile.test.ts test/llmProviderFetch.test.ts test/gap11-acceptance.test.ts) >/dev/null
  echo "cross_repo_helper_multi_alias=pass"
fi

echo "cross_repo_checks=pass adapter=$([ -n "$ADAPTER" ] && echo ran || echo absent) helper=$([ -n "$HELPER" ] && echo ran || echo absent)"
