#!/bin/sh
# Host-free checks only. Qualification runs stay on the approved remote target.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
tmp=$(mktemp -d)
created_vault=0
cleanup() {
  rm -rf "$tmp"
  if [ "$created_vault" = 1 ]; then rm -f vault.yml; fi
}
trap cleanup EXIT
ANSIBLE=${ANSIBLE:-ansible-playbook}
PYTHON=${PYTHON:-python3}
# syntax-check (render a disposable placeholder vault when no operator vault exists;
# never decrypt or delete an operator vault: if encrypted, stash it briefly or
# use VAULT_PASSWORD_FILE when supplied)
vault_args=""
moved_vault=0
if [ -f vault.yml ] && grep -q '^\$ANSIBLE_VAULT' vault.yml; then
  if [ -n "${VAULT_PASSWORD_FILE:-}" ]; then
    vault_args="--vault-password-file $VAULT_PASSWORD_FILE"
  else
    mv vault.yml "$tmp/operator-vault.yml"
    moved_vault=1
    cat > vault.yml <<'EOF'
---
service_user_password: "placeholder"
service_user_password_salt: "0000000000000000"
paperclip_db_password: "placeholder"
keycloak_admin_password: "placeholder"
keycloak_db_password: "placeholder"
agentgateway_client_api_key: "placeholder"
EOF
    created_vault=1
  fi
elif [ ! -f vault.yml ]; then
  cat > vault.yml <<'EOF'
---
service_user_password: "placeholder"
service_user_password_salt: "0000000000000000"
paperclip_db_password: "placeholder"
keycloak_admin_password: "placeholder"
keycloak_db_password: "placeholder"
agentgateway_client_api_key: "placeholder"
EOF
  created_vault=1
fi
$ANSIBLE -i inventory.example.yml $vault_args --syntax-check playbooks/install.yml
$ANSIBLE -i inventory.example.yml $vault_args --syntax-check playbooks/verify.yml
$ANSIBLE -i inventory.example.yml $vault_args --syntax-check playbooks/rollback.yml
cat > "$tmp/company-export-disabled.yml" <<'EOF'
- hosts: localhost
  gather_facts: false
  vars:
    company_export_enabled: false
  roles:
    - company_export
EOF
$ANSIBLE -i 'localhost,' -c local "$tmp/company-export-disabled.yml"
cat > "$tmp/restricted-egress-disabled.yml" <<'EOF'
- hosts: localhost
  gather_facts: false
  vars:
    restricted_egress_enabled: false
    podman_network_mode: none
  roles:
    - restricted_egress
EOF
$ANSIBLE -i 'localhost,' -c local "$tmp/restricted-egress-disabled.yml"
if [ "$created_vault" = 1 ]; then rm -f vault.yml; created_vault=0; fi
if [ "$moved_vault" = 1 ]; then mv "$tmp/operator-vault.yml" vault.yml; moved_vault=0; fi
# lock validation and tamper checks
$PYTHON roles/podman_environment/files/validate_lock.py components.lock.yml
$PYTHON - <<'PY'
import copy, subprocess, tempfile, yaml, os, sys
base = yaml.safe_load(open("components.lock.yml"))
def case(name, mutate):
    doc = copy.deepcopy(base)
    mutate(doc)
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
        yaml.safe_dump(doc, fh)
        path = fh.name
    try:
        r = subprocess.run([sys.executable, "roles/podman_environment/files/validate_lock.py", path], capture_output=True)
    finally:
        os.unlink(path)
    if r.returncode == 0:
        raise SystemExit("tamper case unexpectedly passed: " + name)
case("archive_sha_missing", lambda d: d["components"]["adapter"]["archive"].pop("sha256"))
case("archive_sha_malformed", lambda d: d["components"]["adapter"]["archive"].update(sha256="sha256:" + "0"*64))
case("runtime_digest_missing", lambda d: d["components"]["adapter"]["runtime_image"].pop("digest"))
case("mutable_url", lambda d: d["components"]["adapter"]["archive"].update(url=d["components"]["adapter"]["archive"]["url"].replace(d["components"]["adapter"]["archive"]["release_tag"], "main")))
case("short_commit", lambda d: d["components"]["adapter"]["source"].update(commit="a16d4b2"))
case("local_scheme", lambda d: d["components"]["helper"]["archive"].update(url="local-draft://keycloak-mcp-helper-1.0.0.tgz"))
case("wrong_platform", lambda d: d["components"]["adapter"]["runtime_image"].update(platform="linux/arm64"))
case("missing_provenance_identity", lambda d: d["components"]["adapter"]["provenance"].update(identity=""))
case("missing_image_tools", lambda d: d["components"]["adapter"]["runtime_image"].pop("tools"))
case("empty_image_tools", lambda d: d["components"]["adapter"]["runtime_image"].update(tools=[]))
case("invalid_tool_version", lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(version="latest"))
case("invalid_tool_check", lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(version_check="other --version"))
case("invalid_tool_source", lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(source_url="https://example.com/x.tar.gz"))
case("draft_identity", lambda d: d["components"]["adapter"]["provenance"].update(identity="draft-local-key-sigstore"))
case("draft_helper_identity", lambda d: d["components"]["helper"]["provenance"].update(identity="draft-local-key-sigstore"))
case("missing_adapter_manifest_digest", lambda d: d["components"]["adapter"]["release_files"]["release_manifest"].pop("sha256"))
case("malformed_adapter_bundle_digest", lambda d: d["components"]["adapter"]["provenance"].update(bundle_sha256="sha256:" + "0"*64))
case("malformed_image_sbom_digest", lambda d: d["components"]["adapter"]["runtime_image"].update(sbom_sha256="not-a-sha"))
print("lock_tamper_tests=pass")
PY
# secret and forbidden content scan (split patterns so this script does not self-match)
# `private_key_jwt` is standard protocol vocabulary, so only flag an inline
# JWT-like value assigned to it rather than the term itself.
if grep -rEn 'clientsecret''_info|clientSecret''File|secret''File|\.sec''ret\b|BEGIN (RSA |EC |OPENSSH )?PRIVATE ''KEY|private_key''_jwt[^[:alnum:]_]*[:=][^[:alnum:]_]*eyJ' --include='*.yml' --include='*.j2' --include='*.py' --include='*.md' roles playbooks docs README.md; then
  echo "secret-scan: forbidden secret pattern found" >&2; exit 1
fi
echo "secret_scan=pass"
# archive build, safe extraction, and forbidden content check
mkdir -p "$tmp/build/provisioning"
tar -C "$ROOT" --exclude=.git --exclude=.paperclip --exclude=.paperclip-repositories --exclude=vault.yml --exclude=inventory.yml --exclude=collections --exclude=.ansible --exclude='roles/geerlingguy.*' --exclude='roles/nginxinc.*' --exclude=__pycache__ --exclude='*.pyc' -cf - . | tar -C "$tmp/build/provisioning" -xf -
tar --sort=name --mtime='UTC 2026-01-01' --owner=0 --group=0 --numeric-owner -czf "$tmp/provisioning.tar.gz" -C "$tmp/build" provisioning
$PYTHON roles/podman_environment/files/safe_extract.py --archive "$tmp/provisioning.tar.gz" --dest "$tmp/extract" --top provisioning --no-chown
test -f "$tmp/extract/provisioning/components.lock.yml"
if find "$tmp/extract" \( -name vault.yml -o -name inventory.yml -o -name '*.retry' \) | grep -q .; then
  echo "archive contains forbidden operator files" >&2; exit 1
fi
echo "archive_checks=pass"
if ! (cd /tmp && ansible-galaxy collection list community.general 2>/dev/null | grep -q 'community.general'); then
  echo "collection_visibility=fail pinned collections are not visible from a delegated cwd" >&2
  exit 1
fi
echo "collection_visibility=pass"
$PYTHON tests/requirements_pinning_test.py
$PYTHON tests/publication_gate_test.py
$PYTHON scripts/publication_tree_scan.py --root .
$PYTHON tests/publication_tree_scan_test.py
$PYTHON tests/runtime_tool_verification_test.py
$PYTHON tests/company_export_bootstrap_test.py
$PYTHON tests/company_export_cli_test.py
$PYTHON tests/instruction_bundle_verification_test.py
$PYTHON tests/disabled_features_test.py
$PYTHON tests/tampered_mirror_fixture_test.py
$PYTHON tests/cosign_legacy_compat_test.py
$PYTHON tests/activation_bind_test.py
$PYTHON tests/rollback_test.py
$PYTHON tests/restricted_egress_test.py
$PYTHON tests/restricted_egress_render_test.py
$PYTHON tests/integrated_mcp_bridge_test.py
$PYTHON tests/declarative_realms_schema_test.py
$PYTHON tests/declarative_realms_wiring_test.py
$PYTHON tests/model_access_contract_test.py
$PYTHON tests/model_enrollment_test.py
$PYTHON tests/model_routing_extension_test.py
$PYTHON tests/gateway_credential_resolution_test.py
$PYTHON tests/ansible_assert_jinja_test.py
$PYTHON tests/model_routing_qualification_test.py
$PYTHON tests/model_canary_runner_test.py
$PYTHON tests/production_rollout_package_test.py
$PYTHON tests/agentgateway_llm_routing_test.py
$PYTHON tests/agentgateway_trust_bundle_test.py
$PYTHON tests/realm_stream_contract_test.py
$PYTHON tests/helper_contract_test.py
$PYTHON tests/controller_local_path_test.py
$PYTHON tests/verify_profile_a_token_argv_test.py
$PYTHON tests/company_skills_test.py
$PYTHON tests/github_review_governance_test.py
$PYTHON tests/gap11_acceptance_test.py
$PYTHON tests/paperclip_adapter_models_test.py
$PYTHON tests/pre_v1_gate_test.py
sh tests/run-cross-repo-acceptance.sh
$PYTHON scripts/verify_profile_a.py --self-test
$PYTHON scripts/verify_state.py --self-test
echo "host_free_checks=pass"
