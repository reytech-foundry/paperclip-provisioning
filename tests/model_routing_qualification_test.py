#!/usr/bin/env python3
"""Task 5 host-free checks for fixed canary fixtures and documentation homes."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANARY = ROOT / "tests" / "fixtures" / "model_routing" / "canary"


def load(name):
    return json.loads((CANARY / name).read_text(encoding="utf-8"))


def main():
    manifest = load("manifest.json")
    assert manifest["schema"] == "paperclip-provisioning-real-canary-manifest/v1"
    assert manifest["synthetic_only"] is True
    assert manifest["tool_execution"] is False
    assert manifest["external_retrieval"] is False
    assert manifest["real_paperclip_data"] is False
    limits = manifest["limits"]
    assert limits["max_input_tokens_per_request"] == 1024
    assert limits["max_output_tokens_per_request"] == 256
    assert limits["max_upstream_attempts_per_provider"] == 12
    assert limits["max_upstream_attempts_total"] == 24
    assert limits["auxiliary_provider_calls_allowed"] == 0

    fixtures = manifest["fixtures"]
    assert set(fixtures) == {
        "expected-shapes.json",
        "prompt-basic.json",
        "prompt-post-migration.json",
        "prompt-stream.json",
        "prompt-tool.json",
        "tool-schema.json",
    }
    for name, meta in fixtures.items():
        path = ROOT / meta["path"]
        data = path.read_bytes()
        assert len(data) == meta["bytes"], name
        assert hashlib.sha256(data).hexdigest() == meta["sha256"], name
        assert len(data) <= 1024, f"fixture exceeds byte-level input bound: {name}"
        json.loads(data.decode("utf-8"))

    identities = {item["id"]: item for item in manifest["identities"]}
    assert set(identities) == {"synthetic-architect", "synthetic-executor"}
    assert identities["synthetic-architect"]["alias"] == "architect"
    assert identities["synthetic-architect"]["provider"] == "moonshot"
    assert identities["synthetic-architect"]["upstream_model"] == "kimi-k3.1-pro"
    assert identities["synthetic-executor"]["alias"] == "default"
    assert identities["synthetic-executor"]["provider"] == "deepseek"
    assert identities["synthetic-executor"]["upstream_model"] == "deepseek-flash"

    requests = manifest["requests"]
    counts = {"moonshot": 0, "deepseek": 0}
    ids = set()
    phases = set()
    for item in requests:
        assert item["id"] not in ids
        ids.add(item["id"])
        phases.add(item["phase"])
        assert item["path"] == "/v1/chat/completions"
        assert item["method"] == "POST"
        assert item["max_output_tokens"] <= 256
        assert item["expected_gateway_requests"] == 1
        assert item["expected_upstream_attempts"] == 1
        ident = identities[item["identity"]]
        assert item["alias"] == ident["alias"]
        assert item["provider"] == ident["provider"]
        assert item["upstream_model"] == ident["upstream_model"]
        assert item["prompt_fixture"] in fixtures
        if item["tools"]:
            assert item.get("tool_schema_fixture") == "tool-schema.json"
        counts[item["provider"]] += item["expected_upstream_attempts"]
    assert {"canary", "renewal", "post_migration"} <= phases
    assert any(r["stream"] for r in requests)
    assert any(r["tools"] for r in requests)
    assert any(r["phase"] == "renewal" for r in requests)
    assert any(r["phase"] == "post_migration" for r in requests)
    assert counts == {"moonshot": 6, "deepseek": 6}
    assert sum(counts.values()) == 12 <= 24
    assert all(v <= 12 for v in counts.values())
    assert manifest["attempt_accounting"]["per_provider_expected"] == counts
    assert manifest["attempt_accounting"]["total_expected"] == 12

    docs = {
        "model-routing-requirements.md": ["Pinned components", "Keycloak prerequisites", "Gateway and provider prerequisites", "OpenCode prerequisites", "Host and qualification prerequisites"],
        "model-routing-operator-guide.md": ["Migration", "Rollback", "Upgrade", "Troubleshooting"],
        "model-routing-extension-guide.md": ["extension", "Rollback", "default", "real-provider", "path allowlist"],
        "model-routing-acceptance.md": ["Acceptance checks", "Evidence contents", "Failure categories"],
    }
    for name, needles in docs.items():
        text = (ROOT / "docs" / name).read_text(encoding="utf-8")
        assert len(text) > 1500, name
        low = text.lower()
        for needle in needles:
            assert needle.lower() in low, f"{name} missing {needle}"
        if name != "model-routing-requirements.md":
            assert "model-routing-requirements.md" in text, f"{name} lacks requirements link"
        if name != "model-routing-operator-guide.md":
            assert "model-routing-registry.yml" in text, f"{name} lacks registry link"
        if name != "model-routing-requirements.md":
            pass
    registry = (ROOT / "docs" / "model-routing-registry.yml").read_text(encoding="utf-8")
    for needle in ("agentgateway/specialist", "agentgateway/default", "example-large-model", "example-default-model", "/v1/models", "/v1/chat/completions", "llm.infer", "api_key_env", "example_api_key"):
        assert needle in registry, needle
    glossary = (ROOT / "docs" / "glossary.md").read_text(encoding="utf-8").lower()
    for term in (
        "managed model alias", "inventory ownership", "export package ownership",
        "convention over mapping", "executor role", "specialized model role",
        "model grant matrix", "authorized aliases", "selected alias",
        "allowed gateway path", "llm scope", "mcp profile-a",
        "llm token profile", "gateway provider credential",
        "structure-only company export", "instruction-bundle verification",
        "runtime tool manifest", "tool-release promotion pipeline", "review governance",
    ):
        assert term in glossary, f"glossary missing {term}"
    assert (ROOT / "docs" / "adr" / "0003-agentgateway-exact-model-routing.md").exists()
    operations = (ROOT / "docs" / "operations.md").read_text(encoding="utf-8")
    for target in ("model-routing-operator-guide.md", "model-routing-requirements.md", "model-routing-extension-guide.md", "model-routing-acceptance.md"):
        assert target in operations, target

    secret_pattern = re.compile(r"sk-[A-Za-z0-9]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}")
    for path in list((ROOT / "docs").rglob("*")) + list(CANARY.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not secret_pattern.search(text), f"possible secret material in {path.relative_to(ROOT)}"
    print("model_routing_qualification=pass manifest_sha256=" + hashlib.sha256((CANARY / "manifest.json").read_bytes()).hexdigest())
    print("docs_completeness=pass canary_manifest_attempts=12 per_provider=moonshot:6,deepseek:6")


if __name__ == "__main__":
    main()
