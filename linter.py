#!/usr/bin/env python3
"""Network Task Prompt Contract Linter.

Self-contained reducer that lints draft network-task prompts before issuance
for single-artifact compliance, verification-type consistency, public-reviewability,
privacy leakage, and ambiguous scope.

Zero external dependencies. Deterministic output.
"""

import json
import re
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any

# ---------------------------------------------------------------------------
# Severity levels (higher = worse)
# ---------------------------------------------------------------------------

class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

# ---------------------------------------------------------------------------
# Action labels
# ---------------------------------------------------------------------------

ACTIONS = (
    "approve",
    "rewrite_verification",
    "narrow_scope",
    "remove_private_dependency",
    "request_public_artifact",
    "reject_prompt",
)

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class CheckResult:
    check_id: str
    severity: Severity
    action: str
    message: str

@dataclass
class PromptFixture:
    prompt_id: str
    category: str
    title: str
    description: str
    deliverables: list[str]
    evidence_urls: list[str]
    verification_type: str          # "hash", "signature", "link", "manual", "none"
    scope_tags: list[str]
    mentions_proprietary_data: bool
    mentions_login: bool

# ---------------------------------------------------------------------------
# Embedded sanitized fixtures (12+ prompts, 4 categories)
# ---------------------------------------------------------------------------

FIXTURES: list[PromptFixture] = [
    # --- Protocol Development ---
    PromptFixture(
        prompt_id="proto-001",
        category="protocol_development",
        title="Implement X25519 key exchange in relay module",
        description="Add X25519 elliptic-curve key exchange to the relay handshake. Must pass existing test vectors.",
        deliverables=["Single PR adding X25519 to relay/handshake.go"],
        evidence_urls=["https://github.com/example-org/relay/pull/42"],
        verification_type="link",
        scope_tags=["crypto", "relay", "handshake"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),
    PromptFixture(
        prompt_id="proto-002",
        category="protocol_development",
        title="Design multi-signature governance scheme",
        description="Propose a multi-sig scheme and implement a prototype. Also write a security audit report and a migration guide.",
        deliverables=[
            "Design document (PDF)",
            "Prototype implementation (repo)",
            "Security audit report",
            "Migration guide",
        ],
        evidence_urls=["https://notion.so/example/multisig-design-abc123"],
        verification_type="link",
        scope_tags=["governance", "multisig"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),
    PromptFixture(
        prompt_id="proto-003",
        category="protocol_development",
        title="Benchmark TLU synthesis performance",
        description="Run benchmarks on the TLU synthesis module. Submit benchmark results CSV and an analysis PDF and a summary blog post.",
        deliverables=["Benchmark CSV", "Analysis PDF", "Blog post"],
        evidence_urls=["https://internal.corp.dev/benchmarks/tlu"],
        verification_type="hash",
        scope_tags=["performance", "synthesis"],
        mentions_proprietary_data=True,
        mentions_login=True,
    ),

    # --- Ecosystem Growth ---
    PromptFixture(
        prompt_id="eco-001",
        category="ecosystem_growth",
        title="Write onboarding tutorial for wallet plugin",
        description="Create a step-by-step tutorial showing developers how to build a wallet plugin using the SDK.",
        deliverables=["Tutorial markdown file in docs/ directory"],
        evidence_urls=["https://github.com/example-org/docs/pull/17"],
        verification_type="link",
        scope_tags=["docs", "wallet", "onboarding"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),
    PromptFixture(
        prompt_id="eco-002",
        category="ecosystem_growth",
        title="Organize community hackathon",
        description="Plan and run a community hackathon event. Do stuff to help the ecosystem grow.",
        deliverables=["Something hackathon-related"],
        evidence_urls=["https://notion.so/example/hackathon-plan"],
        verification_type="none",
        scope_tags=["community"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),
    PromptFixture(
        prompt_id="eco-003",
        category="ecosystem_growth",
        title="Translate core documentation to Japanese and Korean and Mandarin",
        description="Translate all core documentation into three languages simultaneously.",
        deliverables=[
            "Japanese translation PR",
            "Korean translation PR",
            "Mandarin translation PR",
        ],
        evidence_urls=[
            "https://github.com/example-org/docs/pull/22",
            "https://github.com/example-org/docs/pull/23",
            "https://github.com/example-org/docs/pull/24",
        ],
        verification_type="link",
        scope_tags=["i18n", "docs"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),

    # --- Distribution ---
    PromptFixture(
        prompt_id="dist-001",
        category="distribution",
        title="Set up CDN mirror for release binaries",
        description="Configure a CDN mirror for v2.0 release binaries across three regions.",
        deliverables=["Terraform module configuring CDN distribution"],
        evidence_urls=["https://github.com/example-org/infra/pull/8"],
        verification_type="signature",
        scope_tags=["infra", "cdn", "release"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),
    PromptFixture(
        prompt_id="dist-002",
        category="distribution",
        title="Publish package to internal registry and public registry",
        description="Publish the SDK to our private Artifactory and also to npm. Verify using internal dashboard and public npm page.",
        deliverables=[
            "Published package on internal Artifactory",
            "Published package on npm",
        ],
        evidence_urls=[
            "https://artifactory.internal.corp/sdk-2.0",
            "https://www.npmjs.com/package/example-sdk",
        ],
        verification_type="link",
        scope_tags=["packaging", "npm", "artifactory"],
        mentions_proprietary_data=True,
        mentions_login=True,
    ),
    PromptFixture(
        prompt_id="dist-003",
        category="distribution",
        title="Automate release notes generation",
        description="Create automation to handle release notes. Make it work.",
        deliverables=["Release notes thing"],
        evidence_urls=[],
        verification_type="none",
        scope_tags=["release", "automation"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),

    # --- Infrastructure ---
    PromptFixture(
        prompt_id="infra-001",
        category="infrastructure",
        title="Migrate relay fleet to ARM64 instances",
        description="Migrate the relay fleet from x86 to ARM64. Provide cost comparison and performance report.",
        deliverables=[
            "Terraform PR for ARM64 instance types",
            "Cost comparison spreadsheet",
            "Performance benchmark report",
        ],
        evidence_urls=[
            "https://github.com/example-org/infra/pull/31",
            "https://docs.google.com/spreadsheets/d/xyz",
        ],
        verification_type="link",
        scope_tags=["infra", "arm64", "migration"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),
    PromptFixture(
        prompt_id="infra-002",
        category="infrastructure",
        title="Deploy monitoring dashboard for validator nodes",
        description="Set up Grafana dashboard for validator health metrics. Use internal VPN to access metrics endpoint.",
        deliverables=["Grafana dashboard JSON export"],
        evidence_urls=["https://grafana.internal.corp/d/validator-health"],
        verification_type="link",
        scope_tags=["monitoring", "validators", "grafana"],
        mentions_proprietary_data=True,
        mentions_login=True,
    ),
    PromptFixture(
        prompt_id="infra-003",
        category="infrastructure",
        title="Write runbook for consensus fork recovery",
        description="Document step-by-step procedure for recovering from a consensus fork.",
        deliverables=["Runbook markdown in ops/ directory"],
        evidence_urls=["https://github.com/example-org/ops/pull/5"],
        verification_type="link",
        scope_tags=["ops", "consensus", "runbook"],
        mentions_proprietary_data=False,
        mentions_login=False,
    ),
    PromptFixture(
        prompt_id="infra-004",
        category="infrastructure",
        title="Upgrade K8s cluster and test service mesh",
        description="Upgrade Kubernetes to 1.29 and verify the service mesh still works. Provide upgrade log, smoke test results, and a post-upgrade health report.",
        deliverables=[
            "Upgrade log",
            "Smoke test results",
            "Post-upgrade health report",
        ],
        evidence_urls=["https://internal.k8s.corp/upgrade-log"],
        verification_type="hash",
        scope_tags=["k8s", "service-mesh", "upgrade"],
        mentions_proprietary_data=True,
        mentions_login=True,
    ),
]

# ---------------------------------------------------------------------------
# URL patterns for privacy / gating detection
# ---------------------------------------------------------------------------

_PRIVATE_HOSTNAMES = re.compile(
    r"(:?\.internal\.|\.corp\.|\.vpn\.|\.private\.|10\.\d+\.\d+\.\d+"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|localhost)",
)

_NOTION_DOMAIN = re.compile(r"https?://(?:www\.)?notion\.so/")

_LOGIN_GATED = re.compile(
    r"(?:login|signin|auth|sso|oauth|dashboard\.internal)",
    re.IGNORECASE,
)

_GOOGLE_DOCS = re.compile(r"https?://docs\.google\.com/")

# ---------------------------------------------------------------------------
# Check functions — each returns list[CheckResult]
# ---------------------------------------------------------------------------

def check_single_artifact(prompt: PromptFixture) -> list[CheckResult]:
    if len(prompt.deliverables) > 1:
        return [
            CheckResult(
                check_id="multi_artifact",
                severity=Severity.HIGH,
                action="request_public_artifact",
                message=(
                    f"Prompt requests {len(prompt.deliverables)} deliverables; "
                    "network tasks must target a single artifact."
                ),
            )
        ]
    return []


def check_verification_type(prompt: PromptFixture) -> list[CheckResult]:
    results: list[CheckResult] = []
    if prompt.verification_type == "none":
        results.append(
            CheckResult(
                check_id="verification_missing",
                severity=Severity.HIGH,
                action="rewrite_verification",
                message="No verification type specified; cannot validate completion.",
            )
        )
    has_urls = len(prompt.evidence_urls) > 0
    if prompt.verification_type == "link" and not has_urls:
        results.append(
            CheckResult(
                check_id="verification_mismatch",
                severity=Severity.MEDIUM,
                action="rewrite_verification",
                message="Verification type is 'link' but no evidence URLs provided.",
            )
        )
    if prompt.verification_type == "hash" and has_urls:
        results.append(
            CheckResult(
                check_id="verification_mismatch",
                severity=Severity.MEDIUM,
                action="rewrite_verification",
                message=(
                    "Verification type is 'hash' but evidence URLs are present; "
                    "hash verification should not rely on external links."
                ),
            )
        )
    return results


def check_privacy_leak(prompt: PromptFixture) -> list[CheckResult]:
    results: list[CheckResult] = []
    if prompt.mentions_proprietary_data:
        results.append(
            CheckResult(
                check_id="proprietary_data_risk",
                severity=Severity.CRITICAL,
                action="remove_private_dependency",
                message="Prompt references proprietary or internal-only data.",
            )
        )
    for url in prompt.evidence_urls:
        if _PRIVATE_HOSTNAMES.search(url):
            results.append(
                CheckResult(
                    check_id="private_url",
                    severity=Severity.CRITICAL,
                    action="remove_private_dependency",
                    message=f"Evidence URL points to private/internal host: {url}",
                )
            )
            break
    if prompt.mentions_login:
        results.append(
            CheckResult(
                check_id="login_gated",
                severity=Severity.HIGH,
                action="remove_private_dependency",
                message="Prompt requires login-gated access for evidence.",
            )
        )
    return results


def check_public_url(prompt: PromptFixture) -> list[CheckResult]:
    results: list[CheckResult] = []
    for url in prompt.evidence_urls:
        if _NOTION_DOMAIN.search(url):
            results.append(
                CheckResult(
                    check_id="notion_evidence",
                    severity=Severity.MEDIUM,
                    action="request_public_artifact",
                    message=f"Notion URL used as evidence (not publicly reviewable): {url}",
                )
            )
            break
    for url in prompt.evidence_urls:
        if _GOOGLE_DOCS.search(url):
            results.append(
                CheckResult(
                    check_id="google_docs_evidence",
                    severity=Severity.MEDIUM,
                    action="request_public_artifact",
                    message=f"Google Docs URL used as evidence (may require access): {url}",
                )
            )
            break
    for url in prompt.evidence_urls:
        if _LOGIN_GATED.search(url):
            results.append(
                CheckResult(
                    check_id="login_gated_url",
                    severity=Severity.HIGH,
                    action="remove_private_dependency",
                    message=f"Evidence URL appears login-gated: {url}",
                )
            )
            break
    return results


def check_scope_clarity(prompt: PromptFixture) -> list[CheckResult]:
    results: list[CheckResult] = []
    vague_deliverable = re.compile(
        r"\b(?:something|stuff|thing|items?\s*(?:related)?)\b",
        re.IGNORECASE,
    )
    for d in prompt.deliverables:
        if vague_deliverable.search(d):
            results.append(
                CheckResult(
                    check_id="vague_deliverable",
                    severity=Severity.HIGH,
                    action="narrow_scope",
                    message=f"Vague deliverable: '{d}'",
                )
            )
    vague_desc = re.compile(
        r"\b(?:do stuff|make it work|handle things|deal with|etc\.?)\b",
        re.IGNORECASE,
    )
    if vague_desc.search(prompt.description):
        results.append(
            CheckResult(
                check_id="vague_description",
                severity=Severity.MEDIUM,
                action="narrow_scope",
                message="Description contains vague or ambiguous language.",
            )
        )
    if not prompt.scope_tags or len(prompt.scope_tags) < 2:
        results.append(
            CheckResult(
                check_id="underscoped",
                severity=Severity.LOW,
                action="narrow_scope",
                message="Fewer than 2 scope tags; boundary may be ambiguous.",
            )
        )
    return results


# ---------------------------------------------------------------------------
# Master linter
# ---------------------------------------------------------------------------

ALL_CHECKS = [
    check_single_artifact,
    check_verification_type,
    check_privacy_leak,
    check_public_url,
    check_scope_clarity,
]


def lint_prompt(prompt: PromptFixture) -> list[CheckResult]:
    findings: list[CheckResult] = []
    for fn in ALL_CHECKS:
        findings.extend(fn(prompt))
    return findings


def determine_action(findings: list[CheckResult]) -> str:
    if not findings:
        return "approve"
    if any(f.severity == Severity.CRITICAL for f in findings):
        return "reject_prompt"
    severities = {f.action for f in findings}
    if "rewrite_verification" in severities:
        return "rewrite_verification"
    if "narrow_scope" in severities:
        return "narrow_scope"
    if "remove_private_dependency" in severities:
        return "remove_private_dependency"
    if "request_public_artifact" in severities:
        return "request_public_artifact"
    return "reject_prompt"


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def run() -> dict[str, Any]:
    prompt_results: list[dict[str, Any]] = []
    action_counts: dict[str, int] = {a: 0 for a in ACTIONS}
    single_artifact_violation_count = 0
    verification_mismatch_count = 0
    privacy_leak_risk_count = 0
    public_url_risk_count = 0
    unclear_scope_count = 0

    for p in FIXTURES:
        findings = lint_prompt(p)
        action = determine_action(findings)
        action_counts[action] += 1

        check_ids = {f.check_id for f in findings}
        if "multi_artifact" in check_ids:
            single_artifact_violation_count += 1
        if "verification_missing" in check_ids or "verification_mismatch" in check_ids:
            verification_mismatch_count += 1
        if "proprietary_data_risk" in check_ids or "private_url" in check_ids or "login_gated" in check_ids:
            privacy_leak_risk_count += 1
        if "notion_evidence" in check_ids or "google_docs_evidence" in check_ids or "login_gated_url" in check_ids:
            public_url_risk_count += 1
        if "vague_deliverable" in check_ids or "vague_description" in check_ids or "underscoped" in check_ids:
            unclear_scope_count += 1

        prompt_results.append(
            {
                "prompt_id": p.prompt_id,
                "category": p.category,
                "title": p.title,
                "action": action,
                "findings": [
                    {
                        "check_id": f.check_id,
                        "severity": f.severity.name,
                        "action": f.action,
                        "message": f.message,
                    }
                    for f in sorted(findings, key=lambda x: x.severity, reverse=True)
                ],
            }
        )

    total = len(FIXTURES)
    fail_count = total - action_counts["approve"]

    prioritized_fix_queue = sorted(
        [r for r in prompt_results if r["action"] != "approve"],
        key=lambda r: (
            -max(
                Severity[f["severity"]] for f in r["findings"]
            ).value,
            r["prompt_id"],
        ),
    )

    report = {
        "total_task_prompts": total,
        "pass_count": action_counts["approve"],
        "fail_count": fail_count,
        "single_artifact_violation_count": single_artifact_violation_count,
        "verification_mismatch_count": verification_mismatch_count,
        "privacy_leak_risk_count": privacy_leak_risk_count,
        "public_url_risk_count": public_url_risk_count,
        "unclear_scope_count": unclear_scope_count,
        "action_counts": action_counts,
        "prioritized_prompt_fix_queue": prioritized_fix_queue,
        "all_prompt_results": prompt_results,
    }
    return report


if __name__ == "__main__":
    report = run()
    print(json.dumps(report, indent=2))
