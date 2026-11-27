"""Interactive demonstration of AirgapGuard-MCP offline secret scrubbing."""
import json
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from airgapguard.core.entropy import calculate_shannon_entropy
from airgapguard.core.sanitizer import SecretSanitizer


def main():
    print("=" * 80)
    print("🛡️ AirgapGuard-MCP: Offline Secret & PII Scrubbing Sentinel Live Demo")
    print("=" * 80)

    sanitizer = SecretSanitizer(enable_entropy=True)

    dirty_payload = (
        "# Production Environment Config\n"
        "DATABASE_URL=postgresql://db_admin:P@ssw0rd987654@prod-cluster.aws.internal:5432/main_db\n"
        "OPENAI_API_KEY=sk-proj-prodApiKey1234567890123456789012345678901234567890\n"
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "ADMIN_EMAIL=security-lead@enterprise.com\n"
        "CUSTOM_SECRET=qZ8$vL2#mP9!xK4@wT7^bN1*\n"
    )

    print("\n" + "-" * 40)
    print("1. ORIGINAL SENSITIVE INPUT")
    print("-" * 40)
    print(dirty_payload)

    print("-" * 40)
    print("2. REVERSIBLE SANITIZATION")
    print("-" * 40)
    san_res = sanitizer.sanitize(dirty_payload)
    print(f"Session ID: {san_res.mapping_session_id}")
    print(f"Detections: {san_res.detections_count} (Categories: {', '.join(san_res.detected_categories)})")
    print(f"Execution Latency: {san_res.elapsed_ms}ms\n")
    print(san_res.sanitized_text)

    print("-" * 40)
    print("3. LOCAL ROUND-TRIP DESANITIZATION")
    print("-" * 40)
    # Simulate an AI agent creating a patch
    agent_output = f"# AI-Generated Code Improvement\n{san_res.sanitized_text}"
    desan_res = sanitizer.desanitize(agent_output, session_id=san_res.mapping_session_id)
    print(f"Restored Replacements: {desan_res.replacements_count} ({desan_res.elapsed_ms}ms)\n")
    print(desan_res.restored_text)

    print("-" * 40)
    print("4. SHANNON ENTROPY ASSESSMENT")
    print("-" * 40)
    token = "qZ8$vL2#mP9!xK4@wT7^bN1*"
    ent = calculate_shannon_entropy(token)
    print(f"Candidate: {token}")
    print(f"Shannon Entropy: {ent} bits/char (Threshold: 4.3)")
    print(f"Verdict: {'High-Entropy Secret / Key' if ent >= 4.3 else 'Low-Entropy String'}")

    print("\n✅ AirgapGuard-MCP demo completed successfully.")


if __name__ == "__main__":
    main()
