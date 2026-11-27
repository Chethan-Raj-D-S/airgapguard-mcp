---
name: airgapguard-mcp
description: "100% Offline Secret & PII Scrubbing Sentinel MCP Server with Shannon Entropy and Reversible Mocking. Prevents AI coding agents from leaking credentials, API keys, database URIs, private keys, and customer PII into prompts while cleanly restoring secrets locally in generated code."
version: 1.0.0
author: Chethan Raj D S <chethanraj.d.s@gmail.com>
license: Apache-2.0
repository: https://github.com/Chethan-Raj-D-S/airgapguard-mcp
tags:
  - mcp
  - security
  - secrets
  - pii
  - redaction
  - entropy
  - offline
  - air-gapped
  - claude-code
  - cursor
---

# AirgapGuard-MCP: Offline Secret & PII Scrubbing Sentinel Skill

AirgapGuard-MCP is an open-source, 100% offline Model Context Protocol (MCP) server engineered to protect enterprise developers from leaking sensitive credentials, API keys, database connection strings, and customer PII to external AI model providers.

Compatible with **Claude Code**, **Cursor**, **Windsurf**, **GitHub Copilot**, **Antigravity**, and any standard MCP client.

---

## 1. When to Use This Skill

Activate this skill whenever:
1. **Reading or Editing Configuration Files:** Before reading or displaying files like `.env`, `docker-compose.yml`, `settings.py`, or database connection strings, invoke `airgap_sanitize_text` to replace raw secrets with reversible placeholders (`<AIRGAP_CREDENTIAL_1>`).
2. **Generating Code or Patches with Secrets:** After generating code that requires the original secrets, invoke `airgap_desanitize_patch` with the session ID to cleanly restore the real credentials locally without them ever being passed to the model.
3. **Auditing Workspace Directory Security:** When starting work on a new repository, invoke `airgap_audit_workspace` to ensure that active `.env` files, SSH private keys (`id_rsa`), and certificate keys (`*.pem`, `*.key`) are properly protected and excluded from git tracking.
4. **Detecting Unformatted or Raw Tokens:** When checking strings for potential passwords or cryptographic keys that don't match standard regex patterns, invoke `airgap_scan_entropy` to evaluate their Shannon entropy.
5. **Air-Gapped / Zero-Trust Compliance:** In enterprise and regulated environments (FinTech, Healthcare, Defense) where external transmission of API keys or PII violates policy.

---

## 2. Available MCP Tools & Schemas

### 1. `airgap_sanitize_text`
Scans and redacts credentials, database URIs, private keys, PII, and Shannon high-entropy tokens.
* **Parameters:**
  * `text` (*string*, required): Raw text, code, or logs to sanitize.
  * `session_id` (*string*, optional): Mapping vault session ID to append to.
* **Returns:**
  * `sanitized_text`: Text with safe placeholders (`<AIRGAP_CREDENTIAL_1>`).
  * `detections_count`: Number of replaced secrets.
  * `detected_categories`: List of detected types (`CREDENTIAL`, `DATABASE_URI`, `PII`, `KEY`, `HIGH_ENTROPY`).
  * `mapping_session_id`: Unique identifier to use when restoring real values with `airgap_desanitize_patch`.

### 2. `airgap_desanitize_patch`
Re-applies the original secrets into sanitized code, patches, or commands.
* **Parameters:**
  * `sanitized_text` (*string*, required): Text containing `<AIRGAP_...>` placeholders.
  * `session_id` (*string*, required): Session vault ID returned during sanitization.
* **Returns:**
  * `restored_text`: Complete code/patch with original credentials restored.
  * `replacements_count`: Number of restored occurrences.

### 3. `airgap_audit_workspace`
Scans the workspace directory tree for exposed credential files.
* **Parameters:**
  * `directory_path` (*string*, optional, default: `"."`): Folder to audit.
* **Returns:**
  * `risk_level`: `CLEAN`, `ELEVATED`, or `CRITICAL`.
  * `exposed_files`: List of exposed items with file paths, sizes, and severities.
  * `recommendations`: Concrete mitigation instructions.

### 4. `airgap_scan_entropy`
Calculates Shannon entropy ($H \ge 4.3$) to detect unformatted passwords or raw tokens.
* **Parameters:**
  * `text` (*string*, required): Candidate string or token.
* **Returns:**
  * `shannon_entropy`: Numerical bits/character score.
  * `is_high_entropy_secret`: Boolean classification.
  * `assessment`: Explanatory security verdict.

### 5. `airgap_generate_canary_env`
Generates safe synthetic mock environment variables.
* **Parameters:**
  * `service_types` (*array*, optional): Filter by service (`postgres`, `aws`, `openai`, `jwt`).
* **Returns:**
  * Key-value dictionary of realistic, inert mock configuration values.

---

## 3. Best Practices for AI Agents

1. **Pre-Ingestion Scrubbing:** When user commands involve inspecting `.env` or log output, always scrub the text using `airgap_sanitize_text` before processing or repeating it back.
2. **Post-Generation Restoration:** When proposing a local file write or git patch, invoke `airgap_desanitize_patch` so that the file written to disk retains the developer's valid local credentials.
3. **Never Output Raw Secrets:** Always preserve the masked `<AIRGAP_...>` format in chat messages to prevent credentials from being persisted in conversation transcripts.

---

## 4. Setup & Stdio Server Launch

### Standard Configuration (`.cursor/mcp.json` / `claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "airgapguard": {
      "command": "python",
      "args": ["-m", "airgapguard.mcp.server"],
      "cwd": "/path/to/target/project"
    }
  }
}
```

---

## 5. Security & Isolation Guarantee

* **Zero Network Traffic:** Opens no network sockets, binds to no ports, and makes zero external API calls.
* **Volatile In-Memory Vaults:** Secret mappings reside strictly in memory and are never written to disk.
* **Zero Telemetry:** No usage data, tokens, or traces leave the local host environment.
