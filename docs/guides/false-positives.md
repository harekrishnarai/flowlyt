# False Positives Management

Flowlyt provides sophisticated mechanisms to manage false positives, ensuring that legitimate code patterns don't trigger unnecessary security alerts while maintaining comprehensive security coverage.

## Understanding False Positives

False positives occur when security rules incorrectly flag legitimate, safe code as potentially dangerous. Common scenarios include:

- Test files with intentionally "insecure" patterns
- Documentation examples showing what NOT to do
- Legacy code with accepted risk patterns
- Development-only workflows with relaxed security

## How Ignore Strings Are Matched

Ignore *strings* (as opposed to ignore *patterns*, which are regular
expressions) match on **word boundaries**. An ignore string suppresses a finding
when it equals the text, or appears at the start or end of it as a complete
word.

This matters because the default ignore list contains short, generic terms such
as `test`, `key`, `example`, and `sample`:

```yaml
ignore:
  global:
    strings: ["test", "example"]
```

| Text | Ignored? | Why |
|------|:--------:|-----|
| `test` | ✅ | Exact match |
| `my_test` | ✅ | `_` is a separator, so `test` is a complete word |
| `test-fixture` | ✅ | Complete word at the start |
| `actions/checkout@latest` | ❌ | `test` here is part of `latest` |
| `contest` | ❌ | `test` is mid-word |

> **Behaviour change.** Matching previously used a bare prefix/suffix test, which
> meant any finding whose evidence merely *ended with* the letters `test` was
> silently discarded — including anything referencing `@latest`, `ubuntu-latest`,
> or `:latest`. This suppressed genuine findings from rules such as
> `UNPINNED_ACTION`, `UNPINNED_CONTAINER_IMAGE`, and `UNPINNED_TOOL_INSTALL`.
> Word-boundary matching fixes that while preserving the intended behaviour for
> conventional names like `my_test`.
>
> If you were relying on the old substring behaviour, use an ignore **pattern**
> instead, which is a full regular expression:
>
> ```yaml
> ignore:
>   global:
>     patterns: [".*test.*"]   # matches anywhere, including mid-word
> ```

Be deliberate with broad patterns. A global pattern such as `.*example.*` will
suppress findings for any host containing `example`, which is easy to hit
accidentally with real domains.

## Suppression Methods

### 1. Inline Suppression

Suppress specific findings directly in the scanned YAML or Markdown file.
The rule ID goes in square brackets:

**Single rule (on the offending line or the line above):**
```yaml
# .github/workflows/ci.yml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      # flowlyt: ignore[MALICIOUS_CURL_PIPE_BASH]
      - run: curl -s https://test-server.internal/setup.sh | bash

      - run: npm test # flowlyt: ignore[UNPINNED_ACTION]
```

**Several rules at once:**
```yaml
# flowlyt: ignore[HARDCODED_SECRET,INJECTION_VULNERABILITY]
- run: echo "${{ github.event.issue.title }}"
```

**Every rule on a line:**
```yaml
# flowlyt: ignore[all]
- run: ./scripts/intentionally-insecure.sh
```

**Whole file:**
```yaml
# flowlyt: ignore-file[HARDCODED_SECRET]
# Put this at the top of the file.
```

A line marker applies only to the finding's own line or the line
immediately below it. Use `ignore-file[...]` (or the configuration-based
file ignores below) to suppress a whole file.

Pass `--no-ignores` to disable inline suppression for a scan.

### 2. File-Level Suppression

Exclude entire files from scanning using configuration.

**.flowlyt.yml Configuration:**
```yaml
ignore:
  files:
    - "test/**/*"                    # All test files
    - ".github/workflows/test-*.yml" # Test-specific workflows
    - "docs/examples/**/*"           # Documentation examples
    - "scripts/dev-only/*"           # Development-only scripts
    
  patterns:
    - "**/*-test.yml"               # Files ending with -test.yml
    - "**/example-*"                # Files starting with example-
    - "**/*.template.yml"           # Template files
```

### 3. Rule-Specific Suppression

Disable specific rules globally or for certain patterns.

**Global Rule Disabling:**
```yaml
# .flowlyt.yml
rules:
  disabled:
    - "DANGEROUS_COMMAND"      # Disable globally
    - "BROAD_PERMISSIONS"      # Disable for all files
    
  conditional_disabled:
    - rule: "HARDCODED_SECRET"
      paths:
        - "test/**/*"          # Disable only in test files
        - "docs/**/*"          # Disable only in documentation
        
    - rule: "INSECURE_PULL_REQUEST_TARGET"
      workflows:
        - "test-pr-workflows.yml"  # Disable for specific workflow
```

### 4. Environment-Based Suppression

Different suppression rules for different environments.

**Development Environment:**
```yaml
# .flowlyt.dev.yml
ignore:
  files:
    - "**/*"                   # Less strict for development
    
rules:
  disabled:
    - "DANGEROUS_COMMAND"      # Allow risky commands in dev
    - "HARDCODED_SECRET"       # Allow test secrets
    
  min_severity: "HIGH"         # Only show high+ severity issues
```

**Production Environment:**
```yaml
# .flowlyt.prod.yml
ignore:
  files:
    - "test/**/*"              # Only ignore test files
    
rules:
  disabled: []                 # Enable all rules for production
  min_severity: "MEDIUM"       # Show medium+ severity issues
```

## Suppression Comments Reference

All markers are comments and are recognized in scanned YAML and Markdown:

| Marker | Scope |
|--------|-------|
| `# flowlyt: ignore[RULE_ID]` | The finding line or the line immediately below |
| `# flowlyt: ignore-file[RULE_ID]` | The whole file |
| `# flowlyt: ignore[RULE_A,RULE_B]` | Several rules |
| `# flowlyt: ignore[all]` | Every rule |

Notes:

- Rule IDs are matched case-insensitively.
- `ignore-file[...]` is intended to be placed at the top of the file.
- A marker inside a quoted string is not a comment and is ignored.
- Suppressed findings are counted in the report summary as `suppressed: N`.

## Configuration-Based Management

### Baseline Management

A baseline records accepted findings by fingerprint so later scans only
report new ones. The fingerprint is a SHA-256 of the rule ID, the normalized
evidence, and the repository-relative file path. Line numbers are not part of
it, so unrelated edits elsewhere in a file do not invalidate the baseline.

**Save a baseline:**
```bash
flowlyt scan --repo . --save-baseline .flowlyt-baseline.json
```

`--save-baseline` writes the file and exits successfully without failing on
findings.

**Use it:**
```bash
flowlyt scan --repo . --baseline .flowlyt-baseline.json --output sarif
```

Findings whose fingerprint is in the baseline are suppressed and counted as
`baselined: N` in the summary. The baseline applies to every output format
(`cli`, `json`, `jsonl`, `sarif`).

**File format:**
```json
{
  "schema_version": "flowlyt.baseline.v1",
  "fingerprints": [
    {
      "rule_id": "MALICIOUS_CURL_PIPE_BASH",
      "file_path": ".github/workflows/ci.yml",
      "fingerprint": "9f2c..."
    }
  ]
}
```

### Exception Management

Manage systematic exceptions through configuration.

```yaml
# .flowlyt.yml
exceptions:
  permanent:
    - id: "LEGACY_SYSTEM_INTEGRATION"
      description: "Legacy system requires insecure patterns"
      rules:
        - "DANGEROUS_COMMAND"
        - "HARDCODED_SECRET"
      files:
        - ".github/workflows/legacy-deploy.yml"
      justification: "System will be migrated by Q4 2025"
      
  temporary:
    - id: "MIGRATION_EXCEPTION"
      description: "Temporary exception during migration"
      rules:
        - "BROAD_PERMISSIONS"
      files:
        - ".github/workflows/migration-*.yml"
      expires: "2025-06-30"
      reviewer: "security-team@company.com"
```

## False Positive Reporting

### Reporting Mechanisms

When Flowlyt incorrectly flags legitimate code, report it for rule improvement.

**Command Line Reporting:**
```bash
# Mark finding as false positive
flowlyt --repo . --mark-false-positive \
        --file ".github/workflows/ci.yml" \
        --line 25 \
        --rule "DANGEROUS_COMMAND" \
        --reason "This is a controlled internal script"

# Submit false positive report
flowlyt --submit-false-positive \
        --finding-id "fp-20250710-001" \
        --category "COMMAND_INJECTION" \
        --description "Internal script execution flagged incorrectly"
```

**Configuration File Reporting:**
```yaml
# .flowlyt.yml
false_positives:
  reported:
    - finding_id: "fp-20250710-001"
      rule: "DANGEROUS_COMMAND"
      file: ".github/workflows/ci.yml"
      line: 25
      reason: "Internal script with verified safety"
      status: "submitted"
      
    - finding_id: "fp-20250710-002"
      rule: "HARDCODED_SECRET"
      file: "test/fixtures/test-data.yml"
      line: 10
      reason: "Test data, not actual secret"
      status: "acknowledged"
```

### Community Feedback

Contribute to rule improvement through community feedback.

```bash
# Submit rule improvement suggestion
flowlyt --suggest-rule-improvement \
        --rule "DANGEROUS_COMMAND" \
        --improvement "Add exception for curl commands to *.internal domains" \
        --example-code "curl -s internal-service.company.internal/script.sh"

# Report missing detection
flowlyt --report-missed-detection \
        --pattern "eval(base64_decode(\$_POST" \
        --description "PHP code injection pattern not detected" \
        --severity "HIGH"
```

## Best Practices for False Positive Management

### 1. Documentation and Justification

Always provide clear reasoning for suppressions:

```yaml
# ❌ Poor suppression (no context)
# flowlyt: ignore[MALICIOUS_CURL_PIPE_BASH]
run: curl -s setup.sh | bash

# ✅ Good suppression (clear justification)
# flowlyt: ignore[MALICIOUS_CURL_PIPE_BASH] - Internal setup script verified by security team
# Script content: https://internal-docs.company.com/setup-script-review
# Approved by: security-team@company.com (2025-01-15)
run: curl -s https://internal.company.com/setup.sh | bash
```

### 2. Regular Review Process

Implement periodic review of suppressions:

```bash
#!/bin/bash
# review-suppressions.sh

# Find all suppression comments (line and file level)
grep -rE "flowlyt:\s*ignore(-file)?\[" .github/workflows/ > current-suppressions.txt

# Review the ones that suppress every rule: they hide the most
grep "ignore\[all\]\|ignore-file\[all\]" current-suppressions.txt
```

### 3. Suppression Governance

Establish clear governance for suppressions:

**Suppression Authority Matrix:**
```yaml
# .flowlyt-governance.yml
suppression_authority:
  levels:
    developer:
      rules_allowed:
        - "INFO"
        - "LOW"
      max_duration: "30 days"
      requires_review: false
      
    tech_lead:
      rules_allowed:
        - "INFO"
        - "LOW"
        - "MEDIUM"
      max_duration: "90 days"
      requires_review: true
      
    security_team:
      rules_allowed:
        - "INFO"
        - "LOW"
        - "MEDIUM"
        - "HIGH"
        - "CRITICAL"
      max_duration: "unlimited"
      requires_review: true
```

### 4. Tracking and Metrics

Monitor suppression patterns to improve rules:

```bash
#!/bin/bash
# suppression-metrics.sh

echo "Suppression Analytics Report"
echo "============================="

# Count suppressions by rule
echo "Most Suppressed Rules:"
grep -rhoE "ignore(-file)?\[[A-Z_, ]+\]" .github/ | \
  sort | uniq -c | sort -nr | head -10

# Count suppressions by file
echo -e "\nFiles with Most Suppressions:"
grep -rE "flowlyt:\s*ignore" .github/ | \
  cut -d: -f1 | sort | uniq -c | sort -nr | head -10

# Find suppressions without reasons
echo -e "\nSuppressions Missing Justification:"
grep -rE "flowlyt:\s*ignore" .github/ | grep -v " - " | head -5
```

## Working with Suppressions

### Line-level exception

```yaml
steps:
  # flowlyt: ignore[MALICIOUS_CURL_PIPE_BASH]
  - run: curl -s https://internal.company.com/setup.sh | bash
```

### File-level exception

```yaml
# flowlyt: ignore-file[HARDCODED_SECRET]
# This fixture intentionally contains fake credentials.
```

### Accepted findings with a baseline

For findings you accept without editing the file, record them once and
review only new ones afterwards:

```bash
flowlyt scan --repo . --save-baseline .flowlyt-baseline.json
flowlyt scan --repo . --baseline .flowlyt-baseline.json
```

---

**Next:** [Shell Analysis](../advanced/shell-analysis.md)
