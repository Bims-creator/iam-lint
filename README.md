# iam-lint

Static analysis for AWS IAM policy documents. Catches least-privilege
violations, such as wildcard grants and unrestricted `iam:PassRole`,
before they reach production.

## Install

```bash
pip install iam-lint
```

Requires Python 3.9 or later.

## Usage

### CLI

```bash
iam-lint scan policy.json
```

```
[HIGH] [WILDCARD_ACTION] statement 0: Action includes "*", granting every action.
[HIGH] [WILDCARD_RESOURCE] statement 0: Resource includes "*", applying account-wide.
[CRITICAL] [FULL_ADMIN_ACCESS] statement 0: Action and Resource are both "*", granting unrestricted admin access.
```

Exits with code `1` if any findings are reported, `0` otherwise, so you can
use it as a policy gate in CI. Add `--format json` for machine-readable
output. It scans one policy file per run.

### In CI (GitHub Actions)

This step fails the build if any policy file under `policies/` has a finding:

```yaml
- name: Lint IAM policies
  run: |
    pip install iam-lint
    status=0
    for f in policies/*.json; do
      iam-lint scan "$f" || status=1
    done
    exit $status
```

### As a library

```python
from iam_lint import lint_policy

policy = {
    "Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"}
    ]
}

for finding in lint_policy(policy):
    print(finding)
```

## Rules

| Rule | Severity | Detects |
|---|---|---|
| `FULL_ADMIN_ACCESS` | critical | Wildcard `Action` and `Resource` together in one statement |
| `PRIVILEGE_ESCALATION_RISK` | critical | Actions like `iam:CreateAccessKey`, `iam:AttachUserPolicy`, `iam:PutUserPolicy`, or `sts:AssumeRole` granted without a resource restriction |
| `WILDCARD_PRINCIPAL` | critical | Trust/resource-based policy `Principal` is `"*"` or includes it, which grants access to anyone |
| `WILDCARD_ACTION` | high | `Action` includes `"*"`, granting every action |
| `WILDCARD_RESOURCE` | high | `Resource` includes `"*"`, applying account-wide |
| `PASSROLE_UNRESTRICTED` | high | `iam:PassRole` not restricted to a specific role ARN |
| `MISSING_MFA_CONDITION` | medium | Sensitive actions allowed without requiring `aws:MultiFactorAuthPresent` |

## Where this came from

I used these rules to audit the IAM checks in Prowler and found a gap: nothing
flagged sensitive actions granted without an MFA condition. The write-up is
here: [I audited Prowler's 48 IAM checks against a linter I built, and found a real gap](https://dev.to/bimscreator/i-audited-prowlers-48-iam-checks-against-a-linter-i-built-and-found-a-real-gap-1h0c).

## Status

Early development (0.1.0). The scanning engine and CLI work. Rules and
output may change between releases.

## Development

```bash
git clone https://github.com/Bims-creator/iam-lint.git
cd iam-lint
python -m venv venv
source venv/bin/activate   # on Windows: venv\Scripts\activate
pip install -e ".[dev]"
pytest -v
```

## License

MIT
