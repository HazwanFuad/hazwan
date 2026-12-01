# MedCare CRM Migration: Project Rules (Documentation Copy)

> **Note:** This file is for reference only. Claude Code loads `CLAUDE.md` automatically, but it does **not** load `CLAUDE2.md`. To change how Claude behaves on this project, edit [CLAUDE.md](CLAUDE.md). This copy explains each rule and why it exists, for the people working on the migration.

---

## 1. Overview

| Item | Value |
|---|---|
| Application | MedCare CRM |
| Legacy version | `v5.7.2-legacy` |
| Legacy source | `legacy-project/training/` |
| Legacy runtime | PHP 5.6, MySQL 5.7 / MariaDB 12 |
| Migration target | `migrated/` |
| Target runtime | PHP 8.3, `declare(strict_types=1);`, PDO |

The goal is to move the legacy PHP 5.6 codebase to PHP 8.3 and keep its behaviour the same, while closing the security and compliance gaps found in the legacy code.

---

## 2. Database Setup

Each trainee has their own database user and a pair of databases:

| Purpose | Database name | User |
|---|---|---|
| Legacy (reference) | `medcare_legacy_XX` | `traineeXX` |
| Migration target | `medcare_php8_XX` | `traineeXX` |

`XX` is the trainee number.

**Never connect as `root`.** Each trainee account can reach only its own databases, so one trainee's mistake cannot affect anyone else. Using `root` would remove that protection.

---

## 3. Security & Compliance Rules

These rules apply to every change. A change that breaks one of them is not done.

### 3.1 Multi-Tenant Isolation

Every SQL query on the following tables **must** filter on `tenant_id`:

- `patients`
- `appointments`
- `invoices`
- `payments`
- `audit_logs`

Any `OR` condition must be wrapped in parentheses so that the tenant filter applies to all of it.

```sql
-- WRONG: AND binds tighter than OR, so the second branch ignores the tenant
SELECT * FROM patients
WHERE tenant_id = :tenant_id AND name LIKE :q OR email LIKE :q;

-- RIGHT
SELECT * FROM patients
WHERE tenant_id = :tenant_id AND (name LIKE :q OR email LIKE :q);
```

**Why:** without the parentheses, one clinic's users can see another clinic's patient, billing, or audit records. In a medical system that is a serious data breach.

### 3.2 PCI DSS & PII Protection

Never put any of the following in prompts, log output, or test output:

- Raw payment card numbers (PAN)
- `national_id` values
- Any other personal data that has not been redacted

If a logger call writes out a whole request or record, fix it to log only the fields it needs, with sensitive values masked (for example, only the last 4 digits of a card).

**Why:** PCI DSS forbids storing or exposing full card numbers outside the systems approved for them. Log files, AI prompts, and CI test output are not approved, and data copied there is hard to remove later.

### 3.3 Database Access

- Use **PDO prepared statements** for all queries. Never build SQL by joining strings together.
- Set `PDO::ATTR_EMULATE_PREPARES => false` so the database itself prepares the statements.
- Wrap every write that touches more than one table in a transaction:

```php
$pdo->beginTransaction();
try {
    // insert invoice ...
    // insert payment ...
    $pdo->commit();
} catch (\Throwable $e) {
    $pdo->rollBack();
    throw $e;
}
```

**Why:** prepared statements prevent SQL injection, and native prepares keep column types correct under `strict_types`. Transactions stop a failure halfway through from leaving, for example, an invoice with no matching payment.

---

## 4. Engineering & Review Discipline

| Rule | What it means in practice |
|---|---|
| Cite `file:line` | Every finding points to an exact place in the code, e.g. `src/Billing/Invoice.php:142`. |
| Separate finding types | Reports have three separate sections: **Confirmed Findings** (checked in the code), **Hypotheses** (likely but not yet checked), and **Missing Requirements** (gaps in the spec). |
| Separate commits | PHP 8.3 compatibility fixes (removed functions, type errors, deprecations) go in different commits from structural refactoring. This keeps each diff easy to review and easy to revert. |
| Honest results | Do not say tests or static analysis passed unless they were actually run and the output was seen. If something was skipped, say so. |

---

## 5. Quick Checklist Before Submitting a Change

- [ ] Every query on a tenant-scoped table filters on `tenant_id`, and every `OR` is in parentheses
- [ ] No card numbers, `national_id`, or unmasked personal data in logs, prompts, or test output
- [ ] All SQL uses PDO prepared statements with emulated prepares turned off
- [ ] Writes to more than one table are inside a transaction
- [ ] The file starts with `declare(strict_types=1);`
- [ ] Findings cite `file:line` and are sorted into confirmed / hypothesis / missing requirement
- [ ] PHP 8.3 compatibility fixes and refactoring are in separate commits
- [ ] Test and static analysis results are reported as they actually ran
