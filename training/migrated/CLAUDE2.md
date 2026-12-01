### Task 1: Sensitive Data & PCI DSS Audit
# MedCare CRM — Plain-Text Sensitive Data Audit (Documentation Only)

> **Status:** Documentation only. Nothing in this file changes code or Claude's behaviour.
> **Scope:** `training/includes/helpers.php`, `training/classes/PatientManager.php`,
> `training/classes/BillingManager.php`, `training/logs/app.log`.
> **Redaction note:** Values from `app.log` are masked here on purpose (per CLAUDE.md rule 2).
> Do not paste the raw values into tickets, chats, or prompts.

---

## 1. Confirmed Findings

### 1.1 `training/includes/helpers.php`

| Line | Data at risk | Issue |
|------|--------------|-------|
| `helpers.php:88-92` | Anything passed in `$context` (national_id, address, card input, clinical notes) | `log_crm_event()` runs `json_encode($context)` (line 90) and appends it to `LOG_FILE` (line 91) with **no redaction or allow-list**. This is the single sink every other leak flows through. |
| `helpers.php:91` | Same as above | `@` suppresses write errors, so failures to log (or log to the wrong place) are silent. |
| `helpers.php:79-80` | Patient notes | If `mcrypt` is missing (always true on PHP ≥ 7.2), `encrypt_note_legacy()` falls back to `base64_encode($plaintext)`. Base64 is encoding, not encryption — the note is effectively stored in plain text. |
| `helpers.php:76` | Patient notes | IV is derived deterministically from the key (`md5(LEGACY_CRYPTO_KEY)`), so identical notes produce identical ciphertext even when mcrypt is present. |

### 1.2 `training/classes/PatientManager.php`

| Line | Data at risk | Issue |
|------|--------------|-------|
| `PatientManager.php:105` | `mrn`, `first_name`, `last_name`, `dob`, `gender`, **`national_id`**, `phone`, `email`, **`address`**, `insurance_provider`, **`insurance_policy_no`** | `log_crm_event('info', 'Patient created', ['payload' => $data])` writes the **entire raw form payload** to disk. |
| `PatientManager.php:84, 87, 89, 98-100` | `national_id`, `address`, `insurance_policy_no` | Inserted into `patients` as plain text — no encryption, hashing, or tokenisation before storage. |
| `PatientManager.php:69` | All patient columns incl. `national_id` | `SELECT *` returns every sensitive column to callers that may only need a name; increases the chance it ends up in a log or view. |
| `PatientManager.php:38` | Name, MRN, phone, email, insurance of **other tenants** | Missing parentheses around the `OR` conditions leak rows across tenants (Ticket MED-101) — PII exposure, not just a logic bug. |
| `PatientManager.php:52` | Search keyword (patient name / MRN) | Full SQL incl. the keyword is kept in the undeclared `$this->last_query`; any later debug dump of the object exposes it. |

### 1.3 `training/classes/BillingManager.php`

| Line | Data at risk | Issue |
|------|--------------|-------|
| `BillingManager.php:56` | Payment card number | `recordPayment()` accepts a raw `$card_number` argument even though it is never needed for the DB write. |
| `BillingManager.php:89-94` (key line **93**) | Payment card number | `'card_input' => $card_number` is logged verbatim — direct **PCI DSS** violation (PAN must never be written to logs). |

### 1.4 `training/logs/app.log` (evidence the leaks already happened)

| Line | Data exposed (masked here) | Source in code |
|------|----------------------------|----------------|
| `app.log:1` | `card_input` holding a card-style value (`TEST-4111-****-****-4242` pattern — BIN prefix + last 4 visible) | `BillingManager.php:93` |
| `app.log:3` | Patient full name, MRN, **national_id** (`S*******C`), **phone** (`+65-****-****`) | `PatientManager.php:105` |
| `app.log:4` | Search keyword (a patient surname) + confirmation that a tenant_id=2 row leaked into a tenant_id=1 search | `PatientManager.php:38` |
| `app.log:5` | Full SQL with invoice id, tenant id and payment amount | DB error handler (`config/db.php`, not in scope) |

`app.log:2` contains an empty `card_input` — no data leaked, but it proves the field is logged on every payment.

---

## 2. Hypotheses (not yet verified)

- `config/db.php` likely logs full SQL text on error (see `app.log:5`); any query containing PII in a `WHERE` or `VALUES` clause would also be written to the log.
- `LEGACY_CRYPTO_KEY` is probably hard-coded in `config/config.php`; if so, it is a plain-text secret in source control.
- `app.log` may already have been copied to backups, tickets or chat — the exposure may extend beyond this file.

## 3. Missing Requirements

- No documented data classification (which fields are PII / PHI / PCI).
- No log retention or purge policy for `logs/app.log`.
- No defined masking format (e.g. last-4 only for cards, first/last char for IDs).

---

## 4. Three Rules Before Sharing Logs or Shipping a Feature

1. **Redact before you share — never forward a raw log.**
   Before any log, stack trace, SQL dump or screenshot leaves your machine (ticket, chat, email, AI prompt), mask
   `national_id`, card numbers, address, phone, email, DOB, policy numbers and patient names. If you are unsure
   whether a field is sensitive, treat it as sensitive.

2. **Log by allow-list, not by dump.**
   No feature may pass a raw request payload (`$data`, `$_POST`, `$card_number`, full SQL) to `log_crm_event()`
   or any logger. Log only IDs and non-sensitive fields (e.g. `patient_id`, `invoice_id`, `amount`, `method`).
   Card data must never be accepted by, stored in, or logged by our code — use a payment-gateway token.

3. **Prove tenant isolation and PII handling in review before merge.**
   Every PR touching `patients`, `appointments`, `invoices`, `payments` or `audit_logs` must show
   (a) `tenant_id` scoping with parenthesised `OR` groups, (b) a grep/test result showing no sensitive field
   reaches a log, and (c) sensitive columns encrypted at rest. A reviewer signs off on all three, citing `file:line`.

---
---

### Task 2: Project Rules for the Migration (`migrated/CLAUDE.md` content)

> **Status:** Documentation only. This section explains the rules behind `migrated/CLAUDE.md` and
> where each one comes from. It does not change Claude's behaviour; only `migrated/CLAUDE.md` is loaded.
> **References:** `training/docs/architecture.md` (cited as `architecture.md:N`) and
> `training/docs/coding-standards.md` (cited as `coding-standards.md:N`), checked against the legacy source.

## 1. Legacy Baseline vs. Migration Target

| Dimension | Legacy baseline | Migration target | Source |
|-----------|-----------------|------------------|--------|
| PHP runtime | **PHP 5.6** (`docker/Dockerfile.php56`, port 8056) | **PHP 8.3** (`docker/Dockerfile.php83`, port 8083) | `architecture.md:4`, `coding-standards.md:3`, `docker-compose.yml:7-12, 20-25` |
| Strict typing | None | `declare(strict_types=1);` on every new or refactored class | `coding-standards.md:3` |
| Database | `medcare_legacy_XX` (utf8, MyISAM `audit_logs`, `'0000-00-00'` DOB, MD5 seed passwords) | `medcare_php8_XX` (utf8mb4, InnoDB everywhere, `NULL` DOB, bcrypt seed passwords) | `database/dbs.md:14-15`, `docker-compose.yml:16, 29-31` |
| DB user | `traineeXX`, **never `root`** | `traineeXX`, **never `root`** | `database/provision_20_users_and_dbs.sql:15-17`, `database/dbs.md:24` |
| DB driver | Procedural `mysql_*` through a global `$db_conn` | **PDO** with `ERRMODE_EXCEPTION` and `EMULATE_PREPARES => false` | `architecture.md:16`, `config/db.php:23, 28`, `coding-standards.md:4` |
| SQL building | String concatenation (e.g. `PatientManager.php:33, 38`) | Parameterised queries only, never interpolate | `coding-standards.md:4` |
| Password hashing | `md5()` | `password_hash()` / `password_verify()` | `includes/auth.php:15, 20`, `coding-standards.md:8` |
| Regex | `ereg()` / `eregi()` (removed in PHP 7.0) | `preg_match()` | `includes/helpers.php:23, 30`, `coding-standards.md:9` |
| Note encryption | `mcrypt` (removed in PHP 7.2), falls back to base64 | Modern authenticated encryption (to be specified, see §5) | `includes/helpers.php:75-80` |
| Class style | PHP 4 `var` properties and same-name constructors | Typed properties and `__construct()` | `classes/PatientManager.php:18, 21`, `classes/BillingManager.php:17, 20` |
| Multi-table writes | No transaction | `beginTransaction()` / `commit()` / `rollBack()` | `classes/BillingManager.php:74, 86`, `coding-standards.md:6` |

**Rule:** Do not mix up `APP_VERSION` `5.7.2-legacy` (`config/config.php:12`) with the PHP version. It is the product version.

**Rule:** Never copy credentials from `database/dbs.md` or `database/trainees_credentials.csv` into prompts, commits or docs. Read them from `.env` through `getenv()` (`config/config.php:15-19`).

## 2. Multi-Tenant Data Isolation Invariant

**Invariant:** Every read or write on `patients`, `appointments`, `invoices`, `payments` and `audit_logs`
is limited to the authenticated user's `tenant_id`. No code path may return, change or count another
tenant's rows. (`architecture.md:23`, `coding-standards.md:5`)

How to enforce it in the target code:

1. **Source of truth:** `tenant_id` comes from the session only (`includes/auth.php:27`, read through
   `current_tenant_id()` at `includes/auth.php:45-46`). Never take it from `$_GET`, `$_POST` or a form field.
2. **Explicit parameter:** Every repository or service method takes `int $tenantId` (`coding-standards.md:5`).
   No hidden or global tenant state.
3. **Bound, not concatenated:** Use `WHERE tenant_id = :tenant_id` with a bound value. The legacy code
   concatenates it (`classes/PatientManager.php:33`, `classes/BillingManager.php:28, 62, 85`).
4. **Parenthesise every `OR`:** `WHERE tenant_id = :tenant_id AND (a LIKE :q OR b LIKE :q OR mrn = :mrn)`.
   The legacy search breaks this rule (`classes/PatientManager.php:38`, Ticket MED-101), so a match on
   `last_name` or `mrn` returns rows from any tenant.
5. **Writes too:** `INSERT` sets `tenant_id` from the session value. `UPDATE` and `DELETE` repeat the
   `tenant_id` filter, even after a tenant-scoped `SELECT`.
6. **Proof:** Each fix to a tenant query comes with a PHPUnit test that seeds two tenants and asserts that
   no rows from tenant B come back for tenant A (`coding-standards.md:12`).

## 3. PCI DSS & PII Redaction Rules

Sensitive fields: `national_id`, `dob`, `address`, `phone`, `email`, `insurance_policy_no`, clinical
notes, patient full name plus MRN, and **any payment card data**. (`architecture.md:24`, `coding-standards.md:10`)

1. **Never in logs:** Do not pass raw payloads (`$data`, `$_POST`, `$card_number`, full SQL) to
   `log_crm_event()` or any other logger. Log only IDs and non-sensitive fields (`patient_id`, `invoice_id`,
   `amount`, `method`). The legacy leaks to fix are at `classes/PatientManager.php:105` and
   `classes/BillingManager.php:93`. The unredacted sink is `includes/helpers.php:88-92`.
2. **Never in prompts or chat:** Do not paste raw card numbers, `national_id` or unredacted PII into AI
   prompts, embeddings, tickets or chat logs (`architecture.md:24`). That includes `logs/app.log`, which
   already holds leaked values (see Task 1 §1.4).
3. **Never in test output:** Fixtures use obviously fake values. Assertions and failure messages must
   not print real or realistic identifiers.
4. **Card data is not accepted at all:** The target `recordPayment()` takes no `$card_number` argument
   (legacy: `classes/BillingManager.php:56`). Use a payment-gateway token or reference instead.
5. **Redact centrally:** The target logger runs `redactSensitiveContext()` on every context array before
   writing. Masking format: cards show the last 4 digits only, IDs show the first and last character,
   and email, phone and address become `[REDACTED]`.
6. **Encrypt at rest:** `national_id`, `address` and `insurance_policy_no` must not be stored as plain text
   (legacy: `classes/PatientManager.php:99-100`). Remove the hard-coded key at `config/config.php:22`.

## 4. Verification Rules for Claude

1. **Cite exact `file:line`** for every finding, trace step or recommendation. Open the file and confirm
   the line before citing it. Never cite from memory or from the docs alone.
2. **Separate the three categories** in every review or audit:
   - **Confirmed Findings:** seen directly in code or logs, with a `file:line` citation.
   - **Hypotheses:** likely but not verified (for example, behaviour in a file not yet read). Say what would confirm it.
   - **Missing Requirements:** gaps in specs or policy that code alone cannot settle.
3. **Never claim tests or static analysis passed** unless the command was run in this session and its
   output was seen (`coding-standards.md:13`). Report failures and skipped steps as they are.
4. **Keep changes small and reviewable:** PHP 8.3 compatibility fixes go in separate commits from
   structural refactors (`coding-standards.md:14`).
5. **Redact in Claude's own output:** When quoting code, logs or query results, mask sensitive values
   using the rules in §3.

## 5. Hypotheses & Missing Requirements (for this section)

- **Discrepancy (confirmed):** `architecture.md:4` says **MySQL 5.7**, but the provisioned server is
  **MariaDB 12.0.2** (`database/dbs.md:3`). Check the target SQL against MariaDB.
- **Hypothesis:** `appointments` and `audit_logs` queries (in `public/appointments.php` and
  `public/reports.php`) have the same scoping problems. These files have not been audited yet.
- **Missing requirement:** No chosen replacement for `mcrypt` (for example libsodium or `openssl` AES-256-GCM)
  and no key-management approach.
- **Missing requirement:** No agreed masking format or data classification document (see Task 1 §3).

---
---

### Task 3: Request Trace — `GET /public/patients.php?q=Chua&status=pending`

> **Status:** Documentation only. No code was modified. Nothing was executed; this is a static read of the source.
> **Actor:** `admin_sunrise` (user id 1, `tenant_id = 1`, role `admin`) — `database/seed.sql:13`.
> **Files read:** `migrated/CLAUDE.md`, `docs/architecture.md`, `public/patients.php`, `public/index.php`,
> `includes/auth.php`, `includes/helpers.php`, `classes/PatientManager.php`, `config/db.php`, `config/config.php`,
> `database/seed.sql`. All paths below are relative to `training/`.
> **Redaction:** Patient rows are named by `id` and `tenant_id` only; names, MRNs, DOB, phone and IDs are not reproduced.

## 1. Preconditions (login that set the session)

| # | Step | Citation |
|---|------|----------|
| 0a | Login form POSTs to `index.php`; handler calls `authenticate_user($_POST['username'], $_POST['password'])`. | `public/index.php:17-18` |
| 0b | Username escaped, password hashed with unsalted `md5()`, SQL built by concatenation. | `includes/auth.php:14-21` |
| 0c | On a single match, `user_id`, `tenant_id` (=1), `username`, `full_name`, `role` are written to `$_SESSION`. No `session_regenerate_id()`. | `includes/auth.php:24-30` |
| 0d | Redirect to `patients.php`. | `public/index.php:19-20` |

## 2. Step-by-step trace of the GET request

| # | Step | What happens for this request | Citation |
|---|------|-------------------------------|----------|
| 1 | Bootstrap auth | `require_once` of `auth.php`. | `public/patients.php:10` |
| 2 | Session start | `$_SESSION` not yet set → `session_start()` resumes the session from step 0c. | `includes/auth.php:6-8` |
| 3 | Config + DB layer loaded | `auth.php` → `db.php` → `config.php`: defines `APP_NAME`, DB constants from `getenv()`, `LOG_FILE`. `error_reporting(E_ALL ^ E_NOTICE ^ E_DEPRECATED)` and `display_errors=1`. | `includes/auth.php:10`, `config/db.php:8`, `config/config.php:7-8, 11, 15-21` |
| 4 | Load class | `PatientManager.php` (which loads `db.php` again and `helpers.php`). | `public/patients.php:11`, `classes/PatientManager.php:14-15` |
| 5 | **Session check** | `require_login()`: both `user_id` and `tenant_id` are set → no redirect. | `public/patients.php:13`, `includes/auth.php:38-43` |
| 6 | **Tenant resolution** | `current_tenant_id()` returns `(int)$_SESSION['tenant_id']` = **1**. Source is the session, not the request — correct. | `public/patients.php:15`, `includes/auth.php:45-47` |
| 7 | Manager construction | `new PatientManager(1)` → PHP 4-style constructor sets `$this->tenant_id = 1` (PHP 5.6 only). | `public/patients.php:16`, `classes/PatientManager.php:21-23` |
| 8 | POST branch skipped | `REQUEST_METHOD == 'GET'` → `&&` short-circuits, so `$_POST['action']` is never read. | `public/patients.php:20` |
| 9 | Read query string | `$keyword = 'Chua'`, `$status = 'pending'` (no `isset`/`??`; both present here, so no notice for this URL). | `public/patients.php:30-31` |
| 10 | Call search | `searchPatients('Chua', 'pending')`. | `public/patients.php:33` |
| 11 | Base SQL | `... FROM patients WHERE tenant_id = 1` (tenant id concatenated, not bound). | `classes/PatientManager.php:32-33` |
| 12 | Keyword clause | `'Chua' != ''` → `db_escape('Chua')` → `db_connect()` opens the `mysql_*` link → appends **un-parenthesised** `AND first_name LIKE '%Chua%' OR last_name LIKE '%Chua%' OR mrn = 'Chua'`. | `classes/PatientManager.php:35-39`, `config/db.php:57-60, 12-35` |
| 13 | Status clause | `$status != '' && $status != 0`. **PHP 5.6:** `'pending' != 0` → `'pending'` casts to `0` → `0 != 0` is false → **status filter skipped**. | `classes/PatientManager.php:45-47` |
| 14 | Ordering | Appends `ORDER BY last_name ASC, first_name ASC`. | `classes/PatientManager.php:49` |
| 15 | Debug copy | Full SQL stored on undeclared dynamic property `$this->last_query`. | `classes/PatientManager.php:52` |
| 16 | Execute | `db_query()` → `mysql_query()`; on error the full SQL is written to `error_log`. | `classes/PatientManager.php:54`, `config/db.php:37-44` |
| 17 | Fetch | `db_fetch_all()` loops `mysql_fetch_assoc()`. | `classes/PatientManager.php:55`, `config/db.php:46-55` |
| 18 | Format | `reset()` + `while (list(...) = each($rows))` adds `full_name`. | `classes/PatientManager.php:58-63` |
| 19 | Inline stats | Loop counts `active` / `pending` rows. | `public/patients.php:36-44` |
| 20 | Render header | Title uses `APP_NAME`; H1 echoes the int tenant id. | `public/patients.php:50, 53` |
| 21 | Render form | Keyword re-echoed through `htmlspecialchars()`; `pending` option marked `selected`. | `public/patients.php:66, 70` |
| 22 | Render count | `Showing N patients (Active: X, Pending: Y)`. | `public/patients.php:76` |
| 23 | Render rows | Each row prints MRN, **tenant_id**, full name, **DOB**, **phone**, insurance, status (escaped). | `public/patients.php:88-98` |

### 2.1 Effective SQL and result (PHP 5.6, legacy seed data)

```sql
SELECT id, tenant_id, mrn, first_name, last_name, dob, gender, phone, email, insurance_provider, status
FROM patients
WHERE tenant_id = 1 AND first_name LIKE '%Chua%' OR last_name LIKE '%Chua%' OR mrn = 'Chua'
ORDER BY last_name ASC, first_name ASC
-- MySQL evaluates as: (tenant_id = 1 AND first_name LIKE ...) OR (last_name LIKE ...) OR (mrn = ...)
```

| Seed row | tenant | status | Returned? | Should be returned? |
|----------|--------|--------|-----------|---------------------|
| patient id 1 (`seed.sql:21`) | 1 | active | **Yes** (via `last_name`) | No — status is not `pending` |
| patient id 5 (`seed.sql:25`) | **2** | active | **Yes** (via `last_name`, tenant ignored) | **No — other tenant** |

**Rendered:** `Showing 2 patients (Active: 2, Pending: 0)`, with the user's filter shown as "Pending" and the
table's Tenant column displaying **2** for one row (`public/patients.php:91`).
**Correct result:** 0 rows (tenant 1 has no `pending` patient with that surname — `seed.sql:21-24`).

### 2.2 Same request on PHP 8.3 (target runtime, code unchanged)

| # | Behaviour | Citation |
|---|-----------|----------|
| 1 | `PatientManager()` is no longer a constructor, just a method. `new PatientManager(1)` ignores the argument, so `$tenant_id` stays `null`. | `classes/PatientManager.php:18, 21` |
| 2 | First fatal: `db_escape()` → `db_connect()` → `mysql_connect()` is undefined → `Error: Call to undefined function mysql_connect()`. `@` does not suppress it. The request stops here, so no HTML is rendered past the PHP error output (shown because `display_errors=1`). | `classes/PatientManager.php:36`, `config/db.php:58, 23`, `config/config.php:8` |
| 3 | If the DB layer were ported but this class not: the SQL starts `WHERE tenant_id = ` (null concatenates to empty) → SQL syntax error, logged with the full SQL. | `classes/PatientManager.php:33`, `config/db.php:41` |
| 4 | Status trap flips: in PHP 8, `'pending' != 0` compares as strings `"pending"` vs `"0"` → **true** → ` AND status = 'pending'` is appended. Because it lands after the un-parenthesised `OR`s, it binds only to `mrn = 'Chua'`, so **both Chua rows would still be returned** — the filter changes nothing for name matches. | `classes/PatientManager.php:38, 45-46` |
| 5 | `each()` removed → fatal at the formatting loop. | `classes/PatientManager.php:60` |
| 6 | `$this->last_query` dynamic property → deprecation (PHP 8.2+). | `classes/PatientManager.php:52` |

## 3. Confirmed Observations

### 3.1 Security / data-isolation bugs

| ID | Finding | Citation |
|----|---------|----------|
| C1 | **Cross-tenant leak (MED-101 bug 1):** missing parentheses around the `OR` group. For this request, tenant 2's patient (id 5) is returned to a tenant 1 admin, including DOB and phone. | `classes/PatientManager.php:38`; rendered at `public/patients.php:91, 93-94` |
| C2 | **Full cross-tenant dump with `q=%`:** `db_escape()` does not escape LIKE wildcards, so `last_name LIKE '%%%'` matches every row in every tenant. Any logged-in user can list all patients. | `classes/PatientManager.php:36, 38`, `config/db.php:57-60` |
| C3 | Tenant id and keyword are concatenated into SQL, not bound. Escaping is the only defence. | `classes/PatientManager.php:33, 36-38, 46` |
| C4 | Full SQL including the search keyword (a patient surname) is written to `error_log` on query failure. | `config/db.php:41` |
| C5 | DB connection errors are `die()`d to the browser with `mysql_error()`, and `display_errors=1` is on. | `config/db.php:25, 29`, `config/config.php:8` |
| C6 | Login: unsalted `md5()`, and no `session_regenerate_id()` after login (session fixation risk). | `includes/auth.php:15, 26-30` |
| C7 | The directory view shows DOB and phone for every row — more PII than a search list needs. | `public/patients.php:93-94` |

### 3.2 Logic bugs

| ID | Finding | Citation |
|----|---------|----------|
| L1 | **Status comparison trap (MED-101 bug 2):** on PHP 5.6 `'pending' != 0` is false, so the status filter is silently dropped — the UI shows "Pending" selected but returns active rows. On PHP 8.3 the condition becomes true (behaviour change). | `classes/PatientManager.php:45` |
| L2 | Even when the status clause is appended, it binds only to the last `OR` term (`mrn = ...`). | `classes/PatientManager.php:38, 46` |
| L3 | Stats are computed from the leaked result set, so the counts also include the other tenant's row. | `public/patients.php:36-44` |

### 3.3 PHP 8.3 incompatibilities on this request path

| Issue | Removed / changed in | Citation |
|-------|----------------------|----------|
| `mysql_connect`, `mysql_select_db`, `mysql_query`, `mysql_real_escape_string`, `mysql_fetch_assoc`, `mysql_error` | Removed 7.0 | `config/db.php:23, 28, 32-33, 39, 51, 59` |
| PHP 4-style constructor `PatientManager()` | No longer a constructor since 8.0 | `classes/PatientManager.php:21` |
| `each()` | Removed 8.0 | `classes/PatientManager.php:60` |
| Loose `string != int` comparison semantics | Changed 8.0 | `classes/PatientManager.php:45` |
| Dynamic property `last_query` | Deprecated 8.2 | `classes/PatientManager.php:52` |
| `$_GET['q']`, `$_GET['status']` without `isset`/`??` → Warning when absent (not for this URL) | Notice → Warning 8.0 | `public/patients.php:30-31` |
| `var` property, no type declarations, no `declare(strict_types=1)` | Style / target standard | `classes/PatientManager.php:18` |

## 4. Hypotheses (not verified — would need a run or more reading)

| ID | Hypothesis | How to confirm |
|----|------------|----------------|
| H1 | On the PHP 8.3 target DB, nullable columns (e.g. `dob` stored as `NULL` per `database/dbs.md`) would hit `htmlspecialchars(null)` deprecations at `public/patients.php:93`. | Run the page against `medcare_php8_XX` on PHP 8.3 after porting. |
| H2 | `SET NAMES 'utf8'` (`config/db.php:32`) with `mysql_real_escape_string` is safe here, but could misbehave with multibyte charsets if the target DB is `utf8mb4` and the charset is set differently. | Check the target PDO DSN `charset=utf8mb4`. |
| H3 | `htmlspecialchars()` relies on the PHP 5.6 default charset (UTF-8) and default flags; single quotes are not encoded in attribute values (`public/patients.php:66` uses double quotes, so likely safe). | Confirm `default_charset` in the container `php.ini`. |
| H4 | The live legacy DB matches `database/seed.sql`, so the result is exactly the 2 rows in §2.1. | Run the request as `admin_sunrise` on port 8056 and compare. |
| H5 | No CSRF token protects the inline create-patient POST on the same page (`public/patients.php:20`); not exercised by this GET. | Review the create form markup (not rendered in this file). |

## 5. Manual Verification Checklist (Exercise 02)

| Check | Result | Evidence |
|-------|--------|----------|
| Did Claude trace authentication (`require_login()`, `current_tenant_id()`) accurately? | **Yes.** Session set at login (`includes/auth.php:26-30`), resumed at `includes/auth.php:6-8`, guard at `includes/auth.php:38-43` passes, tenant read as int from session at `includes/auth.php:45-47` and used at `public/patients.php:15-16`. | §1, §2 steps 2, 5–7 |
| Did Claude inspect the SQL string built in `PatientManager::searchPatients()`? | **Yes.** Base query (`:32-33`), un-parenthesised keyword clause (`:38`), status clause (`:45-46`), ordering (`:49`); effective SQL and operator precedence shown in §2.1. | §2 steps 11–14, §2.1 |
| Did Claude spot PHP 8.3 syntax/comparison issues and data-isolation issues? | **Yes.** Comparison trap at `:45` (both runtimes), `mysql_*`, PHP 4 constructor, `each()`, dynamic property (§3.3); tenant leak C1, wildcard dump C2 (§3.1). | §2.2, §3 |

---
---

### Task 4: Minimal Changes to Run `patients.php` + `PatientManager.php` on PHP 8.3 / PDO / `medcare_php8_XX`

> **Status:** Plan only. No code was edited and nothing was run (no PHP, PHPUnit or DB queries in this session).
> **Inputs:** Task 3 trace (above), `docs/coding-standards.md`, and a re-read of every cited file.
> **Files read for this task:** `public/patients.php`, `classes/PatientManager.php`, `config/db.php`, `config/config.php`,
> `includes/auth.php`, `includes/helpers.php`, `database/schema_php8_tables.sql`, `database/seed_php8_tables.sql`,
> `database/dbs.md`, `docker/Dockerfile.php83`, `composer.json`. All paths are relative to `training/`.
> **Goal:** The Task 3 request (`GET /public/patients.php?q=Chua&status=pending`) and the inline create-patient POST on
> the same page run on PHP 8.3 with no fatals, warnings or deprecations, return only tenant 1 rows, and use PDO.
> **Separation rule:** Phase A = bug fix + compatibility (this task). Phase B = service extraction (listed in §4, **not** part of Phase A).

## 1. Why the change set reaches beyond the two files

`patients.php` cannot load on PHP 8.3 without these shared files, because the request path runs through them (Task 3 steps 0a–0d, 1–4):

| Blocker on PHP 8.3 | Citation | Effect |
|--------------------|----------|--------|
| `mysql_*` used for connect, query, fetch, escape, insert id | `config/db.php:23, 25, 28-29, 32-33, 39, 41, 51, 59, 64, 69` | Fatal `Call to undefined function mysql_connect()` on the first `db_escape()` (Task 3 §2.2 #2). The image installs only `pdo pdo_mysql mysqli` (`docker/Dockerfile.php83:4`). |
| Login uses `mysql_num_rows` / `mysql_fetch_assoc` and `md5()` | `includes/auth.php:15, 20, 24-25` | No session can be created, so `require_login()` always redirects. The PHP 8 seed stores **bcrypt** hashes (`database/seed_php8_tables.sql:2, 8`), so an `md5()` compare can never match, even after a PDO port. |
| `get_magic_quotes_gpc()` (removed 8.0) | `includes/helpers.php:13` | Fatal on the create-patient POST (`PatientManager.php:79-89` calls `sanitize_input()`). |
| `eregi()` / `ereg()` (removed 7.0) | `includes/helpers.php:23, 30` | Fatal on the create-patient POST when email or phone is non-empty (`PatientManager.php:91, 94`). |
| `error_reporting(E_ALL ^ E_NOTICE ^ E_DEPRECATED)` | `config/config.php:7` | Hides exactly the PHP 8.x deprecations we need to see, so "runs cleanly" cannot be checked. |
| `composer.json` pins `php <7.0`, `ext-mysql`, `ext-mcrypt`, PHPUnit `^5.7` | `composer.json:6-12` | `composer install` fails on the 8.3 image, so no PHPUnit run is possible for the target. |

## 2. Commit plan (Phase A — each commit small and reviewable)

The MED-101 bug fix goes **first, on the legacy code**, so it is a separate, behaviour-changing commit with its own test.
The PDO port that follows then preserves the *fixed* behaviour instead of re-implementing a known leak.

| # | Commit | Type | Files |
|---|--------|------|-------|
| A1 | `fix(MED-101): scope patient search to tenant and validate status` | Bug fix (intended behaviour change) | `classes/PatientManager.php` |
| A2 | `chore(php83): target composer.json + PHPUnit` | Tooling | `composer.json` (or a separate `migrated/composer.json`) |
| A3 | `compat(php83): replace mysql_* with PDO connection` | Compatibility | `config/db.php`, `config/config.php` |
| A4 | `compat(php83): port login to PDO + password_verify` | Compatibility (blocking prerequisite) | `includes/auth.php` |
| A5 | `compat(php83): replace removed helper functions` | Compatibility | `includes/helpers.php` |
| A6 | `compat(php83): PatientManager on PHP 8.3 + PDO` | Compatibility | `classes/PatientManager.php` |
| A7 | `compat(php83): null-safe input/output in patients.php` | Compatibility | `public/patients.php` |
| A8 | `security(PII): stop logging raw patient payload` | Compliance (CLAUDE.md rule 2) | `classes/PatientManager.php` |

### A1 — MED-101 bug fix (on legacy PHP 5.6, before any port)

| Line | Current | Minimal change |
|------|---------|----------------|
| `PatientManager.php:38` | `AND first_name LIKE … OR last_name LIKE … OR mrn = …` (no parentheses) | `AND (first_name LIKE … OR last_name LIKE … OR mrn = …)` |
| `PatientManager.php:45` | `if ($status != '' && $status != 0)`: `'pending' != 0` is false on 5.6 and true on 8.x | Allow-list: `in_array($status, array('active','inactive','pending','archived'), true)`. The values match the target `ENUM` (`schema_php8_tables.sql:54`). Same result on both runtimes. |

**Test (PHPUnit 5.7 on port 8056, then re-run after A6 on 8083):** Seed two tenants with the same surname. Assert that a
search as tenant 1 returns no `tenant_id = 2` row, and that `status=pending` returns only `pending` rows.
Expected result on the seed data: tenant 1 gets 0 rows for the Task 3 URL (Task 3 §2.1).

### A2 — Tooling for the target

- `composer.json:6-12`: set `"php": "^8.3"`, drop `ext-mysql` and `ext-mcrypt`, add `ext-pdo` and `ext-pdo_mysql`, and use `phpunit/phpunit: ^11`.
  If the legacy tree must keep building on 5.6, put the target manifest in `migrated/` instead of editing the shared one.

### A3 — DB layer to PDO (`config/db.php`, `config/config.php`)

| Line | Change |
|------|--------|
| `db.php:10-35` | Replace the global `$db_conn` and `mysql_connect` with `function db(): PDO` (lazy static). DSN: `mysql:host=DB_HOST;port=DB_PORT (default 3306);dbname=DB_NAME;charset=utf8mb4`. Options: `ERRMODE_EXCEPTION`, `EMULATE_PREPARES => false`, `DEFAULT_FETCH_MODE => FETCH_ASSOC`. |
| `db.php:25, 29` | Stop sending the driver error to the browser with `die()`. Log a generic message and show a generic error instead (Task 3 C5). |
| `db.php:32` | Remove `SET NAMES 'utf8'`. `charset=utf8mb4` in the DSN replaces it (the target tables are `utf8mb4`, `schema_php8_tables.sql:62`). |
| `db.php:33` | Remove `sql_mode = 'NO_ENGINE_SUBSTITUTION'`. The target schema is built to be strict-mode safe (`schema_php8_tables.sql:1-5`), and forcing non-strict mode would hide bad data. |
| `db.php:37-70` | Delete `db_query`, `db_fetch_all`, `db_escape`, `db_last_insert_id` and `db_affected_rows` once A4 and A6 leave them with no callers. If other legacy pages still call them (see §5), keep them for now, but make sure this request path no longer uses them. Never log the full SQL text (`db.php:41`, Task 3 C4). |
| `config.php:7-8` | Use `error_reporting(E_ALL)` in dev/CI so 8.x deprecations show. Set `display_errors` from the environment: on in dev, off in prod. |
| `config.php:22` | Out of scope for this page (only `encrypt_note_legacy()` uses it). Tracked under Task 2 §3 rule 6. |

`.env` keeps supplying `DB_*` through `getenv()` (`config.php:15-19`). Point it at `medcare_php8_XX` with user `traineeXX`, **never `root`**.

### A4 — Login on PDO (`includes/auth.php`) — blocking prerequisite

| Line | Change |
|------|--------|
| `auth.php:14-21` | Prepared statement: `SELECT id, tenant_id, username, full_name, role, password_hash FROM users WHERE username = :u AND is_active = 1 LIMIT 1`. |
| `auth.php:15, 20` | Drop `md5()`. Use `password_verify($password, $row['password_hash'])` (`coding-standards.md:8`). |
| `auth.php:24-25` | Replace `mysql_num_rows` / `mysql_fetch_assoc` with `$stmt->fetch()`. |
| `auth.php:26` | Add `session_regenerate_id(true)` before writing to `$_SESSION` (Task 3 C6). This is a one-line security hardening. Give it its own commit if the reviewer wants strict separation. |
| `auth.php:32` | `UPDATE users … WHERE id = :id` with a bound value. |
| `auth.php:38-47` | No change. `require_login()` and `current_tenant_id()` already work on 8.3 and read the tenant from the session only. |

### A5 — Removed helper functions (`includes/helpers.php`), create-patient path only

| Line | Change |
|------|--------|
| `helpers.php:12-17` | `sanitize_input(?string $value): string { return trim((string) $value); }`. Drop the `get_magic_quotes_gpc()` branch. |
| `helpers.php:22-24` | `return preg_match('/^[a-z0-9._-]+@[a-z0-9.-]+\.[a-z]{2,6}$/i', $email) === 1;` (same pattern, so no behaviour change). |
| `helpers.php:29-31` | `return preg_match('/^\+?[0-9\-]{7,18}$/', $phone) === 1;` |
| `helpers.php:36-92` | Not touched in Phase A. These functions are not on this request path (`split`, the old `implode` argument order, `calculate_invoice_total` and `mcrypt` belong to billing and notes). The logger sink at `:88-92` is handled at the call site by A8. |

### A6 — `classes/PatientManager.php` on PHP 8.3 + PDO

| Line | Current | Minimal change |
|------|---------|----------------|
| `:1` | No strict types | Add `declare(strict_types=1);` (`coding-standards.md:3`). |
| `:14-15` | `require_once` of the legacy DB and helpers | Keep `require_once` (no autoloader in Phase A). `db.php` now exposes `db(): PDO`. |
| `:18` | `var $tenant_id;` | `private int $tenantId;` plus `private PDO $pdo;` |
| `:21-23` | PHP 4 constructor (ignored on 8.x, so `$tenant_id` stays `null`, Task 3 §2.2 #1) | `public function __construct(int $tenantId, ?PDO $pdo = null)`, setting `$this->tenantId` and `$this->pdo = $pdo ?? db()`. Injecting the PDO makes the two-tenant test possible. |
| `:31-49` | Concatenated SQL with `db_escape()` | Prepared statement with **distinct** named placeholders. With `EMULATE_PREPARES => false`, a named placeholder cannot be used twice, so reusing `:q` fails. Example: `WHERE tenant_id = :tenant_id AND (first_name LIKE :q_first OR last_name LIKE :q_last OR mrn = :mrn) AND status = :status`, adding the keyword and status clauses only when they are needed. Escape LIKE wildcards before binding: `'%' . addcslashes($keyword, '%_\\') . '%'` (Task 3 C2). Keep the A1 status allow-list. Signature: `searchPatients(string $keyword = '', string $status = ''): array`. |
| `:52` | Dynamic property `$this->last_query` (deprecated 8.2, and it holds the search keyword, Task 1 §1.2) | **Delete** the line. Do not declare it as a property instead: its only job was keeping PII around for debug dumps. |
| `:54-55` | `db_query` / `db_fetch_all` | `$stmt->execute($params); $rows = $stmt->fetchAll();` |
| `:58-63` | `reset()` + `each()` (removed 8.0) | `foreach ($rows as $row) { $row['full_name'] = $row['first_name'] . ' ' . $row['last_name']; $formatted[] = $row; }` |
| `:68-76` | `getPatientById`: `SELECT *`, `mysql_num_rows`, `mysql_fetch_assoc` | `patients.php` does not call it, but it is in the same class and would fatal if called. Port it to a prepared `SELECT <explicit columns> … WHERE id = :id AND tenant_id = :tenant_id LIMIT 1` that returns `?array`. |
| `:79-89` | `$data['…']` read directly (an undefined key raises a Warning on 8.x), plus `db_escape()` | `sanitize_input($data['mrn'] ?? '')` and so on. Drop `db_escape()`, because the values are bound. |
| `:82` | `'0000-00-00'` default DOB | Bind `null` when empty. The target column is `dob DATE DEFAULT NULL` (`schema_php8_tables.sql:46`), and strict mode rejects `'0000-00-00'`. |
| `:83` | Raw `$data['gender']` | Allow-list `M`/`F`/`O`, defaulting to `'O'`. The column is `ENUM('M','F','O') NOT NULL` (`schema_php8_tables.sql:47`), so `''` fails in strict mode. |
| `:84-89` | Empty strings stored for optional fields | Bind `null` for empty optional fields (`national_id`, `phone`, `email`, `address`, `insurance_*`) to match the nullable target columns. |
| `:98-100` | Concatenated `INSERT` | Prepared `INSERT` that binds `tenant_id` from `$this->tenantId`. It writes a single table, so no transaction is required (`coding-standards.md:6` applies to multi-table writes). |
| `:102-108` | `if (db_query(...))`, `db_last_insert_id()` | `try { $stmt->execute(...); $id = (int) $this->pdo->lastInsertId(); } catch (PDOException $e)`. With `ERRMODE_EXCEPTION`, a duplicate MRN (`UNIQUE uq_tenant_mrn`, `schema_php8_tables.sql:58`) now **throws** instead of returning false. Map SQLSTATE `23000` to `['error' => 'MRN already exists']` and everything else to the existing generic error. Never put `$e->getMessage()` in the UI or the log, because it contains SQL and values. |

### A7 — `public/patients.php` null/type safety

| Line | Current | Minimal change |
|------|---------|----------------|
| `:20` | `$_POST['action'] == 'create_patient'` | `($_POST['action'] ?? '') === 'create_patient'` (avoids a Warning on a POST without `action`). |
| `:30-31` | `$_GET['q']`, `$_GET['status']` (Warning on 8.x when absent) | `$keyword = is_string($_GET['q'] ?? null) ? $_GET['q'] : '';`, and the same for `status`. The `is_string` check matters: `?q[]=x` would otherwise pass an array into the now-typed `searchPatients(string …)` and throw a `TypeError`. |
| `:39, 41, 69-71` | Loose `==` on strings | Optional: switch to `===`. String-to-string comparison behaves the same on 5.6 and 8.3, so this is not required. |
| `:93-95` | `htmlspecialchars($p['dob'])`, `['phone']`, `['insurance_provider']` | `htmlspecialchars($p['x'] ?? '')`. Passing `null` is deprecated since 8.1, and these columns are nullable in the target (`schema_php8_tables.sql:46, 49, 52`). **Confirmed hit on this exact request:** the tenant 1 `pending` seed patient (id 3) has `insurance_provider = NULL` (`seed_php8_tables.sql:20`), so line `:95` emits a deprecation once A1 makes `status=pending` actually filter. |
| `:90, 92, 96` | `mrn`, `full_name`, `status` | No change (these are `NOT NULL` columns). |
| `:16` | `new PatientManager($tenant_id)` | No change. `current_tenant_id()` already returns an `int` (`auth.php:46`). |

### A8 — Stop logging the raw payload (compliance, separate commit)

| Line | Change |
|------|--------|
| `PatientManager.php:105` | `log_crm_event('info', 'Patient created', ['patient_id' => $id, 'tenant_id' => $this->tenantId]);`. Remove `'payload' => $data` (CLAUDE.md rule 2, Task 1 §1.2). The central `redactSensitiveContext()` in the logger (Task 2 §3 rule 5) is a separate, wider change that this page does not need. |

## 3. Verification to run after Phase A (none of this has been run yet)

1. Run `docker compose up` for the 8.3 service (port 8083), with `.env` pointing at `medcare_php8_XX` as `traineeXX`.
2. Run `vendor/bin/phpunit`. The A1 two-tenant test and the status test should pass on 8.3. Paste the real output into the PR.
3. Run `php -l` on every changed file inside the 8.3 container.
4. With `error_reporting(E_ALL)`, log in as `admin_sunrise` and request `/patients.php?q=Chua&status=pending`. Expect **0 rows**, no Warning or Deprecated output, and no `2` in the Tenant column.
5. Request `/patients.php` with no query string. Expect all tenant 1 rows (ids 1–4, `seed_php8_tables.sql:18-21`) and no warnings.
6. Request `/patients.php?q=%25`. Expect only tenant 1 rows.
7. POST create-patient with an empty DOB and gender, then again with a duplicate MRN. Expect success first, then `MRN already exists`, with no fatal.
8. After step 7, run `grep -n "payload\|national_id\|card" logs/app.log`. Expect no new lines containing PII.

## 4. Phase B — service extraction (separate PRs, **not** required to run on 8.3)

- Extract a `PatientRepository` from `PatientManager` (PDO queries, with `int $tenantId` on every method, `coding-standards.md:5`).
- Extract `PatientDirectoryService::stats(array $patients): array` from the inline counting loop (`patients.php:36-44`) and give it a unit test.
- Move the create-patient validation (`PatientManager.php:79-96`) into a `PatientInput` value object or validator.
- Move the HTML (`patients.php:46-101`) into a template, and add a CSRF token to the create form (Task 3 H5).
- Add a PSR-4 autoloader and namespaces in place of the `require_once` chains.
- Cut the directory columns down to what the list needs (Task 3 C7). This is a product decision, so it belongs here, not in Phase A.

## 5. Hypotheses & Missing Requirements (for this task)

**Correction to Task 3 H1:** The NULL that triggers the `htmlspecialchars(null)` deprecation on this request is
`insurance_provider` (`patients.php:95`), not `dob`. The tenant 1 `pending` seed row has a DOB, but its `insurance_provider`
and `insurance_policy_no` are NULL (`seed_php8_tables.sql:20`).

| Type | Item | How to confirm / who decides |
|------|------|------------------------------|
| Hypothesis | The MariaDB 12 server's default `sql_mode` includes `STRICT_TRANS_TABLES`. If so, removing `db.php:33` makes the `'0000-00-00'` DOB and `''` gender inserts fail (hence the A6 changes at `:82` and `:83`). | Run `SELECT @@GLOBAL.sql_mode;` as `traineeXX`. |
| Hypothesis | Other legacy pages (`appointments.php`, `billing.php`, `reports.php`) still call `db_query()` and the other `db_*` helpers, so `db.php:37-70` cannot be deleted in A3 yet. | Run `grep -rn "db_query\|db_escape\|mysql_" public classes includes`. |
| Hypothesis | No PHPUnit bootstrap or `tests/` directory exists yet (none was found under `training/`), so A2 must also add `phpunit.xml` and a test DB fixture. | List the repository, or ask the trainer whether the tests live elsewhere. |
| Missing requirement | What an **unknown** `status` value should do: ignore it and show all statuses, or show an error. A1 ignores it. | Product owner. |
| Missing requirement | Whether a keyword search should also match a partial MRN (today it is an exact `mrn =` match). Phase A keeps the exact match. | Product owner. |
| Missing requirement | Encryption at rest for `national_id`, `address` and `insurance_policy_no` (Task 2 §3 rule 6). It is not needed to run on 8.3 but is required before production, and key management is still undefined (Task 2 §5). | Security / architecture. |
