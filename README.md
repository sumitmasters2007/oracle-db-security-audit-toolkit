# oracle-db-security-audit-toolkit
A collection of read-only SQL and shell scripts that assess Oracle database security configurations, identify potential security weaknesses, and generate audit reports for DBA and security teams.
# Oracle Database Security Audit Toolkit

**A Read-Only Oracle Database Security Assessment and Reporting Framework**

[![Oracle](https://img.shields.io/badge/Oracle-19c%20%7C%2023ai-red)](https://www.oracle.com/database/)
[![Python](https://img.shields.io/badge/Python-3.9%2B-blue)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey)](https://github.com/sumitmasters2007/oracle-db-security-audit-toolkit)
[![Security](https://img.shields.io/badge/Mode-Read--Only-success)](https://github.com/sumitmasters2007/oracle-db-security-audit-toolkit)
[![Author](https://img.shields.io/badge/Author-Sumit%20Gupta-orange)](https://github.com/sumitmasters2007)


## 1. Project Overview

The **Oracle Database Security Audit Toolkit** is a collection of read-only SQL scripts, PowerShell and shell execution wrappers, and Python reporting utilities designed to assess Oracle Database security configurations.

The toolkit helps Database Administrators (DBAs), Database Architects, Security Engineers, and Infrastructure Teams identify potentially risky database configurations, review privileged access, evaluate auditing settings, and document security observations.

The framework provides a structured approach to reviewing:

- Database users and account security.
- System privileges and role assignments.
- Password profiles and authentication settings.
- Traditional and Unified Auditing configurations.
- Tablespace encryption settings.
- Database links.
- Privileges granted to PUBLIC.
- Sensitive and privileged database accounts.
- Security assessment findings and reporting.

**Design principle:** The toolkit is designed for read-only assessment. It does not automatically modify database users, privileges, passwords, audit policies, or encryption settings.

## 2. Key Features

### Database Security Assessment

- Oracle database environment and version identification.
- User account inventory and status review.
- System privilege and role assignment analysis.
- Identification of selected high-risk privileges.
- Password profile configuration review.
- Administrative and sensitive account assessment.

### Privilege and Access Review

- Direct system privilege inventory.
- Role and nested role assignment review.
- Administrative role identification.
- PUBLIC system privilege review.
- PUBLIC object and column privilege inventory.
- Database link inventory.

### Auditing and Encryption Review

- Traditional auditing configuration review.
- Unified Auditing policy inventory.
- Enabled Unified Auditing policy review.
- Unified audit trail activity review.
- Tablespace encryption inventory.

### Automated Execution

- Windows PowerShell execution wrapper.
- Linux/Unix shell execution wrapper.
- SQL*Plus-based execution.
- Timestamped output files and execution logs.

### Python Reporting

- SQL output parsing.
- Candidate security finding extraction.
- CSV findings generation.
- Markdown security assessment report generation.
- Severity-based finding summaries.

## 3. Supported Oracle Environments

| Environment | Intended Support |
|---|---|
| Oracle Database 19c | Primary target |
| Oracle Database 23ai | Target, subject to view compatibility |
| Oracle Database 12c | Selected scripts, subject to validation |
| Oracle RAC | Environment-dependent |
| Oracle Multitenant / PDB | Container-aware execution required |
| Oracle Exadata | Supported where required dictionary access is available |
| Oracle Cloud Infrastructure (OCI) | Subject to database service permissions |
| AWS RDS for Oracle | Subject to managed-service restrictions |

**Important:** Actual script compatibility depends on Oracle release, database edition, container context, installed components, and the privileges available to the audit account.

## 4. Repository Structure

```text
oracle-db-security-audit-toolkit/
│
├── README.md
├── LICENSE
├── CHANGELOG.md
│
├── config/
│   ├── audit_config.sql
│   └── excluded_users.txt
│
├── scripts/
│   ├── 00_environment_check.sql
│   ├── 01_database_information.sql
│   ├── 02_user_security_audit.sql
│   ├── 03_system_privileges_audit.sql
│   ├── 04_role_privileges_audit.sql
│   ├── 05_password_profile_audit.sql
│   ├── 06_audit_configuration.sql
│   ├── 07_unified_audit_review.sql
│   ├── 08_tablespace_encryption.sql
│   ├── 09_database_link_audit.sql
│   ├── 10_public_privileges_audit.sql
│   ├── 11_sensitive_account_audit.sql
│   └── 12_security_summary.sql
│
├── shell/
│   ├── run_security_audit.sh
│   └── run_security_audit.ps1


*The structure describes the intended project organization. Some directories and sample files may be added as development progresses.*

## 5. SQL Audit Modules

| Script | Description |
|---|---|
| `00_environment_check.sql` | Checks database environment and execution context. |
| `01_database_information.sql` | Collects database identification and configuration information. |
| `02_user_security_audit.sql` | Reviews database accounts and account status. |
| `03_system_privileges_audit.sql` | Identifies direct system privilege grants. |
| `04_role_privileges_audit.sql` | Reviews role assignments and role privileges. |
| `05_password_profile_audit.sql` | Reviews password profile policies and limits. |
| `06_audit_configuration.sql` | Reviews traditional and unified audit configuration. |
| `07_unified_audit_review.sql` | Reviews Unified Audit Trail activity. |
| `08_tablespace_encryption.sql` | Inventories tablespace encryption status. |
| `09_database_link_audit.sql` | Reviews database link configuration. |
| `10_public_privileges_audit.sql` | Identifies privileges granted to PUBLIC. |
| `11_sensitive_account_audit.sql` | Reviews sensitive and privileged accounts. |
| `12_security_summary.sql` | Produces a consolidated security assessment summary. |

## 6. Prerequisites

### Oracle Database

- Oracle Database 19c or a validated compatible release.
- SQL*Plus or SQLcl.
- Network connectivity to the target database.
- An approved audit account.
- Appropriate dictionary and dynamic performance view access.

### Windows

- Windows PowerShell 5.1 or later.
- Oracle SQL*Plus installed and accessible.

### Linux / Unix

- Bash.
- Oracle SQL*Plus installed and accessible.
- Appropriate file execution permissions.

### Python

- Python 3.9 or later.
- No third-party Python packages are required by the supplied reporting utilities.

## 7. Installation

Clone the repository:

```bash
git clone https://github.com/sumitmasters2007/oracle-db-security-audit-toolkit.git
```

Navigate to the project:

```bash
cd oracle-db-security-audit-toolkit
```

Verify the project structure:

```bash
ls -la
```

Verify Python:

```bash
python --version
```

Verify SQL*Plus:

```bash
sqlplus -v
```

On Windows, use:

```powershell
sqlplus -v
```

## 8. Database Connectivity

Use an approved least-privilege audit account.

Example connection string:

```text
AUDIT_USER@//hostname:1521/service_name
```

Connect interactively:

```bash
sqlplus AUDIT_USER@//hostname:1521/service_name
```

SQL*Plus will prompt for the password.

Do not store database passwords in repository files, source code, command history, or publicly accessible configuration files.

## 9. Execute Individual SQL Scripts

Connect using SQL*Plus:

```bash
sqlplus AUDIT_USER@//hostname:1521/service_name
```

Execute an individual audit script:

```sql
@ scripts/00_environment_check.sql
```

Execute the security summary:

```sql
@ scripts/12_security_summary.sql
```

For reliable execution, run the scripts from the repository root or provide the correct absolute script path.

Review SQL output for Oracle errors, inaccessible dictionary views, and unsupported columns.

