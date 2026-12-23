
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 04_role_privileges_audit.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT
--
-- Execution:
--   SQL> @04_role_privileges_audit.sql
--
-- Security:
--   Read-only assessment. No database configuration is modified.
-- ============================================================================

SET ECHO ON
SET FEEDBACK ON
SET VERIFY OFF
SET PAGESIZE 100
SET LINESIZE 220
SET TRIMSPOOL ON
SET TAB OFF

COLUMN GRANTEE FORMAT A30
COLUMN GRANTED_ROLE FORMAT A35
COLUMN ADMIN_OPTION FORMAT A12
COLUMN DEFAULT_ROLE FORMAT A12
COLUMN ROLE FORMAT A30
COLUMN PRIVILEGE FORMAT A45
COLUMN OWNER FORMAT A25
COLUMN TABLE_NAME FORMAT A35
COLUMN GRANTABLE FORMAT A12

PROMPT
PROMPT ============================================================
PROMPT ORACLE DATABASE ROLE AND PRIVILEGE SECURITY AUDIT
PROMPT Copyright (c) 2026 Sumit Gupta. All Rights Reserved.
PROMPT ============================================================

PROMPT
PROMPT ============================================================
PROMPT 1. ALL DATABASE ROLE ASSIGNMENTS
PROMPT ============================================================

SELECT
    GRANTEE,
    GRANTED_ROLE,
    ADMIN_OPTION,
    DEFAULT_ROLE
FROM
    DBA_ROLE_PRIVS
ORDER BY
    GRANTEE,
    GRANTED_ROLE;

PROMPT
PROMPT ============================================================
PROMPT 2. USERS AND ROLES WITH DBA ROLE
PROMPT ============================================================

SELECT
    GRANTEE,
    GRANTED_ROLE,
    ADMIN_OPTION,
    DEFAULT_ROLE
FROM
    DBA_ROLE_PRIVS
WHERE
    GRANTED_ROLE = 'DBA'
ORDER BY
    GRANTEE;

PROMPT
PROMPT ============================================================
PROMPT 3. ROLE GRANTS WITH ADMIN OPTION
PROMPT ============================================================

SELECT
    GRANTEE,
    GRANTED_ROLE,
    ADMIN_OPTION
FROM
    DBA_ROLE_PRIVS
WHERE
    ADMIN_OPTION = 'YES'
ORDER BY
    GRANTEE,
    GRANTED_ROLE;

PROMPT
PROMPT ============================================================
PROMPT 4. SYSTEM PRIVILEGES GRANTED TO ROLES
PROMPT ============================================================

SELECT
    ROLE,
    PRIVILEGE,
    ADMIN_OPTION
FROM
    ROLE_SYS_PRIVS
ORDER BY
    ROLE,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 5. HIGH-RISK SYSTEM PRIVILEGES GRANTED TO ROLES
PROMPT ============================================================

SELECT
    ROLE,
    PRIVILEGE,
    ADMIN_OPTION
FROM
    ROLE_SYS_PRIVS
WHERE
    PRIVILEGE IN (
        'ALTER SYSTEM',
        'ALTER DATABASE',
        'CREATE ANY TABLE',
        'DROP ANY TABLE',
        'SELECT ANY TABLE',
        'INSERT ANY TABLE',
        'UPDATE ANY TABLE',
        'DELETE ANY TABLE',
        'EXECUTE ANY PROCEDURE',
        'GRANT ANY PRIVILEGE',
        'GRANT ANY ROLE',
        'CREATE USER',
        'ALTER USER',
        'DROP USER',
        'BECOME USER'
    )
ORDER BY
    ROLE,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 6. NESTED ROLE ASSIGNMENTS
PROMPT ============================================================

SELECT
    ROLE,
    GRANTED_ROLE,
    ADMIN_OPTION
FROM
    ROLE_ROLE_PRIVS
ORDER BY
    ROLE,
    GRANTED_ROLE;

PROMPT
PROMPT ============================================================
PROMPT 7. OBJECT PRIVILEGES GRANTED TO ROLES
PROMPT ============================================================

SELECT
    ROLE,
    OWNER,
    TABLE_NAME,
    PRIVILEGE,
    GRANTABLE
FROM
    ROLE_TAB_PRIVS
ORDER BY
    ROLE,
    OWNER,
    TABLE_NAME,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 8. ROLE ASSIGNMENT SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS TOTAL_ROLE_GRANTS,
    COUNT(DISTINCT GRANTEE) AS DISTINCT_GRANTEES,
    SUM(
        CASE
            WHEN ADMIN_OPTION = 'YES' THEN 1
            ELSE 0
        END
    ) AS ADMIN_OPTION_GRANTS
FROM
    DBA_ROLE_PRIVS;

PROMPT
PROMPT ============================================================
PROMPT 9. ROLE PRIVILEGE SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS TOTAL_ROLE_SYSTEM_PRIVILEGES,
    COUNT(DISTINCT ROLE) AS DISTINCT_ROLES,
    COUNT(
        DISTINCT CASE
            WHEN ADMIN_OPTION = 'YES' THEN ROLE
        END
    ) AS ROLES_WITH_ADMIN_OPTION
FROM
    ROLE_SYS_PRIVS;

PROMPT
PROMPT ============================================================
PROMPT 10. SECURITY REVIEW CHECKLIST
PROMPT ============================================================

PROMPT [REVIEW] Unnecessary DBA role assignments.
PROMPT [REVIEW] Roles granted with ADMIN OPTION.
PROMPT [REVIEW] High-risk system privileges.
PROMPT [REVIEW] Nested role assignments.
PROMPT [REVIEW] Excessive object privileges.
PROMPT [REVIEW] Application role access requirements.
PROMPT [REVIEW] Privilege inheritance and role usage.
PROMPT
PROMPT ============================================================
PROMPT ROLE AND PRIVILEGE AUDIT COMPLETED
PROMPT ============================================================

PROMPT All queries are read-only.
PROMPT Findings require DBA and security-team validation.
PROMPT No database configuration was modified.

SET VERIFY ON
