
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 12_security_summary.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT

SET PAGESIZE 100
SET LINESIZE 220
SET LONG 2000
SET TRIMSPOOL ON
SET VERIFY OFF
SET FEEDBACK ON
SET TAB OFF

COLUMN CHECK_NAME FORMAT A45
COLUMN CHECK_RESULT FORMAT A35
COLUMN DETAILS FORMAT A90
COLUMN NAME FORMAT A35
COLUMN VALUE FORMAT A40
COLUMN USERNAME FORMAT A30
COLUMN ACCOUNT_STATUS FORMAT A25
COLUMN PRIVILEGE FORMAT A40

PROMPT
PROMPT ============================================================
PROMPT ORACLE DATABASE SECURITY AUDIT SUMMARY
PROMPT ============================================================

PROMPT
PROMPT 1. DATABASE IDENTIFICATION
PROMPT ============================================================

SELECT
    NAME,
    DBID,
    OPEN_MODE,
    DATABASE_ROLE,
    CDB
FROM
    V$DATABASE;

PROMPT
PROMPT 2. DATABASE VERSION
PROMPT ============================================================

SELECT
    BANNER
FROM
    V$VERSION
WHERE
    BANNER LIKE 'Oracle Database%';

PROMPT
PROMPT 3. USER ACCOUNT SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS TOTAL_USERS,
    SUM(CASE
            WHEN ACCOUNT_STATUS LIKE 'OPEN%'
            THEN 1 ELSE 0
        END) AS OPEN_USERS,
    SUM(CASE
            WHEN ACCOUNT_STATUS LIKE '%LOCKED%'
            THEN 1 ELSE 0
        END) AS LOCKED_USERS,
    SUM(CASE
            WHEN ACCOUNT_STATUS LIKE '%EXPIRED%'
            THEN 1 ELSE 0
        END) AS EXPIRED_USERS
FROM
    DBA_USERS;

PROMPT
PROMPT 4. PRIVILEGED ACCOUNT SUMMARY
PROMPT ============================================================

SELECT
    COUNT(DISTINCT GRANTEE) AS USERS_WITH_DBA_ROLE
FROM
    DBA_ROLE_PRIVS
WHERE
    GRANTED_ROLE = 'DBA';

PROMPT
PROMPT 5. HIGH-RISK SYSTEM PRIVILEGE SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS HIGH_RISK_PRIVILEGE_GRANTS
FROM
    DBA_SYS_PRIVS
WHERE
    PRIVILEGE IN (
        'ALTER SYSTEM',
        'ALTER DATABASE',
        'CREATE USER',
        'ALTER USER',
        'DROP USER',
        'GRANT ANY PRIVILEGE',
        'GRANT ANY ROLE',
        'SELECT ANY DICTIONARY',
        'SELECT ANY TABLE',
        'EXECUTE ANY PROCEDURE',
        'BECOME USER'
    );

PROMPT
PROMPT 6. PUBLIC SYSTEM PRIVILEGES
PROMPT ============================================================

SELECT
    COUNT(*) AS PUBLIC_SYSTEM_PRIVILEGES
FROM
    DBA_SYS_PRIVS
WHERE
    GRANTEE = 'PUBLIC';

PROMPT
PROMPT 7. PUBLIC OBJECT PRIVILEGES
PROMPT ============================================================

SELECT
    COUNT(*) AS PUBLIC_OBJECT_PRIVILEGES
FROM
    DBA_TAB_PRIVS
WHERE
    GRANTEE = 'PUBLIC';

PROMPT
PROMPT 8. USERS USING DEFAULT PASSWORD PROFILE
PROMPT ============================================================

SELECT
    COUNT(*) AS DEFAULT_PROFILE_USERS
FROM
    DBA_USERS
WHERE
    PROFILE = 'DEFAULT';

PROMPT
PROMPT 9. PASSWORD PROFILE SUMMARY
PROMPT ============================================================

SELECT
    PROFILE,
    RESOURCE_NAME,
    LIMIT
FROM
    DBA_PROFILES
WHERE
    RESOURCE_TYPE = 'PASSWORD'
AND RESOURCE_NAME IN (
    'FAILED_LOGIN_ATTEMPTS',
    'PASSWORD_LIFE_TIME',
    'PASSWORD_REUSE_TIME',
    'PASSWORD_REUSE_MAX',
    'PASSWORD_LOCK_TIME',
    'PASSWORD_GRACE_TIME',
    'PASSWORD_VERIFY_FUNCTION'
)
ORDER BY
    PROFILE,
    RESOURCE_NAME;

PROMPT
PROMPT 10. AUDIT CONFIGURATION
PROMPT ============================================================

SELECT
    NAME,
    VALUE
FROM
    V$PARAMETER
WHERE
    NAME = 'audit_trail';

PROMPT
PROMPT 11. UNIFIED AUDIT POLICY SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS TOTAL_UNIFIED_AUDIT_POLICIES
FROM
    AUDIT_UNIFIED_POLICIES;

PROMPT
PROMPT 12. ENABLED UNIFIED AUDIT POLICIES
PROMPT ============================================================

SELECT
    COUNT(*) AS ENABLED_UNIFIED_AUDIT_POLICIES
FROM
    AUDIT_UNIFIED_ENABLED_POLICIES;

PROMPT
PROMPT 13. TABLESPACE ENCRYPTION SUMMARY
PROMPT ============================================================

SELECT
    TABLESPACE_NAME,
    ENCRYPTED
FROM
    DBA_TABLESPACES
ORDER BY
    TABLESPACE_NAME;

PROMPT
PROMPT 14. DATABASE LINK INVENTORY
PROMPT ============================================================

SELECT
    COUNT(*) AS DATABASE_LINK_COUNT
FROM
    DBA_DB_LINKS;

PROMPT
PROMPT 15. PRIVILEGED ROLE ASSIGNMENT SUMMARY
PROMPT ============================================================

SELECT
    GRANTED_ROLE,
    COUNT(*) AS ASSIGNED_USERS
FROM
    DBA_ROLE_PRIVS
WHERE
    GRANTED_ROLE IN (
        'DBA',
        'PDB_DBA',
        'SELECT_CATALOG_ROLE',
        'EXECUTE_CATALOG_ROLE',
        'EXP_FULL_DATABASE',
        'IMP_FULL_DATABASE',
        'DATAPUMP_EXP_FULL_DATABASE',
        'DATAPUMP_IMP_FULL_DATABASE'
    )
GROUP BY
    GRANTED_ROLE
ORDER BY
    GRANTED_ROLE;

PROMPT
PROMPT 16. USERS WITH ADMINISTRATIVE SYSTEM PRIVILEGES
PROMPT ============================================================

SELECT DISTINCT
    GRANTEE AS USERNAME,
    PRIVILEGE
FROM
    DBA_SYS_PRIVS
WHERE
    PRIVILEGE IN (
        'ALTER SYSTEM',
        'ALTER DATABASE',
        'CREATE USER',
        'ALTER USER',
        'DROP USER',
        'GRANT ANY PRIVILEGE',
        'GRANT ANY ROLE',
        'SELECT ANY DICTIONARY',
        'SELECT ANY TABLE',
        'EXECUTE ANY PROCEDURE',
        'BECOME USER'
    )
ORDER BY
    GRANTEE,
    PRIVILEGE;

PROMPT
PROMPT 17. FINAL SECURITY REVIEW CHECKLIST
PROMPT ============================================================

PROMPT [ ] Review privileged and administrative database accounts.
PROMPT [ ] Validate DBA role assignments.
PROMPT [ ] Review high-risk system privilege grants.
PROMPT [ ] Review PUBLIC system and object privileges.
PROMPT [ ] Validate password profile settings.
PROMPT [ ] Review traditional and unified auditing configuration.
PROMPT [ ] Review enabled unified audit policies.
PROMPT [ ] Validate tablespace encryption coverage.
PROMPT [ ] Review database link inventory.
PROMPT [ ] Investigate unexpected accounts and privileges.
PROMPT [ ] Document exceptions and remediation recommendations.
PROMPT [ ] Protect generated audit reports and output files.

PROMPT
PROMPT ============================================================
PROMPT ORACLE DATABASE SECURITY SUMMARY COMPLETED
PROMPT ============================================================

PROMPT
PROMPT NOTE:
PROMPT This summary is an assessment aid, not a compliance certification.
PROMPT Review individual module outputs before assigning risk ratings.
PROMPT Unavailable dictionary views must be documented separately.
PROMPT
PROMPT Copyright (c) 2026 Sumit Gupta. All Rights Reserved.
PROMPT

SET VERIFY ON
