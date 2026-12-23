-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 10_public_privileges_audit.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT

SET PAGESIZE 100
SET LINESIZE 220
SET LONG 2000
SET TRIMSPOOL ON
SET VERIFY OFF
SET FEEDBACK ON
SET TAB OFF

COLUMN GRANTEE       FORMAT A20
COLUMN PRIVILEGE     FORMAT A45
COLUMN OWNER         FORMAT A25
COLUMN TABLE_NAME    FORMAT A40
COLUMN COLUMN_NAME   FORMAT A35
COLUMN TYPE          FORMAT A20
COLUMN GRANTOR       FORMAT A25
COLUMN GRANTABLE     FORMAT A12
COLUMN HIERARCHY     FORMAT A12

PROMPT
PROMPT ============================================================
PROMPT 1. SYSTEM PRIVILEGES GRANTED TO PUBLIC
PROMPT ============================================================

SELECT
    GRANTEE,
    PRIVILEGE,
    ADMIN_OPTION
FROM
    DBA_SYS_PRIVS
WHERE
    GRANTEE = 'PUBLIC'
ORDER BY
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 2. ROLES GRANTED TO PUBLIC
PROMPT ============================================================

SELECT
    GRANTEE,
    GRANTED_ROLE,
    ADMIN_OPTION,
    DEFAULT_ROLE
FROM
    DBA_ROLE_PRIVS
WHERE
    GRANTEE = 'PUBLIC'
ORDER BY
    GRANTED_ROLE;

PROMPT
PROMPT ============================================================
PROMPT 3. OBJECT PRIVILEGES GRANTED TO PUBLIC
PROMPT ============================================================

SELECT
    GRANTEE,
    OWNER,
    TABLE_NAME,
    TYPE,
    PRIVILEGE,
    GRANTOR,
    GRANTABLE,
    HIERARCHY
FROM
    DBA_TAB_PRIVS
WHERE
    GRANTEE = 'PUBLIC'
ORDER BY
    OWNER,
    TABLE_NAME,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 4. COLUMN PRIVILEGES GRANTED TO PUBLIC
PROMPT ============================================================

SELECT
    GRANTEE,
    OWNER,
    TABLE_NAME,
    COLUMN_NAME,
    PRIVILEGE,
    GRANTOR,
    GRANTABLE
FROM
    DBA_COL_PRIVS
WHERE
    GRANTEE = 'PUBLIC'
ORDER BY
    OWNER,
    TABLE_NAME,
    COLUMN_NAME,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 5. HIGH-RISK SYSTEM PRIVILEGES GRANTED TO PUBLIC
PROMPT ============================================================

SELECT
    GRANTEE,
    PRIVILEGE,
    ADMIN_OPTION
FROM
    DBA_SYS_PRIVS
WHERE
    GRANTEE = 'PUBLIC'
AND PRIVILEGE IN (
    'ALTER SYSTEM',
    'ALTER DATABASE',
    'CREATE USER',
    'ALTER USER',
    'DROP USER',
    'GRANT ANY PRIVILEGE',
    'GRANT ANY ROLE',
    'CREATE ANY TABLE',
    'ALTER ANY TABLE',
    'DROP ANY TABLE',
    'SELECT ANY TABLE',
    'INSERT ANY TABLE',
    'UPDATE ANY TABLE',
    'DELETE ANY TABLE',
    'EXECUTE ANY PROCEDURE',
    'BECOME USER'
)
ORDER BY
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 6. OBJECT PRIVILEGE SUMMARY
PROMPT ============================================================

SELECT
    OWNER,
    TYPE,
    PRIVILEGE,
    COUNT(*) AS GRANT_COUNT
FROM
    DBA_TAB_PRIVS
WHERE
    GRANTEE = 'PUBLIC'
GROUP BY
    OWNER,
    TYPE,
    PRIVILEGE
ORDER BY
    GRANT_COUNT DESC,
    OWNER,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 7. SYSTEM PRIVILEGE SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS PUBLIC_SYSTEM_PRIVILEGE_COUNT
FROM
    DBA_SYS_PRIVS
WHERE
    GRANTEE = 'PUBLIC';

PROMPT
PROMPT ============================================================
PROMPT 8. ROLE GRANT SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS PUBLIC_ROLE_GRANT_COUNT
FROM
    DBA_ROLE_PRIVS
WHERE
    GRANTEE = 'PUBLIC';

PROMPT
PROMPT ============================================================
PROMPT 9. OBJECT PRIVILEGE SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS PUBLIC_OBJECT_PRIVILEGE_COUNT
FROM
    DBA_TAB_PRIVS
WHERE
    GRANTEE = 'PUBLIC';

PROMPT
PROMPT ============================================================
PROMPT 10. COLUMN PRIVILEGE SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS PUBLIC_COLUMN_PRIVILEGE_COUNT
FROM
    DBA_COL_PRIVS
WHERE
    GRANTEE = 'PUBLIC';


SET VERIFY ON
