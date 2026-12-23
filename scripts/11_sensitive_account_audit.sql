-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 11_sensitive_account_audit.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT


SET PAGESIZE 100
SET LINESIZE 220
SET LONG 2000
SET TRIMSPOOL ON
SET VERIFY OFF
SET FEEDBACK ON
SET TAB OFF

COLUMN USERNAME          FORMAT A30
COLUMN ACCOUNT_STATUS    FORMAT A25
COLUMN PROFILE           FORMAT A25
COLUMN AUTHENTICATION_TYPE FORMAT A22
COLUMN CREATED           FORMAT A20
COLUMN EXPIRY_DATE       FORMAT A20
COLUMN DEFAULT_TABLESPACE FORMAT A25
COLUMN TEMPORARY_TABLESPACE FORMAT A25
COLUMN PRIVILEGE         FORMAT A40
COLUMN GRANTED_ROLE      FORMAT A35
COLUMN DESCRIPTION       FORMAT A60

PROMPT
PROMPT ============================================================
PROMPT 1. SENSITIVE ACCOUNT INVENTORY
PROMPT ============================================================

SELECT
    USERNAME,
    ACCOUNT_STATUS,
    PROFILE,
    AUTHENTICATION_TYPE,
    CREATED,
    EXPIRY_DATE,
    DEFAULT_TABLESPACE,
    TEMPORARY_TABLESPACE
FROM
    DBA_USERS
WHERE
       USERNAME IN (
           'SYS',
           'SYSTEM',
           'DBSNMP',
           'SYSMAN',
           'OUTLN',
           'MDSYS',
           'ORDSYS',
           'WMSYS',
           'XDB',
           'CTXSYS',
           'ANONYMOUS',
           'APEX_PUBLIC_USER'
       )
    OR USERNAME LIKE 'APEX%'
    OR USERNAME LIKE 'ORDS%'
ORDER BY
    USERNAME;

PROMPT
PROMPT ============================================================
PROMPT 2. ALL OPEN ACCOUNTS
PROMPT ============================================================

SELECT
    USERNAME,
    ACCOUNT_STATUS,
    PROFILE,
    AUTHENTICATION_TYPE,
    CREATED
FROM
    DBA_USERS
WHERE
    ACCOUNT_STATUS LIKE 'OPEN%'
ORDER BY
    USERNAME;

PROMPT
PROMPT ============================================================
PROMPT 3. ACCOUNTS WITH ADMINISTRATIVE SYSTEM PRIVILEGES
PROMPT ============================================================

SELECT DISTINCT
    U.USERNAME,
    U.ACCOUNT_STATUS,
    U.PROFILE,
    S.PRIVILEGE,
    S.ADMIN_OPTION
FROM
    DBA_USERS U
JOIN
    DBA_SYS_PRIVS S
ON
    U.USERNAME = S.GRANTEE
WHERE
    S.PRIVILEGE IN (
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
    U.USERNAME,
    S.PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 4. ACCOUNTS WITH DBA ROLE
PROMPT ============================================================

SELECT
    GRANTEE AS USERNAME,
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
PROMPT 5. USERS WITH ANY ADMINISTRATIVE ROLE
PROMPT ============================================================

SELECT
    GRANTEE AS USERNAME,
    GRANTED_ROLE,
    ADMIN_OPTION,
    DEFAULT_ROLE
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
ORDER BY
    GRANTEE,
    GRANTED_ROLE;

PROMPT
PROMPT ============================================================
PROMPT 6. ACCOUNTS USING DEFAULT OR WEAKLY REVIEWED PROFILES
PROMPT ============================================================

SELECT
    USERNAME,
    ACCOUNT_STATUS,
    PROFILE
FROM
    DBA_USERS
WHERE
    PROFILE = 'DEFAULT'
ORDER BY
    USERNAME;

PROMPT
PROMPT ============================================================
PROMPT 7. PASSWORD PROFILE CONFIGURATION
PROMPT ============================================================

SELECT
    PROFILE,
    RESOURCE_NAME,
    LIMIT
FROM
    DBA_PROFILES
WHERE
    RESOURCE_TYPE = 'PASSWORD'
ORDER BY
    PROFILE,
    RESOURCE_NAME;

PROMPT
PROMPT ============================================================
PROMPT 8. ACCOUNTS WITH EXPIRED OR LOCKED STATUS
PROMPT ============================================================

SELECT
    USERNAME,
    ACCOUNT_STATUS,
    PROFILE,
    EXPIRY_DATE
FROM
    DBA_USERS
WHERE
       ACCOUNT_STATUS LIKE '%LOCKED%'
    OR ACCOUNT_STATUS LIKE '%EXPIRED%'
ORDER BY
    ACCOUNT_STATUS,
    USERNAME;

PROMPT
PROMPT ============================================================
PROMPT 9. ACCOUNTS CREATED DURING THE LAST 90 DAYS
PROMPT ============================================================

SELECT
    USERNAME,
    CREATED,
    ACCOUNT_STATUS,
    PROFILE
FROM
    DBA_USERS
WHERE
    CREATED >= SYSDATE - 90
ORDER BY
    CREATED DESC;

PROMPT
PROMPT ============================================================
PROMPT 10. ACCOUNTS WITH POWERFUL ANY PRIVILEGES
PROMPT ============================================================

SELECT
    GRANTEE AS USERNAME,
    PRIVILEGE,
    ADMIN_OPTION
FROM
    DBA_SYS_PRIVS
WHERE
    GRANTEE IN (
        SELECT USERNAME
        FROM DBA_USERS
    )
AND (
       PRIVILEGE LIKE '% ANY TABLE'
    OR PRIVILEGE LIKE '% ANY PROCEDURE'
    OR PRIVILEGE LIKE '% ANY PRIVILEGE'
    OR PRIVILEGE LIKE '% ANY ROLE'
    OR PRIVILEGE LIKE '% ANY DIRECTORY'
)
ORDER BY
    GRANTEE,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 11. SENSITIVE ACCOUNT SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS TOTAL_DATABASE_USERS,
    SUM(CASE
            WHEN ACCOUNT_STATUS LIKE 'OPEN%'
            THEN 1 ELSE 0
        END) AS OPEN_ACCOUNTS,
    SUM(CASE
            WHEN ACCOUNT_STATUS LIKE '%LOCKED%'
            THEN 1 ELSE 0
        END) AS LOCKED_ACCOUNTS,
    SUM(CASE
            WHEN ACCOUNT_STATUS LIKE '%EXPIRED%'
            THEN 1 ELSE 0
        END) AS EXPIRED_ACCOUNTS,
    SUM(CASE
            WHEN PROFILE = 'DEFAULT'
            THEN 1 ELSE 0
        END) AS DEFAULT_PROFILE_ACCOUNTS
FROM
    DBA_USERS;

PROMPT
PROMPT ============================================================
PROMPT 12. SECURITY REVIEW CHECKLIST
PROMPT ============================================================

PROMPT
PROMPT ============================================================
PROMPT SENSITIVE ACCOUNT AUDIT COMPLETED
PROMPT ============================================================

SET VERIFY ON
