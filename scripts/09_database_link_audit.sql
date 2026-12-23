
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 09_database_link_audit.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT

SET ECHO ON
SET FEEDBACK ON
SET VERIFY OFF
SET PAGESIZE 100
SET LINESIZE 220
SET TRIMSPOOL ON
SET TAB OFF

COLUMN OWNER FORMAT A20
COLUMN DB_LINK FORMAT A45
COLUMN USERNAME FORMAT A30
COLUMN HOST FORMAT A80
COLUMN CREATED FORMAT A20

PROMPT
PROMPT ============================================================
PROMPT 1. ALL DATABASE LINKS
PROMPT ============================================================

SELECT
    OWNER,
    DB_LINK,
    USERNAME,
    HOST,
    TO_CHAR(CREATED, 'YYYY-MM-DD HH24:MI:SS') AS CREATED
FROM
    DBA_DB_LINKS
ORDER BY
    OWNER,
    DB_LINK;

PROMPT
PROMPT ============================================================
PROMPT 2. PUBLIC DATABASE LINKS
PROMPT ============================================================

SELECT
    OWNER,
    DB_LINK,
    USERNAME,
    HOST,
    TO_CHAR(CREATED, 'YYYY-MM-DD HH24:MI:SS') AS CREATED
FROM
    DBA_DB_LINKS
WHERE
    OWNER = 'PUBLIC'
ORDER BY
    DB_LINK;

PROMPT
PROMPT ============================================================
PROMPT 3. DATABASE LINKS OWNED BY PRIVILEGED ACCOUNTS
PROMPT ============================================================

SELECT
    L.OWNER,
    L.DB_LINK,
    L.USERNAME,
    L.HOST,
    TO_CHAR(L.CREATED, 'YYYY-MM-DD HH24:MI:SS') AS CREATED
FROM
    DBA_DB_LINKS L
WHERE
    L.OWNER IN (
        SELECT USERNAME
        FROM DBA_ROLE_PRIVS
        WHERE GRANTED_ROLE = 'DBA'
        UNION
        SELECT GRANTEE
        FROM DBA_SYS_PRIVS
        WHERE PRIVILEGE IN (
            'ALTER DATABASE LINK',
            'CREATE DATABASE LINK',
            'CREATE PUBLIC DATABASE LINK'
        )
    )
ORDER BY
    L.OWNER,
    L.DB_LINK;

PROMPT
PROMPT ============================================================
PROMPT 4. DATABASE LINK INVENTORY SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS TOTAL_DATABASE_LINKS,
    SUM(CASE WHEN OWNER = 'PUBLIC' THEN 1 ELSE 0 END)
        AS PUBLIC_DATABASE_LINKS,
    COUNT(DISTINCT OWNER) AS DISTINCT_OWNERS
FROM
    DBA_DB_LINKS;

PROMPT
PROMPT ============================================================
PROMPT 5. DATABASE LINKS BY OWNER
PROMPT ============================================================

SELECT
    OWNER,
    COUNT(*) AS DATABASE_LINK_COUNT
FROM
    DBA_DB_LINKS
GROUP BY
    OWNER
ORDER BY
    DATABASE_LINK_COUNT DESC,
    OWNER;

PROMPT
PROMPT ============================================================
PROMPT 6. SECURITY REVIEW NOTES
PROMPT ============================================================

SET VERIFY ON
