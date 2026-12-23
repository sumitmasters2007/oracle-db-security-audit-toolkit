
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 07_unified_audit_review.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT


SET ECHO ON
SET FEEDBACK ON
SET VERIFY OFF
SET PAGESIZE 100
SET LINESIZE 240
SET TRIMSPOOL ON
SET TAB OFF

COLUMN DBUSERNAME FORMAT A25
COLUMN ACTION_NAME FORMAT A35
COLUMN OBJECT_SCHEMA FORMAT A25
COLUMN OBJECT_NAME FORMAT A35
COLUMN USERHOST FORMAT A35
COLUMN CLIENT_PROGRAM_NAME FORMAT A35
COLUMN UNIFIED_AUDIT_POLICIES FORMAT A45
COLUMN EVENT_TIMESTAMP FORMAT A30

PROMPT
PROMPT ============================================================
PROMPT ORACLE UNIFIED AUDIT TRAIL SECURITY ASSESSMENT
PROMPT Copyright (c) 2026 Sumit Gupta. All Rights Reserved.
PROMPT ============================================================

PROMPT
PROMPT ============================================================
PROMPT 1. RECENT UNIFIED AUDIT RECORDS - LAST 30 DAYS
PROMPT ============================================================

SELECT
    EVENT_TIMESTAMP,
    DBUSERNAME,
    ACTION_NAME,
    OBJECT_SCHEMA,
    OBJECT_NAME,
    RETURN_CODE,
    USERHOST,
    CLIENT_PROGRAM_NAME,
    UNIFIED_AUDIT_POLICIES
FROM
    UNIFIED_AUDIT_TRAIL
WHERE
    EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '30' DAY
ORDER BY
    EVENT_TIMESTAMP DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT
PROMPT ============================================================
PROMPT 2. FAILED DATABASE OPERATIONS - LAST 30 DAYS
PROMPT ============================================================

SELECT
    EVENT_TIMESTAMP,
    DBUSERNAME,
    ACTION_NAME,
    OBJECT_SCHEMA,
    OBJECT_NAME,
    RETURN_CODE,
    USERHOST,
    CLIENT_PROGRAM_NAME
FROM
    UNIFIED_AUDIT_TRAIL
WHERE
    EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '30' DAY
    AND RETURN_CODE <> 0
ORDER BY
    EVENT_TIMESTAMP DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT
PROMPT ============================================================
PROMPT 3. PRIVILEGED DATABASE ACTIVITY - LAST 30 DAYS
PROMPT ============================================================

SELECT
    EVENT_TIMESTAMP,
    DBUSERNAME,
    ACTION_NAME,
    RETURN_CODE,
    USERHOST,
    UNIFIED_AUDIT_POLICIES
FROM
    UNIFIED_AUDIT_TRAIL
WHERE
    EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '30' DAY
    AND (
        DBUSERNAME IN ('SYS', 'SYSTEM')
        OR ACTION_NAME IN (
            'CREATE USER',
            'ALTER USER',
            'DROP USER',
            'GRANT',
            'REVOKE',
            'ALTER SYSTEM',
            'ALTER DATABASE',
            'CREATE ROLE',
            'DROP ROLE'
        )
    )
ORDER BY
    EVENT_TIMESTAMP DESC
FETCH FIRST 200 ROWS ONLY;

PROMPT
PROMPT ============================================================
PROMPT 4. AUDIT ACTIVITY BY DATABASE USER
PROMPT ============================================================

SELECT
    DBUSERNAME,
    COUNT(*) AS TOTAL_AUDIT_EVENTS,
    SUM(
        CASE
            WHEN RETURN_CODE <> 0 THEN 1
            ELSE 0
        END
    ) AS FAILED_EVENTS,
    COUNT(DISTINCT ACTION_NAME) AS DISTINCT_ACTIONS
FROM
    UNIFIED_AUDIT_TRAIL
WHERE
    EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '30' DAY
GROUP BY
    DBUSERNAME
ORDER BY
    TOTAL_AUDIT_EVENTS DESC;

PROMPT
PROMPT ============================================================
PROMPT 5. FAILED OPERATIONS BY USER AND ACTION
PROMPT ============================================================

SELECT
    DBUSERNAME,
    ACTION_NAME,
    RETURN_CODE,
    COUNT(*) AS FAILURE_COUNT
FROM
    UNIFIED_AUDIT_TRAIL
WHERE
    EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '30' DAY
    AND RETURN_CODE <> 0
GROUP BY
    DBUSERNAME,
    ACTION_NAME,
    RETURN_CODE
ORDER BY
    FAILURE_COUNT DESC;

PROMPT
PROMPT ============================================================
PROMPT 6. AUDIT EVENTS BY POLICY
PROMPT ============================================================

SELECT
    UNIFIED_AUDIT_POLICIES,
    COUNT(*) AS EVENT_COUNT
FROM
    UNIFIED_AUDIT_TRAIL
WHERE
    EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '30' DAY
GROUP BY
    UNIFIED_AUDIT_POLICIES
ORDER BY
    EVENT_COUNT DESC;

PROMPT
PROMPT ============================================================
PROMPT 7. AUDIT EVENTS BY CLIENT HOST
PROMPT ============================================================

SELECT
    USERHOST,
    COUNT(*) AS EVENT_COUNT,
    COUNT(DISTINCT DBUSERNAME) AS DISTINCT_USERS
FROM
    UNIFIED_AUDIT_TRAIL
WHERE
    EVENT_TIMESTAMP >= SYSTIMESTAMP - INTERVAL '30' DAY
GROUP BY
    USERHOST
ORDER BY
    EVENT_COUNT DESC
FETCH FIRST 100 ROWS ONLY;

PROMPT
PROMPT ============================================================
PROMPT 8. SECURITY REVIEW CHECKLIST
PROMPT ============================================================


SET VERIFY ON
