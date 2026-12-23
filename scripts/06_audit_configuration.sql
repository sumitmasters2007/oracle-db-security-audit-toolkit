
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 06_audit_configuration.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT


SET ECHO ON
SET FEEDBACK ON
SET VERIFY OFF
SET PAGESIZE 100
SET LINESIZE 220
SET TRIMSPOOL ON
SET TAB OFF

COLUMN NAME FORMAT A35
COLUMN VALUE FORMAT A35
COLUMN USER_NAME FORMAT A30
COLUMN PROXY_NAME FORMAT A25
COLUMN AUDIT_OPTION FORMAT A45
COLUMN PRIVILEGE FORMAT A40
COLUMN SUCCESS FORMAT A15
COLUMN FAILURE FORMAT A15
COLUMN OWNER FORMAT A25
COLUMN OBJECT_NAME FORMAT A35
COLUMN OBJECT_TYPE FORMAT A20
COLUMN POLICY_NAME FORMAT A40
COLUMN AUDIT_OPTION_TYPE FORMAT A25
COLUMN ENABLED_OPTION FORMAT A20
COLUMN ENTITY_NAME FORMAT A30
COLUMN ENTITY_TYPE FORMAT A20

PROMPT
PROMPT ============================================================
PROMPT ORACLE DATABASE AUDIT CONFIGURATION ASSESSMENT
PROMPT Copyright (c) 2026 Sumit Gupta. All Rights Reserved.
PROMPT ============================================================

PROMPT
PROMPT ============================================================
PROMPT 1. DATABASE AUDIT TRAIL CONFIGURATION
PROMPT ============================================================

SELECT
    NAME,
    VALUE
FROM
    V$PARAMETER
WHERE
    NAME = 'audit_trail';

PROMPT
PROMPT ============================================================
PROMPT 2. TRADITIONAL STATEMENT AUDIT CONFIGURATION
PROMPT ============================================================

SELECT
    USER_NAME,
    PROXY_NAME,
    AUDIT_OPTION,
    SUCCESS,
    FAILURE
FROM
    DBA_STMT_AUDIT_OPTS
ORDER BY
    USER_NAME,
    AUDIT_OPTION;

PROMPT
PROMPT ============================================================
PROMPT 3. PRIVILEGE AUDIT CONFIGURATION
PROMPT ============================================================

SELECT
    USER_NAME,
    PRIVILEGE,
    SUCCESS,
    FAILURE
FROM
    DBA_PRIV_AUDIT_OPTS
ORDER BY
    USER_NAME,
    PRIVILEGE;

PROMPT
PROMPT ============================================================
PROMPT 4. OBJECT AUDIT CONFIGURATION
PROMPT ============================================================

SELECT
    OWNER,
    OBJECT_NAME,
    OBJECT_TYPE,
    ALT,
    AUD,
    COM,
    DEL,
    GRA,
    IND,
    INS,
    LOC,
    REN,
    SEL,
    UPD,
    REF,
    EXE
FROM
    DBA_OBJ_AUDIT_OPTS
ORDER BY
    OWNER,
    OBJECT_NAME;

PROMPT
PROMPT ============================================================
PROMPT 5. DEFINED UNIFIED AUDIT POLICIES
PROMPT ============================================================

SELECT
    POLICY_NAME,
    AUDIT_OPTION_TYPE,
    AUDIT_OPTION,
    CONDITION_EVAL_OPT,
    CONDITION
FROM
    AUDIT_UNIFIED_POLICIES
ORDER BY
    POLICY_NAME,
    AUDIT_OPTION_TYPE,
    AUDIT_OPTION;

PROMPT
PROMPT ============================================================
PROMPT 6. ENABLED UNIFIED AUDIT POLICIES
PROMPT ============================================================

SELECT
    USER_NAME,
    POLICY_NAME,
    ENABLED_OPTION,
    ENTITY_NAME,
    ENTITY_TYPE,
    SUCCESS,
    FAILURE
FROM
    AUDIT_UNIFIED_ENABLED_POLICIES
ORDER BY
    POLICY_NAME,
    USER_NAME;

PROMPT
PROMPT ============================================================
PROMPT 7. UNIFIED AUDITING AVAILABILITY
PROMPT ============================================================

SELECT
    PARAMETER,
    VALUE
FROM
    V$OPTION
WHERE
    PARAMETER = 'Unified Auditing';

PROMPT
PROMPT ============================================================
PROMPT 8. OBJECT AUDIT CONFIGURATION SUMMARY
PROMPT ============================================================

SELECT
    COUNT(*) AS TOTAL_AUDITED_OBJECTS
FROM
    DBA_OBJ_AUDIT_OPTS
WHERE
    ALT <> '-'
    OR AUD <> '-'
    OR COM <> '-'
    OR DEL <> '-'
    OR GRA <> '-'
    OR IND <> '-'
    OR INS <> '-'
    OR LOC <> '-'
    OR REN <> '-'
    OR SEL <> '-'
    OR UPD <> '-'
    OR REF <> '-'
    OR EXE <> '-';

PROMPT
PROMPT ============================================================
PROMPT 9. SECURITY REVIEW CHECKLIST
PROMPT ============================================================

PROMPT [REVIEW] Database auditing configuration.
PROMPT [REVIEW] Traditional statement audit coverage.
PROMPT [REVIEW] Privilege audit coverage.
PROMPT [REVIEW] Object audit configuration.
PROMPT [REVIEW] Defined unified audit policies.
PROMPT [REVIEW] Enabled unified audit policies.
PROMPT [REVIEW] Auditing of privileged activities.
PROMPT [REVIEW] Audit retention and protection.
PROMPT
PROMPT ============================================================
PROMPT AUDIT CONFIGURATION ASSESSMENT COMPLETED
PROMPT ============================================================

PROMPT All queries are read-only.
PROMPT Findings require DBA and security-team validation.
PROMPT No audit policies or database settings were modified.

SET VERIFY ON
