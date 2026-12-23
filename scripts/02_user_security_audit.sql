
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 02_user_security_audit.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT

SET PAGESIZE 100
SET LINESIZE 220

COLUMN username FORMAT A30
COLUMN account_status FORMAT A25
COLUMN profile FORMAT A25
COLUMN authentication_type FORMAT A20

SELECT
    username,
    account_status,
    profile,
    authentication_type,
    created,
    expiry_date,
    lock_date
FROM dba_users
ORDER BY username;

PROMPT ==========================================
PROMPT ACCOUNTS WITH UNLOCKED STATUS
PROMPT ==========================================

SELECT
    username,
    account_status,
    profile,
    expiry_date
FROM dba_users
WHERE account_status LIKE 'OPEN%'
ORDER BY username;

PROMPT ==========================================
PROMPT DEFAULT PROFILE ACCOUNTS
PROMPT ==========================================

SELECT
    username,
    account_status,
    profile
FROM dba_users
WHERE profile = 'DEFAULT'
ORDER BY username;
