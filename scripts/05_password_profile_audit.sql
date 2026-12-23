
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 05_password_profile_audit.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT


SET PAGESIZE 100
SET LINESIZE 200

COLUMN profile FORMAT A25
COLUMN resource_name FORMAT A35
COLUMN limit FORMAT A25

SELECT
    profile,
    resource_name,
    limit
FROM dba_profiles
WHERE resource_type = 'PASSWORD'
ORDER BY profile, resource_name;

PROMPT ==========================================
PROMPT PASSWORD PROFILE AUDIT COMPLETED
PROMPT ==========================================
