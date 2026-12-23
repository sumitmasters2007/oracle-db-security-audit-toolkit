
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 03_system_privileges_audit.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT


SET PAGESIZE 100
SET LINESIZE 220

COLUMN grantee FORMAT A30
COLUMN privilege FORMAT A45
COLUMN admin_option FORMAT A15

SELECT
    grantee,
    privilege,
    admin_option
FROM dba_sys_privs
WHERE privilege IN (
    'DBA',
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
    'GRANT ANY ROLE'
)
ORDER BY grantee, privilege;

PROMPT ==========================================
PROMPT PRIVILEGE AUDIT COMPLETED
PROMPT ==========================================
