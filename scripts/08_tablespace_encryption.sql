
-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Script: 08_tablespace_encryption.sql
-- Author: Sumit Gupta
-- READ ONLY SECURITY AUDIT

SET PAGESIZE 100
SET LINESIZE 180

COLUMN tablespace_name FORMAT A35
COLUMN encrypted FORMAT A15
COLUMN status FORMAT A15

SELECT
    tablespace_name,
    encrypted,
    status
FROM dba_tablespaces
ORDER BY tablespace_name;

PROMPT ==========================================
PROMPT TABLESPACE ENCRYPTION CHECK COMPLETED
PROMPT ==========================================
