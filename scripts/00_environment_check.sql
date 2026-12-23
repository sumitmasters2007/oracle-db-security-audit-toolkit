-- Copyright (c) 2026 Sumit Gupta.
-- All Rights Reserved.
-- Project: Oracle Database Security Audit Toolkit
-- Purpose: Read-only Oracle Database Security Assessment
-- Author: Sumit Gupta
-- Script: 00_environment_check.sql
-- Mode: READ ONLY

SET PAGESIZE 100
SET LINESIZE 200
SET VERIFY OFF
SET FEEDBACK ON

PROMPT ==========================================
PROMPT ORACLE DATABASE ENVIRONMENT INFORMATION
PROMPT ==========================================

SELECT
    name,
    dbid,
    open_mode,
    database_role,
    log_mode
FROM v$database;

PROMPT ==========================================
PROMPT DATABASE VERSION
PROMPT ==========================================

SELECT banner
FROM v$version
WHERE banner LIKE 'Oracle Database%';

PROMPT ==========================================
PROMPT INSTANCE INFORMATION
PROMPT ==========================================

SELECT
    instance_name,
    host_name,
    version,
    status
FROM v$instance;

PROMPT ==========================================
PROMPT CONTAINER INFORMATION
PROMPT ==========================================

SELECT
    sys_context('USERENV','CON_NAME') AS container_name,
    sys_context('USERENV','SESSION_USER') AS session_user
FROM dual;

PROMPT ENVIRONMENT CHECK COMPLETED
