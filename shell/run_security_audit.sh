#!/usr/bin/env bash
# ============================================================================
# Script Name : run_security_audit.sh
# Project     : Oracle Database Security Audit Toolkit
# Author      : Sumit Gupta
# Copyright   : Copyright (c) 2026 Sumit Gupta. All Rights Reserved.
#
# Purpose:
#   Execute Oracle security audit SQL scripts through SQL*Plus.
#
# Requirements:
#   - Linux / Unix
#   - Oracle SQL*Plus installed
#   - Oracle database connectivity
#
# IMPORTANT:
#   This wrapper executes read-only audit scripts.
#   It does not modify database security configuration.
# ============================================================================

set -uo pipefail

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

CONNECTION_STRING="${1:-}"
OUTPUT_DIRECTORY="${2:-./output}"
SQLPLUS="${SQLPLUS:-sqlplus}"

if [[ -z "$CONNECTION_STRING" ]]; then
    echo "Usage:"
    echo "./shell/run_security_audit.sh USERNAME@//HOST:PORT/SERVICE_NAME [OUTPUT_DIR]"
    exit 1
fi

# ---------------------------------------------------------------------------
# Resolve repository and script directories
# ---------------------------------------------------------------------------

SCRIPT_DIRECTORY="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPOSITORY_ROOT="$(dirname "$SCRIPT_DIRECTORY")"
SQL_DIRECTORY="$REPOSITORY_ROOT/scripts"

mkdir -p "$OUTPUT_DIRECTORY"

# ---------------------------------------------------------------------------
# Validate SQL*Plus
# ---------------------------------------------------------------------------

if ! command -v "$SQLPLUS" >/dev/null 2>&1; then
    echo "ERROR: SQL*Plus executable not found."
    echo "Configure SQLPLUS or add SQL*Plus to PATH."
    exit 1
fi

# ---------------------------------------------------------------------------
# Audit configuration
# ---------------------------------------------------------------------------

TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"

EXECUTION_LOG="$OUTPUT_DIRECTORY/security_audit_${TIMESTAMP}.log"

AUDIT_SCRIPTS=(
    "00_environment_check.sql"
    "01_database_information.sql"
    "02_user_security_audit.sql"
    "03_system_privileges_audit.sql"
    "04_role_privileges_audit.sql"
    "05_password_profile_audit.sql"
    "06_audit_configuration.sql"
    "07_unified_audit_review.sql"
    "08_tablespace_encryption.sql"
    "09_database_link_audit.sql"
    "10_public_privileges_audit.sql"
    "11_sensitive_account_audit.sql"
    "12_security_summary.sql"
)

FAILED_SCRIPTS=()

# ---------------------------------------------------------------------------
# Start execution
# ---------------------------------------------------------------------------

echo "============================================================"
echo "ORACLE DATABASE SECURITY AUDIT"
echo "============================================================"
echo "Repository : $REPOSITORY_ROOT"
echo "SQL Scripts: $SQL_DIRECTORY"
echo "Output     : $OUTPUT_DIRECTORY"
echo "Started    : $(date)"
echo

echo "Oracle Security Audit Started: $(date)" > "$EXECUTION_LOG"

# ---------------------------------------------------------------------------
# Execute SQL audit scripts
# ---------------------------------------------------------------------------

for SCRIPT_NAME in "${AUDIT_SCRIPTS[@]}"; do

    SCRIPT_PATH="$SQL_DIRECTORY/$SCRIPT_NAME"

    OUTPUT_FILE="$OUTPUT_DIRECTORY/${SCRIPT_NAME%.sql}_${TIMESTAMP}.log"

    echo "------------------------------------------------------------"
    echo "Executing: $SCRIPT_NAME"

    if [[ ! -f "$SCRIPT_PATH" ]]; then
        echo "ERROR: Missing SQL script: $SCRIPT_NAME"

        echo "MISSING: $SCRIPT_NAME" >> "$EXECUTION_LOG"

        FAILED_SCRIPTS+=("$SCRIPT_NAME")
        continue
    fi

    # Execute SQL*Plus and preserve its exit status.
    if "$SQLPLUS" -L "$CONNECTION_STRING" > "$OUTPUT_FILE" 2>&1 <<EOF
WHENEVER OSERROR EXIT FAILURE
WHENEVER SQLERROR EXIT SQL.SQLCODE
SET ECHO ON
SET SERVEROUTPUT ON
SPOOL ${OUTPUT_FILE}.spool
@${SCRIPT_PATH}
SPOOL OFF
EXIT SUCCESS
EOF
    then
        echo "SUCCESS: $SCRIPT_NAME"
        echo "SUCCESS: $SCRIPT_NAME" >> "$EXECUTION_LOG"
    else
        EXIT_CODE=$?

        echo "FAILED: $SCRIPT_NAME (Exit Code: $EXIT_CODE)"

        echo "FAILED: $SCRIPT_NAME (Exit Code: $EXIT_CODE)" \
            >> "$EXECUTION_LOG"

        FAILED_SCRIPTS+=("$SCRIPT_NAME")
    fi

done

# ---------------------------------------------------------------------------
# Final execution summary
# ---------------------------------------------------------------------------

echo
echo "============================================================"
echo "AUDIT EXECUTION SUMMARY"
echo "============================================================"

TOTAL_SCRIPTS="${#AUDIT_SCRIPTS[@]}"
FAILED_COUNT="${#FAILED_SCRIPTS[@]}"

echo "Total Scripts : $TOTAL_SCRIPTS"
echo "Failed Scripts: $FAILED_COUNT"

if [[ "$FAILED_COUNT" -gt 0 ]]; then

    echo
    echo "Scripts requiring attention:"

    for FAILED_SCRIPT in "${FAILED_SCRIPTS[@]}"; do
        echo " - $FAILED_SCRIPT"
    done

    echo "Failed scripts: ${FAILED_SCRIPTS[*]}" \
        >> "$EXECUTION_LOG"

    echo "Audit completed with errors."
    exit 1
fi

echo
echo "All audit scripts executed successfully."
echo "Completed: $(date)"

echo "Oracle Security Audit Completed: $(date)" \
    >> "$EXECUTION_LOG"

exit 0
