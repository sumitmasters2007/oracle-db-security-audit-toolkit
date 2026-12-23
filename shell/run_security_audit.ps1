# ============================================================================
# Script Name : run_security_audit.ps1
# Project     : Oracle Database Security Audit Toolkit
# Author      : Sumit Gupta
# Copyright   : Copyright (c) 2026 Sumit Gupta. All Rights Reserved.
#
# Purpose:
#   Execute Oracle security audit SQL scripts through SQL*Plus.
#
# Requirements:
#   - Windows PowerShell 5.1 or later
#   - Oracle SQL*Plus installed and accessible
#   - Oracle database connectivity
#
# IMPORTANT:
#   This wrapper executes read-only audit scripts.
#   It does not modify database security configuration.
# ============================================================================

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ConnectionString,

    [Parameter(Mandatory = $false)]
    [string]$SqlPlusPath = "sqlplus",

    [Parameter(Mandatory = $false)]
    [string]$OutputDirectory = ".\output"
)

$ErrorActionPreference = "Stop"

# Resolve repository root from script location.
$RepositoryRoot = Split-Path -Parent $PSScriptRoot

$ScriptsDirectory = Join-Path $RepositoryRoot "scripts"

# Create output directory if required.
if (!(Test-Path $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force |
        Out-Null
}

$OutputDirectory = (Resolve-Path $OutputDirectory).Path

# Ordered execution list.
$AuditScripts = @(
    "00_environment_check.sql",
    "01_database_information.sql",
    "02_user_security_audit.sql",
    "03_system_privileges_audit.sql",
    "04_role_privileges_audit.sql",
    "05_password_profile_audit.sql",
    "06_audit_configuration.sql",
    "07_unified_audit_review.sql",
    "08_tablespace_encryption.sql",
    "09_database_link_audit.sql",
    "10_public_privileges_audit.sql",
    "11_sensitive_account_audit.sql",
    "12_security_summary.sql"
)

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

$ExecutionLog = Join-Path $OutputDirectory `
    "security_audit_$Timestamp.log"

$FailedScripts = @()

Write-Host ""
Write-Host "=============================================="
Write-Host "ORACLE DATABASE SECURITY AUDIT"
Write-Host "=============================================="
Write-Host "Repository : $RepositoryRoot"
Write-Host "Scripts    : $ScriptsDirectory"
Write-Host "Output     : $OutputDirectory"
Write-Host ""

"Oracle Security Audit Started: $(Get-Date)" |
    Out-File -FilePath $ExecutionLog -Encoding utf8

foreach ($ScriptName in $AuditScripts) {

    $ScriptPath = Join-Path $ScriptsDirectory $ScriptName

    if (!(Test-Path $ScriptPath)) {
        $Message = "MISSING SCRIPT: $ScriptName"

        Write-Warning $Message
        Add-Content -Path $ExecutionLog -Value $Message

        $FailedScripts += $ScriptName
        continue
    }

    $OutputFile = Join-Path $OutputDirectory `
        "$($ScriptName -replace '\.sql$', '')_$Timestamp.log"

    Write-Host "Executing: $ScriptName"

    Add-Content -Path $ExecutionLog `
        -Value "Executing: $ScriptName"

    # Build SQL*Plus input.
    $SqlInput = @"
WHENEVER OSERROR EXIT FAILURE
WHENEVER SQLERROR EXIT SQL.SQLCODE
SET ECHO ON
SET SERVEROUTPUT ON
SPOOL "$OutputFile"
@"$ScriptPath"
SPOOL OFF
EXIT SUCCESS
"@

    try {
        $SqlInput | & $SqlPlusPath -L $ConnectionString 2>&1 |
            Tee-Object -FilePath $OutputFile -Append

        $ExitCode = $LASTEXITCODE

        if ($ExitCode -ne 0) {
            $Message = "FAILED: $ScriptName (Exit Code: $ExitCode)"

            Write-Warning $Message
            Add-Content -Path $ExecutionLog -Value $Message

            $FailedScripts += $ScriptName
        }
        else {
            $Message = "SUCCESS: $ScriptName"

            Write-Host $Message -ForegroundColor Green
            Add-Content -Path $ExecutionLog -Value $Message
        }
    }
    catch {
        $Message = "ERROR: $ScriptName - $($_.Exception.Message)"

        Write-Warning $Message
        Add-Content -Path $ExecutionLog -Value $Message

        $FailedScripts += $ScriptName
    }
}

Write-Host ""
Write-Host "=============================================="
Write-Host "AUDIT EXECUTION SUMMARY"
Write-Host "=============================================="

Write-Host "Total Scripts : $($AuditScripts.Count)"
Write-Host "Failed Scripts: $($FailedScripts.Count)"

if ($FailedScripts.Count -gt 0) {

    Write-Host ""
    Write-Host "Scripts requiring attention:"

    $FailedScripts | ForEach-Object {
        Write-Host " - $_"
    }

    Add-Content -Path $ExecutionLog `
        -Value "Failed scripts: $($FailedScripts -join ', ')"

    Write-Host ""
    Write-Host "Audit completed with errors." -ForegroundColor Yellow

    exit 1
}

Write-Host ""
Write-Host "All audit scripts executed successfully." `
    -ForegroundColor Green

Add-Content -Path $ExecutionLog `
    -Value "Oracle Security Audit Completed: $(Get-Date)"

exit 0
