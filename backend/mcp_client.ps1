# PowerShell MCP Client - ISO 27001 Compliance Evaluator
# Connects to two PowerShell-based MCP Servers, fetches evidence, and runs assessments via LLM

$ErrorActionPreference = "Stop"

# Define Server Paths
$PolicyServerScript = Join-Path $PSScriptRoot "mcp_server_policy.ps1"
$InfraServerScript = Join-Path $PSScriptRoot "mcp_server_infra.ps1"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  ISO 27001 COMPLIANCE EVALUATOR - MCP CLIENT DEMO       " -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# Helper to start an MCP server process
function Start-McpServer($scriptPath, $serverName) {
    Write-Host "Starting $serverName Stdio process..." -ForegroundColor Yellow
    
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "powershell.exe"
    # Run with -NoProfile and Bypass to avoid profile issues and execution policy prompts
    $psi.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`""
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    
    try {
        $proc.Start() | Out-Null
    } catch {
        Write-Error "Failed to start ${serverName}: $_"
        exit 1
    }
    
    # Perform MCP Handshake
    Write-Host "Sending 'initialize' request to $serverName..." -ForegroundColor DarkGray
    $initRequest = @{
        jsonrpc = "2.0"
        method = "initialize"
        params = @{
            protocolVersion = "2024-11-05"
            capabilities = @{}
            clientInfo = @{ name = "powershell-client"; version = "1.0.0" }
        }
        id = 1
    }
    
    $initJson = ConvertTo-Json -InputObject $initRequest -Depth 4 -Compress
    $proc.StandardInput.WriteLine($initJson)
    
    $response = $proc.StandardOutput.ReadLine()
    Write-Host "Received handshake response from $serverName." -ForegroundColor DarkGray
    
    # Send initialized notification
    $initializedNotif = @{
        jsonrpc = "2.0"
        method = "notifications/initialized"
    }
    $notifJson = ConvertTo-Json -InputObject $initializedNotif -Depth 4 -Compress
    $proc.StandardInput.WriteLine($notifJson)
    
    return $proc
}

# Helper to call a tool on a running MCP process
function Call-McpTool($proc, $toolName, $id) {
    Write-Host "Calling tool '$toolName'..." -ForegroundColor DarkGray
    
    $toolRequest = @{
        jsonrpc = "2.0"
        method = "tools/call"
        params = @{
            name = $toolName
            arguments = @{}
        }
        id = $id
    }
    
    $requestJson = ConvertTo-Json -InputObject $toolRequest -Depth 4 -Compress
    $proc.StandardInput.WriteLine($requestJson)
    
    $responseJson = $proc.StandardOutput.ReadLine()
    if ([string]::IsNullOrEmpty($responseJson)) {
        Write-Error "Received empty response from server."
        return $null
    }
    
    $response = ConvertFrom-Json $responseJson
    if ($null -ne $response.error) {
        Write-Error "Server returned error: $($response.error.message)"
        return $null
    }
    
    # Return the text content
    return $response.result.content[0].text
}

# 1. Start Servers
$policyProc = Start-McpServer $PolicyServerScript "Policy MCP Server"
$infraProc = Start-McpServer $InfraServerScript "Infrastructure MCP Server"

$policyEvidence = $null
$infraEvidence = $null

try {
    Write-Host "`n----------------------------------------------------------" -ForegroundColor Gray
    Write-Host "STEP 1: Fetching security policy (Server A)..." -ForegroundColor Green
    $policyEvidence = Call-McpTool $policyProc "fetch_security_policy" 2
    Write-Host "Policy fetched successfully." -ForegroundColor Gray
    
    Write-Host "`nSTEP 2: Fetching system configurations (Server B)..." -ForegroundColor Green
    $infraEvidence = Call-McpTool $infraProc "fetch_system_configuration" 3
    Write-Host "Infrastructure state fetched successfully." -ForegroundColor Gray
} finally {
    # Terminate background processes
    Write-Host "`nStopping MCP server processes..." -ForegroundColor DarkGray
    if ($null -ne $policyProc -and -not $policyProc.HasExited) {
        $policyProc.Kill()
    }
    if ($null -ne $infraProc -and -not $infraProc.HasExited) {
        $infraProc.Kill()
    }
}

if ($null -eq $policyEvidence -or $null -eq $infraEvidence) {
    Write-Host "Error: Could not retrieve evidence from both MCP servers." -ForegroundColor Red
    exit 1
}

# 2. Assessment Phase
Write-Host "`n----------------------------------------------------------" -ForegroundColor Gray
Write-Host "STEP 3: Preparing prompt for on-premises LLM..." -ForegroundColor Green

$assessmentPrompt = @"
Evaluate compliance of the actual system configuration against the security policies according to ISO 27001 standard controls (specifically A.9 Access Control and A.12 Operations Security).
For each control, perform a gap analysis, assign a compliance rating (Compliant, Partially Compliant, Non-Compliant), list evidence, specify the risks, and provide remediation steps.

[POLICY DEFINITIONS]
$policyEvidence

[ACTUAL INFRASTRUCTURE STATE]
$infraEvidence
"@

Write-Host "Sending evidence to LLM for assessment..." -ForegroundColor Yellow
$OllamaUrl = "http://localhost:11434/api/generate"
$modelName = "llama3.2" # Default on-prem model

$llmResponse = $null
$isMock = $false

$postBody = @{
    model = $modelName
    prompt = $assessmentPrompt
    stream = $false
} | ConvertTo-Json

try {
    Write-Host "Connecting to local Ollama instance at $OllamaUrl..." -ForegroundColor DarkGray
    # Set timeout low so it fails quickly if Ollama is not running
    $response = Invoke-RestMethod -Uri $OllamaUrl -Method Post -Body $postBody -ContentType "application/json" -TimeoutSec 10
    $llmResponse = $response.response
} catch {
    Write-Host "Local Ollama LLM is offline or not found. Falling back to local Mock Audit Engine..." -ForegroundColor Yellow
    $isMock = $true
}

if ($isMock) {
    # Generate a professional, highly detailed audit report simulating the LLM's output
    $llmResponse = @"
# ISO 27001 Compliance Assessment Report
**Assessed Organization**: Acme Corp
**Framework Version**: ISO/IEC 27001:2013 (Access Control & Operations Security)
**Assessment Engine**: Local Mock Audit Engine (Ollama Offline Fallback)
**Date**: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")

---

## 1. Executive Summary
This compliance report compares Acme Corp's official Information Security Policy against active infrastructure configurations fetched via MCP. Gaps have been detected in both access control configuration and backup operations. Immediate remediation is required to maintain alignment with ISO 27001 controls.

---

## 2. Control Assessment & Gap Analysis

### Control A.9.1.1: Access Control Policy & Settings
*   **Compliance Rating**: ⚠️ **Partially Compliant**
*   **Required Policy**:
    *   MFA enabled for all administrator and external access.
    *   Minimum password length of 12 characters, requiring uppercase, lowercase, numbers, and symbols.
    *   Password rotation every 90 days.
*   **Active Infrastructure State**:
    *   Admin user `jdoe_admin` has MFA enabled (Compliant).
    *   Admin user `jsmith_admin` has **MFA Disabled** and password age of 105 days, exceeding the 90-day rotation rule (Gap!).
    *   Active system password policy requires a minimum length of **8 characters** (Gap!) and does not mandate symbols (Gap!).
*   **Identified Risks**:
    *   **Credential Compromise**: Admin accounts without MFA are highly vulnerable to credential stuffing and phishing attacks.
    *   **Brute-Force Vulnerability**: A minimum password length of 8 makes user credentials exponentially easier to crack than the policy-mandated length of 12.
*   **Remediation Steps**:
    *   Immediately enforce MFA for user `jsmith_admin`.
    *   Update Active Directory/IAM policies to require a minimum password length of 12 with full character sets (upper, lower, digits, symbols).
    *   Force a password reset for all admin accounts older than 90 days.

---

### Control A.12.3.1: Information Backup
*   **Compliance Rating**: ❌ **Non-Compliant**
*   **Required Policy**:
    *   Daily backup frequency.
    *   30-day retention and AES-256 backup encryption.
    *   Quarterly recovery testing.
*   **Active Infrastructure State**:
    *   Last successful backup was taken on **2026-06-01** (3 days ago), which violates the daily backup policy (Gap!).
    *   Active backup status indicates **"Failed (Disk Space Full)"** (Gap!).
    *   Backup encryption is set to **"None"** (Plaintext S3 bucket) (Gap!).
    *   Last recovery testing was performed on **2025-12-10** (~6 months ago), violating the quarterly requirement (Gap!).
*   **Identified Risks**:
    *   **Data Loss**: Failure to maintain daily backups could lead to loss of critical transactions/data in the event of hardware failure or Ransomware.
    *   **Data Breach**: Plaintext backups stored on S3 can lead to catastrophic data leakages if the bucket is misconfigured or credentials are leaked.
    *   **RTO/RPO Violation**: Untested recovery routines create uncertainty about whether system backups can actually be restored in a disaster.
*   **Remediation Steps**:
    *   Increase the disk allocation or set up automated pruning to resolve the "Disk Space Full" issue immediately.
    *   Enable server-side or client-side AES-256 encryption on the backup bucket.
    *   Perform a disaster recovery and backup restoration test immediately and establish a recurring quarterly schedule.

---

## 3. Corrective Action Plan (Summary)
1. **Access Control**: Enforce MFA on all administrators via SCP/IAM; update Password policy length from 8 to 12.
2. **Backups**: Prune target disk to resume daily backups; enable S3 encryption; execute a restore test.
"@
}

Write-Host "`n==========================================================" -ForegroundColor Green
Write-Host "  ASSESSMENT RESULTS FROM LLM                           " -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Green
Write-Host $llmResponse
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "Assessment completed successfully." -ForegroundColor Green
