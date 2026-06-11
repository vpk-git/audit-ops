# PowerShell MCP Server - Security Policies (Stdio Transport)
# Implements JSON-RPC 2.0

$ErrorActionPreference = "Stop"
$LogFile = Join-Path $PSScriptRoot "mcp_server_policy.log"
if (Test-Path $LogFile) { Remove-Item $LogFile }

function Log($msg) {
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
    "[$timestamp] $msg" | Out-File -FilePath $LogFile -Append -Encoding utf8
}

Log "Server started."

# Read policies data
$PolicyPath = Join-Path $PSScriptRoot "..\evidence_policy.json"
if (-not (Test-Path $PolicyPath)) {
    Log "Error: Policy file not found at $PolicyPath"
    exit 1
}
$PolicyData = Get-Content -Raw -Path $PolicyPath

function Send-Response($id, $result) {
    $response = @{
        jsonrpc = "2.0"
        id      = $id
        result  = $result
    }
    $json = ConvertTo-Json -InputObject $response -Depth 4 -Compress
    Log "Sending response: $json"
    [Console]::Out.WriteLine($json)
}

function Send-Error($id, $code, $message) {
    $response = @{
        jsonrpc = "2.0"
        id      = $id
        error   = @{
            code    = $code
            message = $message
        }
    }
    $json = ConvertTo-Json -InputObject $response -Depth 4 -Compress
    Log "Sending error: $json"
    [Console]::Out.WriteLine($json)
}

# Main event loop
try {
    while ($null -ne ($line = [Console]::In.ReadLine())) {
        Log "Received raw line: $line"
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        
        $request = $null
        try {
            $request = ConvertFrom-Json $line
        } catch {
            Log "Failed to parse JSON: $_"
            Send-Error $null -32700 "Parse error"
            continue
        }
        
        $method = $request.method
        $id = $request.id
        
        Log "Handling method: $method, id: $id"
        
        switch ($method) {
            "initialize" {
                $result = @{
                    protocolVersion = "2024-11-05"
                    capabilities = @{
                        tools = @{}
                    }
                    serverInfo = @{
                        name = "policy-server"
                        version = "1.0.0"
                    }
                }
                Send-Response $id $result
            }
            "notifications/initialized" {
                Log "Initialized notification received."
                # Notifications do not return responses
            }
            "tools/list" {
                $tools = @(
                    @{
                        name = "fetch_security_policy"
                        description = "Retrieve Acme Corp's defined security policy documents for ISO 27001 assessment (includes password strength, rotation, MFA scopes, and database backup requirements)."
                        inputSchema = @{
                            type = "object"
                            properties = @{}
                        }
                    }
                )
                Send-Response $id @{ tools = $tools }
            }
            "tools/call" {
                $toolName = $request.params.name
                Log "Calling tool: $toolName"
                
                if ($toolName -eq "fetch_security_policy") {
                    $result = @{
                        content = @(
                            @{
                                type = "text"
                                text = $PolicyData
                            }
                        )
                    }
                    Send-Response $id $result
                } else {
                    Send-Error $id -32601 "Tool not found: $toolName"
                }
            }
            "ping" {
                Send-Response $id @{}
            }
            default {
                if ($null -ne $id) {
                    Send-Error $id -32601 "Method not found: $method"
                }
            }
        }
    }
} catch {
    Log "Fatal error in loop: $_"
}
Log "Server exiting."
