# PowerShell MCP Server - Infrastructure Configuration (Stdio Transport)
# Implements JSON-RPC 2.0

$ErrorActionPreference = "Stop"
$LogFile = Join-Path $PSScriptRoot "mcp_server_infra.log"
if (Test-Path $LogFile) { Remove-Item $LogFile }

function Log($msg) {
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
    "[$timestamp] $msg" | Out-File -FilePath $LogFile -Append -Encoding utf8
}

Log "Server started."

# Read infra data
$InfraPath = Join-Path $PSScriptRoot "..\evidence_infra.json"
if (-not (Test-Path $InfraPath)) {
    Log "Error: Infrastructure file not found at $InfraPath"
    exit 1
}
$InfraData = Get-Content -Raw -Path $InfraPath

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
                        name = "infra-server"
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
                        name = "fetch_system_configuration"
                        description = "Retrieve Acme Corp's actual infrastructure state and configuration logs (includes active users, password policies, backup logs, and database status)."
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
                
                if ($toolName -eq "fetch_system_configuration") {
                    $result = @{
                        content = @(
                            @{
                                type = "text"
                                text = $InfraData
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
