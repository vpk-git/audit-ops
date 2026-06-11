# Python MCP Server - Security Policies (Stdio Transport)
# Implements JSON-RPC 2.0 using standard libraries only (no external dependencies)

import sys
import json
import os

# Set up logging to file (stdout is reserved for JSON-RPC)
log_path = os.path.join(os.path.dirname(__file__), "mcp_server_policy_py.log")
log_file = open(log_path, "w", encoding="utf-8")

def log(msg):
    log_file.write(f"{msg}\n")
    log_file.flush()

log("Policy Server started.")

# Load policy data
policy_path = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "evidence_policy.json"))
try:
    with open(policy_path, "r", encoding="utf-8") as f:
        policy_data = f.read()
except Exception as e:
    log(f"Error loading policies: {str(e)}")
    sys.exit(1)

def send_response(id_val, result):
    response = {
        "jsonrpc": "2.0",
        "id": id_val,
        "result": result
    }
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()

def send_error(id_val, code, message):
    response = {
        "jsonrpc": "2.0",
        "id": id_val,
        "error": {
            "code": code,
            "message": message
        }
    }
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()

# Main processing loop
try:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        log(f"Received: {line}")
        
        try:
            req = json.loads(line)
        except Exception as e:
            log(f"Parse error: {str(e)}")
            send_error(None, -32700, "Parse error")
            continue
            
        method = req.get("method")
        id_val = req.get("id")
        
        if method == "initialize":
            send_response(id_val, {
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "policy-server-python",
                    "version": "1.0.0"
                }
            })
        elif method == "notifications/initialized":
            log("Initialized notification received.")
        elif method == "tools/list":
            tools = [
                {
                    "name": "fetch_security_policy",
                    "description": "Retrieve Acme Corp's defined security policy documents for ISO 27001 assessment (includes password strength, rotation, MFA scopes, and database backup requirements).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                }
            ]
            
            # Load custom tools dynamically
            custom_path = os.path.join(os.path.dirname(__file__), "custom_tools.json")
            if os.path.exists(custom_path):
                try:
                    with open(custom_path, "r", encoding="utf-8") as cf:
                        custom_data = json.loads(cf.read())
                        for item in custom_data:
                            if "policy" in item.get("server", "").lower():
                                tools.append({
                                    "name": item.get("tool"),
                                    "description": item.get("description"),
                                    "inputSchema": {"type": "object", "properties": {}}
                                })
                except Exception as e:
                    log(f"Error loading custom tools: {str(e)}")
                    
            send_response(id_val, {"tools": tools})
        elif method == "tools/call":
            params = req.get("params", {})
            tool_name = params.get("name")
            log(f"Calling tool: {tool_name}")
            
            if tool_name == "fetch_security_policy":
                send_response(id_val, {
                    "content": [
                        {
                            "type": "text",
                            "text": policy_data
                        }
                    ]
                })
            else:
                # Check custom tools configuration
                custom_path = os.path.join(os.path.dirname(__file__), "custom_tools.json")
                tool_found = False
                if os.path.exists(custom_path):
                    try:
                        with open(custom_path, "r", encoding="utf-8") as cf:
                            custom_data = json.loads(cf.read())
                            for item in custom_data:
                                if item.get("tool") == tool_name and "policy" in item.get("server", "").lower():
                                    send_response(id_val, {
                                        "content": [
                                            {
                                                "type": "text",
                                                "text": json.dumps(item.get("evidence"), indent=2)
                                            }
                                        ]
                                    })
                                    tool_found = True
                                    break
                    except Exception as e:
                        log(f"Error executing custom tool: {str(e)}")
                        
                if not tool_found:
                    send_error(id_val, -32601, f"Tool not found: {tool_name}")
        elif method == "ping":
            send_response(id_val, {})
        else:
            if id_val is not None:
                send_error(id_val, -32601, f"Method not found: {method}")
except Exception as e:
    log(f"Fatal error: {str(e)}")
finally:
    log_file.close()
