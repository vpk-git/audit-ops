# Python Web Server - Native Stdio MCP Bridge
# Serves the static dashboard assets and executes child process MCP servers over JSON-RPC 2.0 (Stdio)
# No external dependencies (uses standard library only)

import http.server
import socketserver
import json
import subprocess
import sys
import os
import urllib.request
import urllib.error

PORT = 8000

def run_single_mcp_tool(server_name, tool_name, arguments=None):
    logs = []
    
    def log_msg(msg, log_type):
        logs.append({
            "message": msg,
            "type": log_type
        })
        
    script_dir = os.path.dirname(os.path.abspath(__file__))
    
    if "policy" in server_name.lower():
        script_path = os.path.join(script_dir, "mcp_server_policy.py")
    else:
        script_path = os.path.join(script_dir, "mcp_server_infra.py")
        
    log_msg(f"[System] Initiating standalone execution for tool '{tool_name}' on '{server_name}'...", "system-line")
    
    proc = None
    text_content = ""
    try:
        proc = subprocess.Popen(
            [sys.executable, script_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1
        )
        
        # 1. Initialize Handshake
        init_req = {
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "aigaudit-client", "version": "2.0.0"}
            },
            "id": 500
        }
        log_msg(f">>> Initiating handshake with {server_name} over Stdio transport...", "client-line")
        log_msg(init_req, "client-line")
        proc.stdin.write(json.dumps(init_req) + "\n")
        proc.stdin.flush()
        
        resp_line = proc.stdout.readline()
        if resp_line:
            try:
                resp_json = json.loads(resp_line.strip())
                log_msg(f"{server_name} -> Client Response:", "server-line")
                log_msg(resp_json, "server-line")
            except Exception:
                log_msg(f"Failed to parse initialize response: {resp_line}", "error-line")
        
        init_notif = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        proc.stdin.write(json.dumps(init_notif) + "\n")
        proc.stdin.flush()
        
        # 2. List Tools
        list_req = {"jsonrpc": "2.0", "method": "tools/list", "id": 501}
        log_msg(list_req, "client-line")
        proc.stdin.write(json.dumps(list_req) + "\n")
        proc.stdin.flush()
        
        resp_line = proc.stdout.readline()
        if resp_line:
            try:
                resp_json = json.loads(resp_line.strip())
                log_msg(f"{server_name} -> Client Response:", "server-line")
                log_msg(resp_json, "server-line")
            except Exception:
                log_msg(f"Failed to parse tools list response: {resp_line}", "error-line")
                
        # 3. Call Tool
        log_msg(f"Client -> {server_name}: calling tool '{tool_name}'...", "client-line")
        tool_req = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments if arguments is not None else {}
            },
            "id": 502
        }
        log_msg(tool_req, "client-line")
        proc.stdin.write(json.dumps(tool_req) + "\n")
        proc.stdin.flush()
        
        resp_line = proc.stdout.readline()
        if resp_line:
            try:
                resp_json = json.loads(resp_line.strip())
                log_msg(f"{server_name} -> Client: tool response returned 200 OK.", "success-line")
                if "result" in resp_json and "content" in resp_json["result"]:
                    text_content = resp_json["result"]["content"][0].get("text", "")
            except Exception as e:
                log_msg(f"Failed to parse tool response: {str(e)}", "error-line")
        else:
            log_msg("No response received for tool call.", "error-line")
            
    except Exception as e:
        log_msg(f"Error executing subprocess: {str(e)}", "error-line")
    finally:
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                pass
                
    log_msg(f"[System] Standalone execution complete.", "system-line")
    return {
        "logs": logs,
        "evidence": text_content
    }

def run_mcp_audit(model_name="simulation", section="all"):
    logs = []
    
    def log_msg(msg, log_type):
        logs.append({
            "message": msg,
            "type": log_type
        })

    script_dir = os.path.dirname(os.path.abspath(__file__))
    policy_server_script = os.path.join(script_dir, "mcp_server_policy.py")
    infra_server_script = os.path.join(script_dir, "mcp_server_infra.py")

    log_msg("[System] Invoking Stdio MCP client pipeline...", "system-line")

    # Helper to execute the standard JSON-RPC exchange over Stdio for multiple tools
    def execute_server_flow(script_path, server_name, tools_to_call, start_id):
        log_msg(f">>> Initiating handshake with {server_name} over Stdio transport...", "client-line")
        
        proc = None
        results = {}
        try:
            # Using sys.executable to run with the active Python interpreter
            proc = subprocess.Popen(
                [sys.executable, script_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
            
            # 1. Initialize Request
            init_req = {
                "jsonrpc": "2.0",
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "aigaudit-client", "version": "2.0.0"}
                },
                "id": start_id
            }
            log_msg(init_req, "client-line")
            
            proc.stdin.write(json.dumps(init_req) + "\n")
            proc.stdin.flush()
            
            # Read response
            resp_line = proc.stdout.readline()
            if resp_line:
                try:
                    resp_json = json.loads(resp_line.strip())
                    log_msg(f"{server_name} -> Client Response:", "server-line")
                    log_msg(resp_json, "server-line")
                except Exception:
                    log_msg(f"Failed to parse initialize response: {resp_line}", "error-line")
            else:
                log_msg("No response received from server.", "error-line")
                
            # Send initialized notification
            init_notif = {
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }
            proc.stdin.write(json.dumps(init_notif) + "\n")
            proc.stdin.flush()
            
            # 2. List Tools Request
            list_req = {
                "jsonrpc": "2.0",
                "method": "tools/list",
                "id": start_id + 1
            }
            log_msg(list_req, "client-line")
            proc.stdin.write(json.dumps(list_req) + "\n")
            proc.stdin.flush()
            
            resp_line = proc.stdout.readline()
            if resp_line:
                try:
                    resp_json = json.loads(resp_line.strip())
                    log_msg(f"{server_name} -> Client Response:", "server-line")
                    log_msg(resp_json, "server-line")
                except Exception:
                    log_msg(f"Failed to parse tools list response: {resp_line}", "error-line")
            else:
                log_msg("No tools list response received.", "error-line")
            
            # 3. Call Tool Requests sequentially
            curr_id = start_id + 2
            for tool_name in tools_to_call:
                log_msg(f"Client -> {server_name}: calling tool '{tool_name}'...", "client-line")
                tool_req = {
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {}
                    },
                    "id": curr_id
                }
                curr_id += 1
                log_msg(tool_req, "client-line")
                proc.stdin.write(json.dumps(tool_req) + "\n")
                proc.stdin.flush()
                
                resp_line = proc.stdout.readline()
                if resp_line:
                    try:
                        resp_json = json.loads(resp_line.strip())
                        log_msg(f"{server_name} -> Client: tool response returned 200 OK.", "success-line")
                        
                        if "result" in resp_json and "content" in resp_json["result"]:
                            results[tool_name] = resp_json["result"]["content"][0].get("text", "")
                    except Exception as e:
                        log_msg(f"Failed to parse tool response: {str(e)}", "error-line")
                else:
                    log_msg("No tool call response received.", "error-line")
                    
        except Exception as e:
            log_msg(f"Error executing subprocess: {str(e)}", "error-line")
        finally:
            if proc:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    pass
                    
        return results

    # Load custom tools configuration
    custom_path = os.path.join(script_dir, "custom_tools.json")
    policy_tools = ["fetch_security_policy"]
    infra_tools = ["fetch_system_configuration"]
    
    if os.path.exists(custom_path):
        try:
            with open(custom_path, "r", encoding="utf-8") as f:
                custom_data = json.loads(f.read())
                for item in custom_data:
                    server_name = item.get("server", "")
                    tool_name = item.get("tool")
                    if tool_name:
                        if "policy" in server_name.lower():
                            policy_tools.append(tool_name)
                        elif "infra" in server_name.lower() or "infrastructure" in server_name.lower():
                            infra_tools.append(tool_name)
        except Exception:
            pass

    # Run Stdio flow on both servers
    policy_results = execute_server_flow(policy_server_script, "Policy MCP Server", policy_tools, 1)
    infra_results = execute_server_flow(infra_server_script, "Infrastructure MCP Server", infra_tools, 100)

    policy_evidence = policy_results.get("fetch_security_policy", "")
    infra_evidence = infra_results.get("fetch_system_configuration", "")

    jira_evidence = "[]"
    jira_arguments = {}
    if section != "all":
        jira_arguments["jql"] = f"project = 'AIAUDIT' AND (summary ~ '{section}' OR description ~ '{section}' OR labels = '{section}')"
    else:
        jira_arguments["jql"] = "project = 'AIAUDIT'"
        
    log_msg(f"[System] Initiating standalone execution for Jira 'search_issues' tool on section '{section}'...", "system-line")
    try:
        jira_result = run_single_mcp_tool("Infrastructure MCP Server", "search_issues", jira_arguments)
        jira_evidence = jira_result.get("evidence", "[]")
        if "logs" in jira_result:
            logs.extend(jira_result["logs"])
    except Exception as e:
        log_msg(f"Failed to fetch Jira issues: {str(e)}", "error-line")

    ollama_response = None
    
    if model_name != "simulation" and policy_evidence and infra_evidence:
        log_msg(f"[LLM] Packaging prompts and querying assessment engine '{model_name}'...", "system-line")
        
        system_prompt = """You are a professional Information Security Auditor assessing compliance against the ISO 27001:2013 standard. Conduct a detailed gap analysis and return a valid JSON matching this schema:
        {
          "complianceScore": "Percentage string, e.g. '80.0%'",
          "totalGaps": number,
          "maxRisk": "Risk severity string, e.g. 'High'",
          "findings": [
            {
              "controlId": "A.8.13",
              "controlName": "Information backup",
              "rating": "Compliant" | "Partially Compliant" | "Non-Compliant" | "P1 - Critical" | "P2 - High" | "P3 - Medium",
              "gapAnalysis": "Gap description...",
              "risks": "Identified security risks...",
              "remediation": [ "Action 1", "Action 2" ]
            }
          ]
        }"""
        
        try:
            payload = {
                "policies": json.loads(policy_evidence),
                "infrastructure": json.loads(infra_evidence),
                "jiraIssues": json.loads(jira_evidence) if jira_evidence else [],
                "customRegistry": []
            }
        except Exception:
            payload = {
                "policies": policy_evidence,
                "infrastructure": infra_evidence,
                "jiraIssues": jira_evidence,
                "customRegistry": []
            }
            
        prompt = f"{system_prompt}\n\nInput Evidence Payload (Scoped Section: {section}):\n{json.dumps(payload)}"
        
        ollama_url = "http://localhost:11434/api/generate"
        post_data = json.dumps({
            "model": model_name,
            "prompt": prompt,
            "stream": False,
            "format": "json"
        }).encode("utf-8")
        
        try:
            req = urllib.request.Request(
                ollama_url,
                data=post_data,
                headers={"Content-Type": "application/json"}
            )
            # 15 second timeout for local LLM
            with urllib.request.urlopen(req, timeout=15) as response:
                resp_data = json.loads(response.read().decode("utf-8"))
                ollama_response = resp_data.get("response")
                log_msg("[LLM] Received response from Ollama.", "success-line")
                log_msg("[LLM] Compliance assessment complete. Report findings saved.", "success-line")
        except Exception as e:
            log_msg(f"[LLM Error] Connection failed: {str(e)}. Falling back to Simulation report.", "error-line")
            ollama_response = None
    else:
        log_msg("[LLM] Aggregating all registered Server tool findings...", "warn-line")
        log_msg("[LLM] Compliance assessment complete. Report findings saved.", "success-line")
        
    log_msg("[System] Compliance audit execution complete.", "system-line")
    
    return {
        "logs": logs,
        "policy_evidence": policy_evidence,
        "infra_evidence": infra_evidence,
        "jira_evidence": jira_evidence,
        "ollama_response": ollama_response,
        "policy_results": policy_results,
        "infra_results": infra_results
    }

class AuditServerHandler(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/api/custom-tools':
            custom_path = os.path.join(os.path.dirname(__file__), "custom_tools.json")
            tools = []
            if os.path.exists(custom_path):
                try:
                    with open(custom_path, "r", encoding="utf-8") as f:
                        tools = json.loads(f.read())
                except Exception:
                    pass
            response_bytes = json.dumps(tools).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', len(response_bytes))
            self.end_headers()
            self.wfile.write(response_bytes)
        else:
            super().do_GET()

    def do_POST(self):
        if self.path == '/api/run-audit':
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            try:
                req_body = json.loads(post_data.decode('utf-8'))
            except Exception:
                req_body = {}
                
            model_name = req_body.get('model', 'simulation')
            section = req_body.get('section', 'all')
            
            try:
                result = run_mcp_audit(model_name, section)
                response_bytes = json.dumps(result).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', len(response_bytes))
                self.end_headers()
                self.wfile.write(response_bytes)
            except Exception as e:
                err_bytes = json.dumps({"error": str(e)}).encode('utf-8')
                self.send_response(500)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', len(err_bytes))
                self.end_headers()
                self.wfile.write(err_bytes)
        elif self.path == '/api/run-single-tool':
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            try:
                req_body = json.loads(post_data.decode('utf-8'))
            except Exception:
                req_body = {}
                
            server_name = req_body.get('server', '')
            tool_name = req_body.get('tool', '')
            arguments = req_body.get('arguments', {})
            
            try:
                result = run_single_mcp_tool(server_name, tool_name, arguments)
                response_bytes = json.dumps(result).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', len(response_bytes))
                self.end_headers()
                self.wfile.write(response_bytes)
            except Exception as e:
                err_bytes = json.dumps({"error": str(e)}).encode('utf-8')
                self.send_response(500)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', len(err_bytes))
                self.end_headers()
                self.wfile.write(err_bytes)
        elif self.path == '/api/register-tool':
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            try:
                new_tool = json.loads(post_data.decode('utf-8'))
            except Exception:
                new_tool = {}
            
            custom_path = os.path.join(os.path.dirname(__file__), "custom_tools.json")
            tools = []
            if os.path.exists(custom_path):
                try:
                    with open(custom_path, "r", encoding="utf-8") as f:
                        tools = json.loads(f.read())
                except Exception:
                    pass
            
            if new_tool:
                tools.append(new_tool)
                try:
                    with open(custom_path, "w", encoding="utf-8") as f:
                        f.write(json.dumps(tools, indent=2))
                except Exception:
                    pass
                    
            response_bytes = json.dumps({"status": "success"}).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', len(response_bytes))
            self.end_headers()
            self.wfile.write(response_bytes)
        elif self.path == '/api/delete-tool':
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            try:
                req_body = json.loads(post_data.decode('utf-8'))
            except Exception:
                req_body = {}
            
            tool_name = req_body.get('tool')
            custom_path = os.path.join(os.path.dirname(__file__), "custom_tools.json")
            tools = []
            if os.path.exists(custom_path):
                try:
                    with open(custom_path, "r", encoding="utf-8") as f:
                        tools = json.loads(f.read())
                except Exception:
                    pass
            
            if tool_name:
                tools = [t for t in tools if t.get('tool') != tool_name]
                try:
                    with open(custom_path, "w", encoding="utf-8") as f:
                        f.write(json.dumps(tools, indent=2))
                except Exception:
                    pass
                    
            response_bytes = json.dumps({"status": "success"}).encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', len(response_bytes))
            self.end_headers()
            self.wfile.write(response_bytes)
        elif self.path == '/api/create-jira-issue':
            content_length = int(self.headers['Content-Length'])
            post_data = self.rfile.read(content_length)
            try:
                req_body = json.loads(post_data.decode('utf-8'))
            except Exception:
                req_body = {}
                
            summary = req_body.get('summary', '')
            description = req_body.get('description', '')
            project_key = req_body.get('projectKey', 'AIAUDIT')
            issue_type = req_body.get('issueType', 'Task')
            
            arguments = {
                "summary": summary,
                "description": description,
                "projectKey": project_key,
                "issueType": issue_type
            }
            
            try:
                result = run_single_mcp_tool("Infrastructure MCP Server", "create_issue", arguments)
                response_bytes = json.dumps(result).encode('utf-8')
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', len(response_bytes))
                self.end_headers()
                self.wfile.write(response_bytes)
            except Exception as e:
                err_bytes = json.dumps({"error": str(e)}).encode('utf-8')
                self.send_response(500)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', len(err_bytes))
                self.end_headers()
                self.wfile.write(err_bytes)
        else:
            self.send_response(404)
            self.end_headers()

def main():
    backend_dir = os.path.dirname(os.path.abspath(__file__))
    root_dir = os.path.dirname(backend_dir)
    os.chdir(root_dir)
    
    # Enable UTF-8 console output for Python log printing
    sys.stdout.reconfigure(encoding='utf-8')
    
    handler = AuditServerHandler
    # Allow immediate address reuse on restarts
    socketserver.TCPServer.allow_reuse_address = True
    
    with socketserver.TCPServer(("", PORT), handler) as httpd:
        print(f"==========================================================")
        print(f"  AI AUDIT OPS LOCAL WEB SERVER STARTED                   ")
        print(f"  Dashboard available at: http://localhost:{PORT}         ")
        print(f"  Press Ctrl+C to stop the server                        ")
        print(f"==========================================================")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nServer stopped. Exiting.")
            sys.exit(0)

if __name__ == "__main__":
    main()
