# Python MCP Server - Infrastructure Configuration (Stdio Transport)
# Implements JSON-RPC 2.0 using standard libraries only (no external dependencies)

import sys
import json
import os
import urllib.request
import base64

# Set up logging to file (stdout is reserved for JSON-RPC)
log_path = os.path.join(os.path.dirname(__file__), "mcp_server_infra_py.log")
log_file = open(log_path, "w", encoding="utf-8")

def log(msg):
    log_file.write(f"{msg}\n")
    log_file.flush()

def load_jira_config():
    config_path = os.path.join(os.path.dirname(__file__), "config.json")
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as cf:
                config = json.loads(cf.read())
                domain = config.get("jira_domain", "")
                email = config.get("jira_email", "")
                token = config.get("jira_api_token", "")
                if domain and "your-domain" not in domain and email and "your-email" not in email and token and "your-token" not in token:
                    return domain, email, token
        except Exception:
            pass
    return None

def fetch_live_jira_issues(domain, email, token, jql_query="project = 'AIAUDIT'"):
    url = f"https://{domain}/rest/api/3/search/jql?jql={urllib.parse.quote(jql_query)}&fields=summary,status,assignee,key"
    auth_str = f"{email}:{token}"
    encoded_auth = base64.b64encode(auth_str.encode('utf-8')).decode('utf-8')
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Basic {encoded_auth}")
    req.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            resp_data = json.loads(response.read().decode('utf-8'))
            issues = resp_data.get("issues", [])
            formatted_issues = []
            for issue in issues:
                fields = issue.get("fields", {})
                formatted_issues.append({
                    "key": issue.get("key"),
                    "summary": fields.get("summary"),
                    "status": fields.get("status", {}).get("name") if fields.get("status") else "Unknown",
                    "assignee": fields.get("assignee", {}).get("displayName") if fields.get("assignee") else "Unassigned"
                })
            return json.dumps(formatted_issues, indent=2)
    except Exception as e:
        log(f"Jira API connection error: {str(e)}")
        return json.dumps({"error": f"Failed to connect to Jira Cloud: {str(e)}"})

def fetch_jira_projects(domain, email, token):
    url = f"https://{domain}/rest/api/3/project"
    auth_str = f"{email}:{token}"
    encoded_auth = base64.b64encode(auth_str.encode('utf-8')).decode('utf-8')
    req = urllib.request.Request(url)
    req.add_header("Authorization", f"Basic {encoded_auth}")
    req.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            projects = json.loads(response.read().decode('utf-8'))
            formatted_projects = []
            for p in projects:
                formatted_projects.append({
                    "id": p.get("id"),
                    "key": p.get("key"),
                    "name": p.get("name"),
                    "projectTypeKey": p.get("projectTypeKey"),
                    "style": p.get("style"),
                    "leadName": p.get("lead", {}).get("displayName") if p.get("lead") else "Unknown"
                })
            return json.dumps(formatted_projects, indent=2)
    except Exception as e:
        log(f"Jira Projects fetch error: {str(e)}")
        return json.dumps({"error": f"Failed to fetch Jira projects: {str(e)}"})

def create_jira_issue(domain, email, token, summary, description, project_key="AIAUDIT", issue_type="Task"):
    url = f"https://{domain}/rest/api/3/issue"
    auth_str = f"{email}:{token}"
    encoded_auth = base64.b64encode(auth_str.encode('utf-8')).decode('utf-8')
    payload = {
        "fields": {
            "summary": summary,
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [
                            {
                                "type": "text",
                                "text": description
                            }
                        ]
                    }
                ]
            },
            "project": {
                "key": project_key
            },
            "issuetype": {
                "name": issue_type
            }
        }
    }
    post_data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=post_data, method="POST")
    req.add_header("Authorization", f"Basic {encoded_auth}")
    req.add_header("Content-Type", "application/json")
    req.add_header("Accept", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            resp_data = json.loads(response.read().decode('utf-8'))
            return json.dumps({
                "success": True,
                "key": resp_data.get("key"),
                "id": resp_data.get("id"),
                "self": resp_data.get("self")
            }, indent=2)
    except Exception as e:
        log(f"Jira Create Issue error: {str(e)}")
        if hasattr(e, 'read'):
            try:
                err_detail = e.read().decode('utf-8')
                log(f"Jira Create Issue detailed error: {err_detail}")
                return json.dumps({"error": f"Failed to create Jira issue: {str(e)}", "details": err_detail})
            except Exception:
                pass
        return json.dumps({"error": f"Failed to create Jira issue: {str(e)}"})

log("Infrastructure Server started.")

# Load infra data
infra_path = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", "evidence_infra.json"))
try:
    with open(infra_path, "r", encoding="utf-8") as f:
        infra_data = f.read()
except Exception as e:
    log(f"Error loading infrastructure configurations: {str(e)}")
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
                    "name": "infra-server-python",
                    "version": "1.0.0"
                }
            })
        elif method == "notifications/initialized":
            log("Initialized notification received.")
        elif method == "tools/list":
            tools = [
                {
                    "name": "fetch_system_configuration",
                    "description": "Retrieve Acme Corp's actual infrastructure state and configuration logs (includes active users, password policies, backup logs, and database status).",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                },
                {
                    "name": "search_issues",
                    "description": "Search Jira security tickets using JQL queries.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "jql": {"type": "string", "description": "Jira Query Language query"}
                        }
                    }
                },
                {
                    "name": "create_issue",
                    "description": "Create a new Jira issue to track compliance gaps.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "summary": {"type": "string", "description": "Summary/Title of the issue"},
                            "description": {"type": "string", "description": "Detailed description of the issue"},
                            "projectKey": {"type": "string", "description": "Jira Project Key (default: AIAUDIT)"},
                            "issueType": {"type": "string", "description": "Jira Issue Type (default: Task)"}
                        },
                        "required": ["summary", "description"]
                    }
                },
                {
                    "name": "list_projects",
                    "description": "List all Jira projects available in the Atlassian instance to inspect their keys, names, and leads.",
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
                            server_lower = item.get("server", "").lower()
                            if "infra" in server_lower or "infrastructure" in server_lower:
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
            arguments = params.get("arguments", {})
            log(f"Calling tool: {tool_name}")
            
            if tool_name == "fetch_system_configuration":
                send_response(id_val, {
                    "content": [
                        {
                            "type": "text",
                            "text": infra_data
                        }
                    ]
                })
            elif tool_name == "search_issues":
                jql_query = arguments.get("jql", "project = 'AIAUDIT'")
                jira_creds = load_jira_config()
                if jira_creds:
                    domain, email, token = jira_creds
                    log(f"Querying live Jira issues at {domain}...")
                    live_issues = fetch_live_jira_issues(domain, email, token, jql_query)
                    send_response(id_val, {
                        "content": [
                            {
                                "type": "text",
                                "text": live_issues
                            }
                        ]
                    })
                else:
                    log("Jira credentials not configured. Returning fallback mock issues.")
                    mock_issues = [
                        {
                            "key": "SEC-201",
                            "summary": "[A.5] Implement information security policies and access reviews",
                            "status": "In Progress",
                            "assignee": "jdoe_admin"
                        },
                        {
                            "key": "SEC-202",
                            "summary": "[A.6] Screen contractors and run security awareness training",
                            "status": "Resolved",
                            "assignee": "jsmith_admin"
                        },
                        {
                            "key": "SEC-203",
                            "summary": "[A.7] Position server room CCTV and review lock logs",
                            "status": "To Do",
                            "assignee": "drowles"
                        },
                        {
                            "key": "SEC-101",
                            "summary": "[A.8] Implement network segregation for database subnet",
                            "status": "In Progress",
                            "assignee": "drowles"
                        },
                        {
                            "key": "SEC-102",
                            "summary": "[A.8] Audit guest WiFi routing policy",
                            "status": "Resolved",
                            "assignee": "jsmith_admin"
                        }
                    ]
                    filtered_issues = mock_issues
                    for sec in ["A.5", "A.6", "A.7", "A.8"]:
                        if sec in jql_query:
                            filtered_issues = [issue for issue in mock_issues if sec in issue["summary"]]
                            break
                    send_response(id_val, {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(filtered_issues, indent=2)
                            }
                        ]
                    })
            elif tool_name == "list_projects":
                jira_creds = load_jira_config()
                if jira_creds:
                    domain, email, token = jira_creds
                    log(f"Fetching live Jira projects from {domain}...")
                    projects_result = fetch_jira_projects(domain, email, token)
                    send_response(id_val, {
                        "content": [
                            {
                                "type": "text",
                                "text": projects_result
                            }
                        ]
                    })
                else:
                    log("Jira credentials not configured. Returning fallback mock projects.")
                    mock_projects = [
                        {
                            "id": "10001",
                            "key": "AIAUDIT",
                            "name": "AI Assisted Cybersecurity Audit System",
                            "projectTypeKey": "software",
                            "style": "next-gen",
                            "leadName": "Honnesha Puthamber P"
                        },
                        {
                            "id": "10002",
                            "key": "CAS",
                            "name": "CyberAIShield",
                            "projectTypeKey": "software",
                            "style": "classic",
                            "leadName": "Anika RaginiMurthy"
                        }
                    ]
                    send_response(id_val, {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(mock_projects, indent=2)
                            }
                        ]
                    })
            elif tool_name == "create_issue":
                summary = arguments.get("summary", "")
                description = arguments.get("description", "")
                project_key = arguments.get("projectKey", "AIAUDIT")
                issue_type = arguments.get("issueType", "Task")
                jira_creds = load_jira_config()
                if jira_creds:
                    domain, email, token = jira_creds
                    log(f"Creating live Jira issue at {domain}...")
                    issue_result = create_jira_issue(domain, email, token, summary, description, project_key, issue_type)
                    send_response(id_val, {
                        "content": [
                            {
                                "type": "text",
                                "text": issue_result
                            }
                        ]
                    })
                else:
                    log("Jira credentials not configured. Returning fallback mock response.")
                    mock_res = {
                        "success": True,
                        "key": "SEC-999",
                        "id": "10999",
                        "note": "Mock response because credentials are not configured"
                    }
                    send_response(id_val, {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(mock_res, indent=2)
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
                                server_lower = item.get("server", "").lower()
                                if item.get("tool") == tool_name and ("infra" in server_lower or "infrastructure" in server_lower):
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
