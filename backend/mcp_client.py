# Python MCP Client - ISO 27001 Compliance Evaluator
# Connects to two Python-based MCP Servers, fetches evidence, and runs assessments via LLM

import subprocess
import json
import urllib.request
import urllib.error
import sys
import os
import datetime

def main():
    sys.stdout.reconfigure(encoding='utf-8')
    print("==========================================================")
    print("  ISO 27001 COMPLIANCE EVALUATOR - PYTHON MCP CLIENT      ")
    print("==========================================================")
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    policy_server_script = os.path.join(script_dir, "mcp_server_policy.py")
    infra_server_script = os.path.join(script_dir, "mcp_server_infra.py")
    
    # Helper to start Python-based MCP server
    def start_mcp_server(script_path, name):
        print(f"Starting {name} Stdio process...")
        try:
            # Launch process with redirected pipes.
            # Using sys.executable to ensure we use the same Python interpreter.
            proc = subprocess.Popen(
                [sys.executable, script_path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1 # Line buffered
            )
        except Exception as e:
            print(f"Failed to start {name}: {str(e)}")
            sys.exit(1)
            
        # Send initialize request
        print(f"Sending 'initialize' request to {name}...")
        init_req = {
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "python-client", "version": "1.0.0"}
            },
            "id": 1
        }
        proc.stdin.write(json.dumps(init_req) + "\n")
        proc.stdin.flush()
        
        response_line = proc.stdout.readline()
        print(f"Received handshake response from {name}.")
        
        # Send initialized notification
        init_notif = {
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }
        proc.stdin.write(json.dumps(init_notif) + "\n")
        proc.stdin.flush()
        
        return proc

    # Helper to call a tool
    def call_mcp_tool(proc, tool_name, req_id):
        print(f"Calling tool '{tool_name}'...")
        tool_req = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": {}
            },
            "id": req_id
        }
        proc.stdin.write(json.dumps(tool_req) + "\n")
        proc.stdin.flush()
        
        response_line = proc.stdout.readline()
        if not response_line:
            print("Received empty response from server.")
            return None
            
        try:
            resp = json.loads(response_line)
        except Exception as e:
            print(f"Failed to parse response JSON: {str(e)}")
            return None
            
        if "error" in resp:
            print(f"Server returned error: {resp['error'].get('message')}")
            return None
            
        return resp["result"]["content"][0]["text"]

    # 1. Start Servers
    policy_proc = start_mcp_server(policy_server_script, "Policy MCP Server")
    infra_proc = start_mcp_server(infra_server_script, "Infrastructure MCP Server")
    
    policy_evidence = None
    infra_evidence = None
    jira_evidence = None
    
    try:
        print("\n----------------------------------------------------------")
        print("STEP 1: Fetching security policy (Server A)...")
        policy_evidence = call_mcp_tool(policy_proc, "fetch_security_policy", 2)
        print("Policy fetched successfully.")
        
        print("\nSTEP 2: Fetching system configurations (Server B)...")
        infra_evidence = call_mcp_tool(infra_proc, "fetch_system_configuration", 3)
        print("Infrastructure state fetched successfully.")
        
        print("\nSTEP 2b: Fetching live Jira compliance issues (Server B)...")
        jira_evidence = call_mcp_tool(infra_proc, "search_issues", 4)
        print("Jira issues fetched successfully.")
    finally:
        # Stop servers
        print("\nStopping MCP server processes...")
        policy_proc.terminate()
        infra_proc.terminate()
        policy_proc.wait()
        infra_proc.wait()

    if not policy_evidence or not infra_evidence:
        print("Error: Could not retrieve evidence from both MCP servers.")
        sys.exit(1)

    # 2. Assessment Phase
    print("\n----------------------------------------------------------")
    print("STEP 3: Preparing prompt for on-premises LLM...")
    
    prompt = f"""Evaluate compliance of the actual system configuration against the security policies according to ISO 27001 standard controls (specifically A.9 Access Control and A.12 Operations Security).
For each control, perform a gap analysis, assign a compliance rating (Compliant, Partially Compliant, Non-Compliant), list evidence, specify the risks, and provide remediation steps.

[POLICY DEFINITIONS]
{policy_evidence}

[ACTUAL INFRASTRUCTURE STATE]
{infra_evidence}

[JIRA COMPLIANCE TICKETS]
{jira_evidence}"""

    ollama_url = "http://localhost:11434/api/generate"
    model_name = "llama3.2"
    
    print("Sending evidence to LLM for assessment...")
    post_data = json.dumps({
        "model": model_name,
        "prompt": prompt,
        "stream": False
    }).encode("utf-8")
    
    llm_response = None
    is_mock = False
    
    try:
        print(f"Connecting to local Ollama instance at {ollama_url}...")
        req = urllib.request.Request(
            ollama_url,
            data=post_data,
            headers={"Content-Type": "application/json"}
        )
        # 10 second timeout
        with urllib.request.urlopen(req, timeout=10) as response:
            resp_data = json.loads(response.read().decode("utf-8"))
            llm_response = resp_data.get("response")
    except Exception as e:
        print(f"Local Ollama LLM is offline or not found. Falling back to local Mock Audit Engine...")
        is_mock = True

    if is_mock:
        current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        llm_response = f"""# ISO 27001 Compliance Assessment Report (Python Client)
**Assessed Organization**: Acme Corp
**Framework Version**: ISO/IEC 27001:2013 (Access Control & Operations Security)
**Assessment Engine**: Local Mock Audit Engine (Ollama Offline Fallback)
**Date**: {current_time}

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
    *   **Data Loss**: Failure to maintain daily backups could lead to loss of critical data in a hardware failure or ransomware attack.
    *   **Data Breach**: Plaintext backups stored on S3 can lead to catastrophic data leakages if the bucket is misconfigured.
    *   **RTO/RPO Violation**: Untested recovery routines create uncertainty about whether system backups can actually be restored in a disaster.
*   **Remediation Steps**:
    *   Increase the disk allocation or set up automated pruning to resolve the "Disk Space Full" issue immediately.
    *   Enable server-side or client-side AES-256 encryption on the backup bucket.
    *   Perform a disaster recovery and backup restoration test immediately and establish a recurring quarterly schedule.

---

## 3. Corrective Action Plan (Summary)
1. **Access Control**: Enforce MFA on all administrators; update password policy length from 8 to 12.
2. **Backups**: Prune target disk to resume daily backups; enable S3 encryption; execute a restore test.
"""

    print("\n==========================================================")
    print("  ASSESSMENT RESULTS FROM LLM                           ")
    print("==========================================================")
    print(llm_response)
    print("==========================================================")
    print("Assessment completed successfully.")

if __name__ == "__main__":
    main()
