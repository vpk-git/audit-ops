# AegisAudit AI — ISO 27001 Compliance Assessment Demo (MCP-to-LLM)

This project is a complete step-by-step demonstration of an AI-driven security compliance platform, corresponding to the multi-layer audit architecture. It connects an **MCP (Model Context Protocol) Client** to two separate **MCP Servers** via **Stdio transport** to fetch security policy and system state evidence, aggregates that evidence, and sends it to an **on-premises LLM (Ollama)** for an automated ISO 27001 compliance assessment.

---

## 🏗️ Architecture Overview

The system mirrors the three-layer auditing framework:
1. **Layer 1: User Interface** — A premium, responsive Web Dashboard (`index.html`) allowing auditors to trigger assessments, monitor MCP JSON-RPC traffic, inspect raw evidence, and view compliance scores/remediations.
2. **Layer 2: Core Audit Platform** — An MCP Client that coordinates tool execution on two registered servers. Communicates using standard JSON-RPC 2.0 over standard input/output (Stdio).
   - **Server A (Policy Server)**: Exposes the `fetch_security_policy` tool to read company policies.
   - **Server B (Infrastructure Server)**: Exposes the `fetch_system_configuration` tool to read infrastructure logs/settings.
3. **Layer 3: Storage & Integrations** — On-premises Ollama LLM running `llama3.2` or `qwen2.5` to perform the gap analysis and write findings, or a built-in Mock Audit Engine fallback if offline.

---

## 📂 Project Structure

```text
mcp-iso27001-demo/
├── index.html                  # Layer 1: Auditor Web Dashboard
├── style.css                   # Glassmorphism & layout styles (glowing indicators)
├── app.js                      # Dashboard logic & simulated/live Ollama connector
├── evidence_policy.json        # Target security policy handbook (JSON)
├── evidence_infra.json         # Live infrastructure configuration logs (JSON)
└── backend/
    ├── mcp_server_policy.ps1   # Server A: Policy MCP Server (PowerShell)
    ├── mcp_server_infra.ps1    # Server B: Infrastructure MCP Server (PowerShell)
    ├── mcp_client.ps1          # Stdio MCP Client & Ollama Assessor (PowerShell)
    ├── mcp_server_policy.py    # Server A: Policy MCP Server (Python alternative)
    ├── mcp_server_infra.py     # Server B: Infrastructure MCP Server (Python alternative)
    └── mcp_client.py           # Stdio MCP Client & Ollama Assessor (Python alternative)
```

---

## 🚀 Step 1: Run the PowerShell Backend Demo (Out of the Box)

No installations are needed to run the PowerShell CLI demo. It spawns the background MCP servers, performs the handshake, invokes the evidence tools, aggregates the text, and evaluates compliance using a local detailed fallback report.

1. Open a PowerShell terminal in the project directory:
   ```powershell
   cd C:\Users\hp\.gemini\antigravity-ide\scratch\mcp-iso27001-demo
   ```
2. Run the client script:
   ```powershell
   .\backend\mcp_client.ps1
   ```
3. Read the output. The script will:
   - Start Server A and Server B as child processes.
   - Query policies and infra states via JSON-RPC.
   - Kill the child processes cleanly.
   - Output a professional markdown compliance report showing the **Partially Compliant** status of Access Control (A.9) and the **Non-Compliant** status of Backups (A.12).

---

## 🐍 Step 2: Run the Python Backend Demo (Alternative)

If you have Python 3 installed on your system:
1. Open a command prompt or PowerShell inside the directory:
   ```bash
   cd C:\Users\hp\.gemini\antigravity-ide\scratch\mcp-iso27001-demo
   ```
2. Execute the python client:
   ```bash
   python backend/mcp_client.py
   ```
It implements the exact same stdio-based JSON-RPC exchange using standard Python libraries, offering an out-of-the-box pipeline without requiring extra pip packages.

---

## 🦙 Step 3: Run with a Local On-Premises LLM (Ollama)

To make the compliance assessment fully dynamic using a local AI model:

1. **Install Ollama**: Download it from [ollama.com](https://ollama.com) and install it on your Windows machine.
2. **Download a Model**: Open a command prompt and download a lightweight model, e.g., Llama 3.2 (3B parameters) or Qwen 2.5 (7B parameters):
   ```bash
   ollama pull llama3.2
   ```
3. **Verify Ollama is Running**:
   - Ensure Ollama is running in your taskbar tray.
   - You can test connection by visiting `http://localhost:11434` in your browser.
4. **Re-run the Client**:
   - Run `.\backend\mcp_client.ps1` or `python backend/mcp_client.py`.
   - The script will automatically detect the active Ollama instance at port `11434` and use it to perform a live audit of the evidence fetched via the MCP servers!

---

## 💻 Step 4: Explore the Web Dashboard

We have included a stunning visual Auditor Interface to see this setup in action.

1. Locate the file [index.html](file:///C:/Users/hp/.gemini/antigravity-ide/scratch/mcp-iso27001-demo/index.html) in your workspace.
2. Double-click it (or right-click -> Open with browser) to load it in Chrome, Edge, or Firefox.
3. **Inspect the Dashboard**:
   - On the top right, check the **System Status**. If Ollama is running on your machine, it will display a green **Online** status badge!
   - In the **Audit Control Center**, select your model (`Ollama - llama3.2` or `Audit Engine Simulator`).
   - Click **Run ISO 27001 Audit**.
4. **Watch the Flow**:
   - The **MCP JSON-RPC Live Transport Monitor** will display the live message exchange (handshakes, tools lists, and tool calls) in real-time.
   - The **Evidence Workbench** will update with the retrieved policy and active infrastructure data.
   - The **Audit Findings Board** will populate with an interactive dashboard, showing compliance scores, risk levels, and expandable cards detailing the gaps and remediation steps.
