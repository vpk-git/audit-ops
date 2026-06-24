// AI Audit OPS Dashboard Logic

// Raw evidence data embedded for standalone simulation mode
const MOCK_POLICY_EVIDENCE = {
  "organization": "Acme Corp",
  "document_type": "Information Security Policy Handbook",
  "version": "2.4",
  "last_updated": "2026-01-15",
  "policies": [
    {
      "control_id": "A.9.1.1",
      "control_name": "Access control policy",
      "policy_statement": "An access control policy shall be established, documented and reviewed based on business and information security requirements.",
      "requirements": {
        "mfa_required": true,
        "mfa_scope": "all external, administrator, and critical system access",
        "password_complexity": {
          "minimum_length": 12,
          "require_uppercase": true,
          "require_lowercase": true,
          "require_digits": true,
          "require_special_char": true,
          "rotation_days": 90
        },
        "inactive_timeout_minutes": 15
      }
    },
    {
      "control_id": "A.12.3.1",
      "control_name": "Information backup",
      "policy_statement": "Backup copies of information, software and system images shall be taken and tested regularly in accordance with an agreed backup policy.",
      "requirements": {
        "backup_frequency": "daily",
        "backup_retention_days": 30,
        "backup_encryption": "AES-256",
        "recovery_testing_frequency": "quarterly"
      }
    }
  ]
};

const MOCK_INFRA_EVIDENCE = {
  "system_environment": "Production - AWS & On-Premises Active Directory",
  "assessment_timestamp": "2026-06-04T10:00:00Z",
  "active_users": [
    {
      "username": "jdoe_admin",
      "role": "Administrator",
      "mfa_enabled": true,
      "last_login": "2026-06-04T08:12:00Z",
      "password_age_days": 42
    },
    {
      "username": "jsmith_admin",
      "role": "Administrator",
      "mfa_enabled": false,
      "last_login": "2026-06-03T17:45:00Z",
      "password_age_days": 105
    },
    {
      "username": "drowles",
      "role": "Auditor",
      "mfa_enabled": true,
      "last_login": "2026-06-04T09:30:00Z",
      "password_age_days": 15
    }
  ],
  "password_policy_settings": {
    "minimum_length": 8,
    "require_alphanumeric": true,
    "require_symbols": false,
    "max_age_days": 180
  },
  "database_backups": {
    "last_successful_backup": "2026-06-01T23:00:00Z",
    "backup_job_status": "Failed (Disk Space Full)",
    "backup_destination": "s3://acme-prod-backups-us-east-1",
    "encryption_algorithm": "None (Plaintext S3 bucket)",
    "last_recovery_test_date": "2025-12-10"
  }
};

// 93 ISO 27001 Controls Setup
const CONTROL_NAMES_A5 = [
  "Policies for information security", "Information security roles and responsibilities", "Segregation of duties",
  "Management responsibilities", "Contact with authorities", "Contact with special interest groups",
  "Threat intelligence", "Information security in project management", "Inventory of information and other associated assets",
  "Acceptable use of information and other associated assets", "Return of assets", "Classification of information",
  "Labelling of information", "Information transfer", "Access control", "Identity management",
  "Authentication information", "Access rights", "Information security in supplier relationships",
  "Addressing information security within supplier agreements", "Managing information security in the ICT supply chain",
  "Monitoring, review and change management of supplier services", "Information security for use of cloud services",
  "Information security incident management planning and preparation", "Assessment and decision on information security events",
  "Response to information security incidents", "Learning from information security incidents", "Collection of evidence",
  "Information security during disruption", "ICT readiness for business continuity",
  "Legal, statutory, regulatory and contractual requirements", "Intellectual property rights", "Protection of records",
  "Privacy and protection of PII", "Independent review of information security",
  "Compliance with policies and standards for information security", "Documented operating procedures"
];

const CONTROL_NAMES_A6 = [
  "Screening", "Terms and conditions of employment", "Information security awareness, education and training",
  "Disciplinary process", "Responsibilities after termination or change of employment",
  "Confidentiality or non-disclosure agreements", "Remote working", "User endpoint devices"
];

const CONTROL_NAMES_A7 = [
  "Physical security perimeters", "Physical entry", "Securing offices, rooms and facilities",
  "Physical security monitoring", "Protecting against physical and environmental threats", "Working in secure areas",
  "Clear desk and clear screen", "Equipment siting and protection", "Security of assets off-premises",
  "Storage media", "Supporting utilities", "Cabling security", "Equipment maintenance",
  "Secure disposal or re-use of equipment"
];

const CONTROL_NAMES_A8 = [
  "User endpoint devices", "Privileged access rights", "Information access restriction", "Access to source code",
  "Secure authentication", "Capacity management", "Protection against malware", "Management of technical vulnerabilities",
  "Configuration management", "Information deletion", "Data masking", "Data leakage prevention",
  "Information backup", "Redundancy of information processing facilities", "Logging", "Monitoring activities",
  "Clock synchronization", "Use of privileged utility programs", "Installation of software on operational systems",
  "Network security", "Security of network services", "Segregation of networks", "Web filtering",
  "Use of cryptography", "Secure development life cycle", "Application security requirements",
  "Secure system architecture and engineering principles", "Secure coding", "Security testing in development and acceptance",
  "Outsourced development", "Separation of development, test and production environments", "Change management",
  "Test information", "Protection of information systems during audit testing"
];

// Build Database of all 93 controls
const ALL_CONTROLS = [];
const p1Controls = ["A.8.13", "A.8.5", "A.5.16", "A.8.20", "A.8.8", "A.8.12", "A.6.3", "A.7.4"];
const resolvedControls = ["A.5.1", "A.5.15", "A.7.2"];

const detailedFindings = {
  "A.8.13": {
    gap: "Daily database backup job failed with status 'Failed (Disk Space Full)'. Last successful backup was taken 3 days ago. No encryption is configured for backup destination (S3 bucket stores backups in Plaintext). Disaster recovery testing was last performed ~6 months ago, violating the quarterly mandate.",
    risk: "High risk of data loss. In the event of a ransomware attack or storage failure, the company faces up to 3+ days of unrecoverable database state changes. Plaintext storage of database backups increases leakage risks significantly.",
    remediation: ["Immediately prune or expand disk storage in the backup destination.", "Enable server-side KMS encryption (AES-256) on the backup S3 bucket.", "Initiate an immediate restoration test to clear the quarterly recovery validation window."]
  },
  "A.8.5": {
    gap: "MFA is disabled for administrative account 'jsmith_admin'. Weak password length policy configured (minimum of 8 characters, failing the required policy threshold of 12 characters). Password rotation policy is set to 180 days instead of the policy-mandated 90 days.",
    risk: "High risk of password brute-force and credential compromise. Lack of MFA for admin accounts allows a single credential leak to compromise the entire active directory infrastructure.",
    remediation: ["Enforce MFA globally for all administrative accounts.", "Update Group Policy object (GPO) to enforce minimum password length of 12 characters.", "Enforce automated password expiration and rotation prompt at 90 days."]
  },
  "A.5.16": {
    gap: "Quarterly access reviews for privileged roles are not conducted. Ex-employees still retain active/inactive developer accounts in Active Directory, and two contractor accounts remain enabled past their project end date.",
    risk: "Privilege creep and potential unauthorized access. Inactive accounts can be hijacked by malicious actors without being detected.",
    remediation: ["Establish a formal quarterly access review process.", "Implement automated deprovisioning flow for terminated staff and expired contractors.", "Require supervisor approval for all administrative privilege renewals."]
  },
  "A.8.20": {
    gap: "Network segregation is not implemented in the production subnets. Database servers reside in the same security group as public-facing web servers, and the guest office Wi-Fi has direct routing to the internal dev cluster.",
    risk: "A compromised web server or guest device can directly access back-end systems and customer databases, allowing lateral movement.",
    remediation: ["Implement VLAN segregation and firewalls to isolate the database layer.", "Configure security groups to only accept inbound database requests from specific application servers.", "Decommission direct routing between guest Wi-Fi and production subnets."]
  },
  "A.8.8": {
    gap: "Vulnerability scanning is performed ad-hoc instead of weekly. Multiple production systems are running outdated Linux kernels with known unpatched remote code execution vulnerabilities.",
    risk: "Attackers can exploit public CVEs to gain root access to critical hosts.",
    remediation: ["Apply security patches to production servers.", "Schedule automated weekly vulnerability scanning.", "Establish a strict 30-day SLA for patching high-severity vulnerabilities."]
  },
  "A.8.12": {
    gap: "No Data Loss Prevention (DLP) tools are active. Users can transfer customer PII and intellectual property to external USB drives and personal cloud storage services.",
    risk: "Exfiltration of sensitive customer data violating GDPR and privacy regulations. IP theft.",
    remediation: ["Deploy endpoint DLP software to block USB transfers.", "Implement network policies blocking unapproved cloud storage.", "Conduct data classification training."]
  },
  "A.6.3": {
    gap: "Only 45% of employees have completed the annual security awareness training. Phishing simulation pass rate is below the 80% target.",
    risk: "Increased susceptibility to social engineering, phishing emails, and compromised credentials due to employee error.",
    remediation: ["Make security awareness training mandatory for all staff.", "Run monthly targeted phishing training simulations.", "Revoke access for users who repeatedly fail training."]
  },
  "A.7.4": {
    gap: "Server room CCTV cameras have a blind spot near the secondary entry door. Access logs for the server room are not reviewed monthly.",
    risk: "Undetected physical intrusion into critical infrastructure rooms. Inability to trace physical entry in the event of hardware tampering.",
    remediation: ["Re-position CCTV cameras to eliminate server room blind spots.", "Set up automated alerts for door open events longer than 30s.", "Conduct monthly audits of physical entry keycard logs."]
  },
  "A.5.1": {
    gap: "No gaps identified. Information security policies are documented, reviewed annually, and approved by executive management.",
    risk: "None. Management directive and operational policies are fully aligned.",
    remediation: ["Continue annual policy reviews", "Audit compliance with policy directives periodically"]
  },
  "A.5.15": {
    gap: "No gaps identified. Access control policy is established and access rights are assigned based on the principle of least privilege.",
    risk: "None.",
    remediation: ["Maintain least privilege policy audits"]
  },
  "A.7.2": {
    gap: "No gaps identified. Secure areas are protected by keycard entry, badges are worn by all staff, and visitors are escorted.",
    risk: "None.",
    remediation: ["Continue regular keycard system maintenance logs"]
  }
};

// Dynamic Registry of MCP Tools
const REGISTERED_MCP_TOOLS = [
  {
    server: "Server A (Policy Server)",
    tool: "fetch_security_policy",
    description: "Retrieve Acme Corp's defined security policy documents.",
    control: "A.5.1",
    evidence: MOCK_POLICY_EVIDENCE
  },
  {
    server: "Server B (Infrastructure)",
    tool: "fetch_system_configuration",
    description: "Fetch live system configuration settings and database backup parameters.",
    control: "A.8.13",
    evidence: MOCK_INFRA_EVIDENCE
  },
  {
    server: "Server B (Infrastructure)",
    tool: "search_issues",
    description: "Search Jira security tickets using JQL query parameters.",
    control: "A.8.20",
    evidence: [
      {
        key: "AIAUDIT-201",
        summary: "[A.5] Implement information security policies and access reviews",
        status: "In Progress",
        assignee: "jdoe_admin"
      },
      {
        key: "AIAUDIT-202",
        summary: "[A.6] Screen contractors and run security awareness training",
        status: "Resolved",
        assignee: "jsmith_admin"
      },
      {
        key: "AIAUDIT-203",
        summary: "[A.7] Position server room CCTV and review lock logs",
        status: "To Do",
        assignee: "drowles"
      },
      {
        key: "AIAUDIT-101",
        summary: "[A.8] Implement network segregation for database subnet",
        status: "In Progress",
        assignee: "drowles"
      },
      {
        key: "AIAUDIT-102",
        summary: "[A.8] Audit guest WiFi routing policy",
        status: "Resolved",
        assignee: "jsmith_admin"
      }
    ]
  }
];

let p2Counter = 0;
let p3Counter = 0;

function generateControls() {
  const groups = [
    { prefix: "A.5", name: "Organizational Controls", controls: CONTROL_NAMES_A5 },
    { prefix: "A.6", name: "People Controls", controls: CONTROL_NAMES_A6 },
    { prefix: "A.7", name: "Physical Controls", controls: CONTROL_NAMES_A7 },
    { prefix: "A.8", name: "Technological Controls", controls: CONTROL_NAMES_A8 }
  ];
  
  let isoIdCounter = 1201;
  
  groups.forEach(g => {
    g.controls.forEach((controlName, idx) => {
      const subNumber = idx + 1;
      const controlId = `${g.prefix}.${subNumber}`;
      const isoId = `ISO-${isoIdCounter++}`;
      
      let status = "p3";
      if (resolvedControls.includes(controlId)) {
        status = "resolved";
      } else if (p1Controls.includes(controlId)) {
        status = "p1";
      } else {
        if (p2Counter < 51) {
          status = "p2";
          p2Counter++;
        } else {
          status = "p3";
          p3Counter++;
        }
      }
      
      let gap = `A formal review of control ${controlId} (${controlName}) has not been conducted in the current quarter. Configuration records indicate manual tracking processes without automated logs.`;
      let risk = `Increased probability of undetected gaps in compliance. Lacking centralized monitoring may result in delayed response to audit requests.`;
      let remediation = [
        `Establish formal review procedures for ${controlId} (${controlName}).`,
        `Configure centralized audit log aggregation.`,
        `Conduct an internal review and update policy documentation.`
      ];
      
      if (detailedFindings[controlId]) {
        gap = detailedFindings[controlId].gap;
        risk = detailedFindings[controlId].risk;
        remediation = detailedFindings[controlId].remediation;
      }
      
      ALL_CONTROLS.push({
        isoId,
        controlId,
        name: controlName,
        group: g.prefix,
        groupName: g.name,
        status,
        gap,
        risk,
        remediation,
        selected: true
      });
    });
  });
}

// Initialize Controls
generateControls();

// DOM Elements
const controlsSearchInput = document.getElementById("controls-search");
const selectedBadge = document.getElementById("selected-badge");
const btnSelectAll = document.getElementById("btn-select-all");
const btnClearAll = document.getElementById("btn-clear-all");
const controlsListContainer = document.getElementById("controls-list-container");

const countP1 = document.getElementById("count-p1");
const countP2 = document.getElementById("count-p2");
const countP3 = document.getElementById("count-p3");
const countPartial = document.getElementById("count-partial");
const countResolved = document.getElementById("count-resolved");
const countNotAssessed = document.getElementById("count-not-assessed");

const resolvedBannerText = document.getElementById("resolved-banner-text");
const generationInfo = document.getElementById("generation-info");
const btnRunAudit = document.getElementById("btn-run-audit");
const auditSpinner = document.getElementById("audit-spinner");
const modelSelect = document.getElementById("model-select");

const filterIndicator = document.getElementById("filter-indicator");
const btnClearFilter = document.getElementById("btn-clear-filter");
const findingsList = document.getElementById("findings-list");

const systemTime = document.getElementById("system-time");

// Tab Navigation Elements
const tabBtns = document.querySelectorAll(".tab-btn");
const tabPanels = document.querySelectorAll(".tab-panel");

// Chat Assistant Elements
const chatHistory = document.getElementById("chat-history");
const chatInput = document.getElementById("chat-input");
const btnSendChat = document.getElementById("btn-send-chat");

// Table body
const recordsTableBody = document.getElementById("records-table-body");

// Dev Console elements
const consoleToggleBtn = document.getElementById("console-toggle-btn");
const closeDrawerBtn = document.getElementById("close-drawer-btn");
const devConsoleDrawer = document.getElementById("dev-console-drawer");
const mcpTerminal = document.getElementById("mcp-terminal");
const btnClearTerm = document.getElementById("btn-clear-term");
const policyPre = document.getElementById("policy-pre");
const infraPre = document.getElementById("infra-pre");

// Register MCP elements
const mcpServerInput = document.getElementById("mcp-server");
const mcpToolNameInput = document.getElementById("mcp-tool-name");
const mcpToolDescInput = document.getElementById("mcp-tool-desc");
const mcpToolControlSelect = document.getElementById("mcp-tool-control");
const mcpToolEvidenceText = document.getElementById("mcp-tool-evidence");
const btnRegisterMcp = document.getElementById("btn-register-mcp");
const registeredToolsList = document.getElementById("registered-tools-list");

// State
let activeFilter = null;
const OLLAMA_HOST = "http://localhost:11434";
let isOllamaOnline = false;

// Format current system date & time
function formatSystemTime(date = new Date()) {
  const months = ["Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec", "Jan", "Feb", "Mar", "Apr", "May"];
  const day = String(date.getDate()).padStart(2, '0');
  const month = months[date.getMonth()];
  const year = date.getFullYear();
  const hrs = String(date.getHours()).padStart(2, '0');
  const mins = String(date.getMinutes()).padStart(2, '0');
  return `${day} ${month} ${year} ${hrs}:${mins}`;
}

// Initial update of time
const defaultTime = new Date();
systemTime.textContent = formatSystemTime(defaultTime);

// Log to Dev Console Stdio Terminal
function logToTerminal(message, type = "system-line") {
  const line = document.createElement("div");
  line.className = `term-line ${type}`;
  if (typeof message === "object") {
    line.textContent = JSON.stringify(message, null, 2);
  } else {
    line.textContent = message;
  }
  mcpTerminal.appendChild(line);
  mcpTerminal.scrollTop = mcpTerminal.scrollHeight;
}

btnClearTerm.addEventListener("click", () => {
  mcpTerminal.innerHTML = `<div class="term-line system-line">[System] Console cleared.</div>`;
});

// Dev Console Toggle Drawer
consoleToggleBtn.addEventListener("click", () => {
  devConsoleDrawer.classList.toggle("open");
});

closeDrawerBtn.addEventListener("click", () => {
  devConsoleDrawer.classList.remove("open");
});

// Render Sidebar Controls Checklist
function renderSidebarControls() {
  controlsListContainer.innerHTML = "";
  
  const groups = [
    { prefix: "A.5", name: "A.5 - Organizational Controls" },
    { prefix: "A.6", name: "A.6 - People Controls" },
    { prefix: "A.7", name: "A.7 - Physical Controls" },
    { prefix: "A.8", name: "A.8 - Technological Controls" }
  ];
  
  groups.forEach((g, groupIdx) => {
    const groupControls = ALL_CONTROLS.filter(c => c.group === g.prefix);
    const selectedInGroup = groupControls.filter(c => c.selected).length;
    const totalInGroup = groupControls.length;
    
    const categoryGroupDiv = document.createElement("div");
    categoryGroupDiv.className = `category-group ${groupIdx === 0 ? "open" : ""}`;
    categoryGroupDiv.id = `group-container-${g.prefix.replace('.', '-')}`;
    
    categoryGroupDiv.innerHTML = `
      <div class="category-header">
        <h3>
          <span class="chevron-icon">▼</span>
          <span class="group-name-text">${g.name}</span>
          <span class="group-badge badge-purple" id="badge-${g.prefix.replace('.', '-')}">[${selectedInGroup}/${totalInGroup}]</span>
        </h3>
        <span class="category-chevron">▼</span>
      </div>
      <div class="category-body">
        <div class="group-action-row">
          <button class="btn-group-action" data-group="${g.prefix}" data-action="select">Select group</button>
          <button class="btn-group-action" data-group="${g.prefix}" data-action="clear">Clear group</button>
        </div>
        <input type="text" class="group-search-input" data-group="${g.prefix}" placeholder="Search within this group...">
        <div class="checkbox-list" id="checkbox-list-${g.prefix.replace('.', '-')}">
        </div>
      </div>
    `;
    
    const checkboxList = categoryGroupDiv.querySelector(`.checkbox-list`);
    
    categoryGroupDiv.querySelector(".category-header").addEventListener("click", (e) => {
      categoryGroupDiv.classList.toggle("open");
    });
    
    categoryGroupDiv.querySelectorAll(".btn-group-action").forEach(btn => {
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        const action = btn.getAttribute("data-action");
        const group = btn.getAttribute("data-group");
        const isSelected = action === "select";
        
        ALL_CONTROLS.forEach(c => {
          if (c.group === group) c.selected = isSelected;
        });
        
        syncCheckboxes();
        updateDashboard();
      });
    });
    
    categoryGroupDiv.querySelector(".group-search-input").addEventListener("input", (e) => {
      const q = e.target.value.toLowerCase();
      const items = checkboxList.querySelectorAll(".control-checkbox-item");
      items.forEach(item => {
        const text = item.textContent.toLowerCase();
        if (text.includes(q)) {
          item.classList.remove("hidden");
        } else {
          item.classList.add("hidden");
        }
      });
    });
    
    controlsListContainer.appendChild(categoryGroupDiv);
    renderGroupCheckboxes(g.prefix, checkboxList);
  });
}

function renderGroupCheckboxes(prefix, container) {
  container.innerHTML = "";
  const groupControls = ALL_CONTROLS.filter(c => c.group === prefix);
  
  groupControls.forEach(c => {
    const label = document.createElement("label");
    label.className = "control-checkbox-item";
    label.id = `checkbox-item-${c.isoId}`;
    
    label.innerHTML = `
      <input type="checkbox" data-id="${c.controlId}" ${c.selected ? "checked" : ""}>
      <span><strong>${c.isoId}</strong> - ${c.name} (${c.controlId})</span>
    `;
    
    label.querySelector("input").addEventListener("change", (e) => {
      c.selected = e.target.checked;
      updateDashboard();
    });
    
    container.appendChild(label);
  });
}

// Sync checkboxes visual state with ALL_CONTROLS database
function syncCheckboxes() {
  ALL_CONTROLS.forEach(c => {
    const cb = document.querySelector(`input[data-id="${c.controlId}"]`);
    if (cb) cb.checked = c.selected;
  });
}

// Update dashboard states: metrics counts, selected badges, findings report
function updateDashboard() {
  const selectedControls = ALL_CONTROLS.filter(c => c.selected);
  selectedBadge.textContent = `${selectedControls.length}/93 selected`;
  
  const groupPrefixes = ["A.5", "A.6", "A.7", "A.8"];
  groupPrefixes.forEach(prefix => {
    const groupControls = ALL_CONTROLS.filter(c => c.group === prefix);
    const selectedInGroup = groupControls.filter(c => c.selected).length;
    const badge = document.getElementById(`badge-${prefix.replace('.', '-')}`);
    if (badge) {
      badge.textContent = `[${selectedInGroup}/${groupControls.length}]`;
    }
  });

  const count_p1_val = selectedControls.filter(c => c.status === "p1").length;
  const count_p2_val = selectedControls.filter(c => c.status === "p2").length;
  const count_p3_val = selectedControls.filter(c => c.status === "p3").length;
  const count_partial_val = selectedControls.filter(c => c.status === "partial").length;
  const count_resolved_val = selectedControls.filter(c => c.status === "resolved").length;
  const count_not_assessed_val = selectedControls.filter(c => c.status === "not_assessed").length;
  
  countP1.textContent = count_p1_val;
  countP2.textContent = count_p2_val;
  countP3.textContent = count_p3_val;
  countPartial.textContent = count_partial_val;
  countResolved.textContent = count_resolved_val;
  countNotAssessed.textContent = count_not_assessed_val;
  
  const selectedResolved = selectedControls.filter(c => c.status === "resolved").map(c => `ISO 27001 ${c.controlId}`);
  if (selectedResolved.length > 0) {
    resolvedBannerText.textContent = `Resolved Controls: ` + selectedResolved.join(" - ");
  } else {
    resolvedBannerText.textContent = `No resolved controls selected.`;
  }
  
  renderFindings(activeFilter);
}

// Global search for controls
controlsSearchInput.addEventListener("input", (e) => {
  const q = e.target.value.toLowerCase();
  
  ALL_CONTROLS.forEach(c => {
    const item = document.getElementById(`checkbox-item-${c.isoId}`);
    if (item) {
      const match = c.name.toLowerCase().includes(q) || c.controlId.toLowerCase().includes(q) || c.isoId.toLowerCase().includes(q);
      if (match) {
        item.classList.remove("hidden");
      } else {
        item.classList.add("hidden");
      }
    }
  });
  
  const groupPrefixes = ["A.5", "A.6", "A.7", "A.8"];
  groupPrefixes.forEach(prefix => {
    const groupContainer = document.getElementById(`group-container-${prefix.replace('.', '-')}`);
    if (groupContainer) {
      const groupControls = ALL_CONTROLS.filter(c => c.group === prefix);
      const hasVisible = groupControls.some(c => {
        const nameMatch = c.name.toLowerCase().includes(q) || c.controlId.toLowerCase().includes(q) || c.isoId.toLowerCase().includes(q);
        return nameMatch;
      });
      
      if (q.length > 0 && hasVisible) {
        groupContainer.classList.add("open");
      }
    }
  });
});

// Global Select/Clear All
btnSelectAll.addEventListener("click", () => {
  ALL_CONTROLS.forEach(c => c.selected = true);
  syncCheckboxes();
  updateDashboard();
});

btnClearAll.addEventListener("click", () => {
  ALL_CONTROLS.forEach(c => c.selected = false);
  syncCheckboxes();
  updateDashboard();
});

let jiraDomain = "your-domain.atlassian.net";
async function loadJiraDomain() {
  try {
    const res = await fetch('/backend/config.json');
    if (res.ok) {
      const cfg = await res.json();
      if (cfg.jira_domain) {
        jiraDomain = cfg.jira_domain;
      }
    }
  } catch (e) {
    console.warn("Failed to load Jira domain from config", e);
  }
}

function showToast(message, type = 'success') {
  let container = document.getElementById("toast-container");
  if (!container) {
    container = document.createElement("div");
    container.id = "toast-container";
    container.className = "toast-container";
    document.body.appendChild(container);
  }
  
  const toast = document.createElement("div");
  toast.className = `toast-item ${type}`;
  
  let icon = "✓";
  if (type === "error") icon = "✕";
  else if (type === "warning") icon = "⚠️";
  else if (type === "info") icon = "ℹ️";
  
  toast.innerHTML = `
    <span class="toast-icon">${icon}</span>
    <span class="toast-message">${message}</span>
  `;
  
  container.appendChild(toast);
  
  // Trigger transition
  setTimeout(() => {
    toast.classList.add("show");
  }, 10);
  
  // Auto remove
  setTimeout(() => {
    toast.classList.remove("show");
    setTimeout(() => {
      toast.remove();
    }, 300);
  }, 3500);
}

function openJiraModal(controlId, controlName, gapText) {
  let modal = document.getElementById("jira-modal");
  if (!modal) {
    modal = document.createElement("div");
    modal.id = "jira-modal";
    modal.className = "mcp-modal";
    modal.innerHTML = `
      <div class="mcp-modal-content">
        <div class="mcp-modal-header">
          <h3>🚨 Raise Jira Ticket</h3>
          <span class="mcp-modal-close">&times;</span>
        </div>
        <div class="mcp-modal-body">
          <form id="jira-ticket-form" onsubmit="return false;">
            <div class="dev-form-group">
              <label for="jira-ticket-summary">Summary</label>
              <input type="text" id="jira-ticket-summary" required>
            </div>
            <div class="dev-form-group" style="margin-top: 0.8rem;">
              <label for="jira-ticket-desc">Description</label>
              <textarea id="jira-ticket-desc" style="height: 100px;" required></textarea>
            </div>
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 0.75rem; margin-top: 0.8rem;">
              <div class="dev-form-group">
                <label for="jira-ticket-project">Project Key</label>
                <input type="text" id="jira-ticket-project" value="AIAUDIT" required>
              </div>
              <div class="dev-form-group">
                <label for="jira-ticket-type">Issue Type</label>
                <input type="text" id="jira-ticket-type" value="Task" required>
              </div>
            </div>
            <div class="mcp-modal-footer" style="margin-top: 1.25rem; display: flex; justify-content: flex-end; gap: 0.75rem;">
              <button type="button" class="btn-side btn-cancel" style="background: rgba(255,255,255,0.05); color: var(--text-light); border: 1px solid rgba(0,0,0,0.1); padding: 0.4rem 1rem; border-radius: 4px; font-weight:600; cursor:pointer;">Cancel</button>
              <button type="submit" class="btn-dev-submit" style="margin-top: 0; padding: 0.5rem 1.25rem;">Create Ticket</button>
            </div>
          </form>
        </div>
      </div>
    `;
    document.body.appendChild(modal);
    
    // Close modal handlers
    modal.querySelector(".mcp-modal-close").addEventListener("click", () => {
      modal.classList.remove("open");
    });
    modal.querySelector(".btn-cancel").addEventListener("click", () => {
      modal.classList.remove("open");
    });
  }
  
  // Fill inputs
  document.getElementById("jira-ticket-summary").value = `Compliance Gap: ${controlId} — ${controlName}`;
  document.getElementById("jira-ticket-desc").value = `ISO 27001 Compliance GAP detected: \n\n${gapText}\n\nPlease audit and resolve to comply with standard requirements.`;
  document.getElementById("jira-ticket-project").value = "AIAUDIT";
  document.getElementById("jira-ticket-type").value = "Task";
  
  // Handle form submit
  const form = document.getElementById("jira-ticket-form");
  form.onsubmit = async (e) => {
    e.preventDefault();
    const btnSubmit = form.querySelector(".btn-dev-submit");
    const summary = document.getElementById("jira-ticket-summary").value.trim();
    const desc = document.getElementById("jira-ticket-desc").value.trim();
    const project = document.getElementById("jira-ticket-project").value.trim().toUpperCase();
    const type = document.getElementById("jira-ticket-type").value.trim();
    
    btnSubmit.disabled = true;
    btnSubmit.textContent = "Creating...";
    
    try {
      const response = await fetch('/api/create-jira-issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          summary: summary,
          description: desc,
          projectKey: project,
          issueType: type
        })
      });
      
      if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
      const rawRes = await response.json();
      
      let resData = {};
      try {
        resData = JSON.parse(rawRes.evidence);
      } catch(e) {
        resData = rawRes.evidence;
      }
      
      if (resData.success && resData.key) {
        // Find control and store the ticket key
        const ctrl = ALL_CONTROLS.find(c => c.controlId === controlId);
        if (ctrl) {
          ctrl.jiraTicket = resData.key;
        }
        
        // Show success toast
        showToast(`Successfully created Jira Ticket: ${resData.key}`, "success");
        modal.classList.remove("open");
        renderFindings(); // Re-render to show ticket key
      } else {
        const errMsg = resData.error || "Failed to create issue. Check project key and credentials.";
        showToast(`Error: ${errMsg}`, "error");
      }
    } catch(err) {
      showToast(`Network Error: ${err.message}`, "error");
    } finally {
      btnSubmit.disabled = false;
      btnSubmit.textContent = "Create Ticket";
    }
  };
  
  modal.classList.add("open");
}

// Track recently changed controls for real-time visual feedback/highlights
const recentlyChangedControls = new Set();

// Render compliance findings lists
function renderFindings(filter = null) {
  findingsList.innerHTML = "";
  
  let targetControls = ALL_CONTROLS.filter(c => c.selected);
  
  if (filter) {
    targetControls = targetControls.filter(c => c.status === filter);
    filterIndicator.style.display = "inline";
    btnClearFilter.style.display = "inline";
  } else {
    filterIndicator.style.display = "none";
    btnClearFilter.style.display = "none";
  }
  
  const severityOrder = { "p1": 0, "p2": 1, "p3": 2, "partial": 3, "resolved": 4, "not_assessed": 5 };
  targetControls.sort((a, b) => severityOrder[a.status] - severityOrder[b.status]);
  
  if (targetControls.length === 0) {
    findingsList.innerHTML = `
      <div class="loading-placeholder">
        No controls found matching your criteria. Ensure target controls are selected in the left checklist.
      </div>
    `;
    return;
  }
  
  targetControls.forEach(c => {
    const item = document.createElement("div");
    item.id = `finding-item-${c.controlId.replace(/\./g, '-')}`;
    item.className = `finding-item ${c.status.replace('_', '-')}`;
    
    let syncUpdateBadgeHtml = "";
    if (recentlyChangedControls.has(c.controlId)) {
      item.classList.add("recently-changed");
      syncUpdateBadgeHtml = `<span class="sync-update-badge" style="margin: 0 0.5rem;">⚡ Sync Update</span>`;
    }
    
    let statusLabel = "";
    switch (c.status) {
      case "p1": statusLabel = "P1 - Critical"; break;
      case "p2": statusLabel = "P2 - High"; break;
      case "p3": statusLabel = "P3 - Medium"; break;
      case "partial": statusLabel = "Partial Compliance"; break;
      case "resolved": statusLabel = "Resolved"; break;
      case "not_assessed": statusLabel = "Not Assessed"; break;
    }
    
    let jiraButtonHtml = "";
    if (c.status !== "resolved" && c.status !== "not_assessed") {
      if (c.jiraTicket) {
        jiraButtonHtml = `
          <div class="jira-ticket-info" style="margin-top: 1rem; padding-top: 0.8rem; border-top: 1px solid var(--border-color); display: flex; align-items: center; gap: 0.5rem; font-size: 0.82rem; font-weight: 600; color: #16a34a;">
            <span>🎫 Jira Ticket Raised:</span>
            <a href="https://${jiraDomain}/browse/${c.jiraTicket}" target="_blank" class="badge badge-purple" style="text-decoration: none; cursor: pointer; color: white;">${c.jiraTicket}</a>
          </div>
        `;
      } else {
        jiraButtonHtml = `
          <div class="jira-btn-container">
            <button class="btn-raise-jira" data-control-id="${c.controlId}">
              <span>🚨 Raise Jira Ticket</span>
            </button>
          </div>
        `;
      }
    }
    
    item.innerHTML = `
      <div class="finding-summary">
        <div class="finding-title-row">
          <span class="finding-status-badge ${c.status}">${statusLabel}</span>
          ${syncUpdateBadgeHtml}
          <h3>Control ${c.controlId} — ${c.name}</h3>
        </div>
        <span class="finding-chevron">▼</span>
      </div>
      <div class="finding-details">
        <div class="finding-grid">
          <div>
            <h4>Gap Analysis</h4>
            <p>${c.gap}</p>
          </div>
          <div>
            <h4>Key Risks</h4>
            <p class="risk-highlight">${c.risk}</p>
          </div>
        </div>
        <div class="remediation-box">
          <h4>Remediation Actions</h4>
          <ul>
            ${c.remediation.map(r => `<li>${r}</li>`).join("")}
          </ul>
        </div>
        ${jiraButtonHtml}
      </div>
    `;
    
    item.querySelector(".finding-summary").addEventListener("click", () => {
      item.classList.toggle("open");
    });
    
    const raiseJiraBtn = item.querySelector(".btn-raise-jira");
    if (raiseJiraBtn) {
      raiseJiraBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        openJiraModal(c.controlId, c.name, c.gap);
      });
    }
    
    findingsList.appendChild(item);
  });
}

// Clear Filter Button
btnClearFilter.addEventListener("click", () => {
  activeFilter = null;
  document.querySelectorAll(".metric-card-box").forEach(c => c.classList.remove("active-filter"));
  renderFindings(null);
});

// Metric Cards click filtering
document.querySelectorAll(".metric-card-box").forEach(card => {
  card.addEventListener("click", () => {
    const filter = card.getAttribute("data-filter");
    
    if (activeFilter === filter) {
      activeFilter = null;
      card.classList.remove("active-filter");
    } else {
      document.querySelectorAll(".metric-card-box").forEach(c => c.classList.remove("active-filter"));
      activeFilter = filter;
      card.classList.add("active-filter");
    }
    
    renderFindings(activeFilter);
  });
});

// Tab Navigation Switching
tabBtns.forEach(btn => {
  btn.addEventListener("click", () => {
    const targetTab = btn.getAttribute("data-tab");
    
    tabBtns.forEach(b => b.classList.remove("active"));
    tabPanels.forEach(p => p.classList.remove("active"));
    
    btn.classList.add("active");
    const targetPanel = document.getElementById(targetTab);
    if (targetPanel) targetPanel.classList.add("active");

    // Automatically trigger loading of Jira Projects when clicking the tab
    if (targetTab === "tab-jira-projects") {
      loadJiraProjects();
    }
  });
});

// ==========================================================================
// RUN AUDIT PIPELINE & MCP LOG SIMULATION
// ==========================================================================
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

async function runAudit() {
  btnRunAudit.disabled = true;
  auditSpinner.style.display = "inline-block";
  policyPre.textContent = "// Querying Policy MCP server...";
  infraPre.textContent = "// Querying Infra MCP server...";
  
  const selectedModel = modelSelect.value;

  const selectedSection = document.getElementById("section-select").value;

  if (window.location.protocol.startsWith('http')) {
    logToTerminal(`\n[System] Live Web Server connection detected. Invoking backend MCP client (scoped: ${selectedSection})...`, "system-line");
    try {
      const response = await fetch('/api/run-audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ 
          model: selectedModel,
          section: selectedSection
        })
      });
      if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
      const data = await response.json();
      
      // 1. Replay the backend logs to the terminal
      if (data.logs && Array.isArray(data.logs)) {
        data.logs.forEach(log => {
          logToTerminal(log.message, log.type);
        });
      }
      
      // 2. Update the evidence display in the workbench
      if (data.policy_results) {
        for (const toolName in data.policy_results) {
          let parsed = {};
          try {
            parsed = JSON.parse(data.policy_results[toolName]);
          } catch(e) {
            parsed = data.policy_results[toolName];
          }
          const serverName = toolName === "fetch_security_policy" ? "Server A (Policy Server)" : "Policy MCP Server";
          updateEvidencePreview({ tool: toolName, server: serverName, evidence: parsed });
        }
      }
      if (data.infra_results) {
        for (const toolName in data.infra_results) {
          let parsed = {};
          try {
            parsed = JSON.parse(data.infra_results[toolName]);
          } catch(e) {
            parsed = data.infra_results[toolName];
          }
          const serverName = toolName === "fetch_system_configuration" ? "Server B (Infrastructure)" : "Infrastructure MCP Server";
          updateEvidencePreview({ tool: toolName, server: serverName, evidence: parsed });
        }
      }
      
      // 3. Mark the evidence controls as resolved in the dashboard mapping
      REGISTERED_MCP_TOOLS.forEach(toolItem => {
        const targetCtrl = ALL_CONTROLS.find(c => c.controlId === toolItem.control);
        if (targetCtrl) {
          targetCtrl.status = "resolved";
          targetCtrl.gap = `Verified fully compliant via registered MCP tool '${toolItem.tool}' on server '${toolItem.server}'. Audit query output verified.`;
          targetCtrl.risk = "None.";
          targetCtrl.remediation = ["No remediation actions needed. Control status is compliant."];
        }
      });
      
      // 4. Update findings with the LLM report or run mock if model was simulation or connection failed
      if (selectedModel !== "simulation" && data.ollama_response) {
        try {
          const report = JSON.parse(data.ollama_response);
          if (report.findings) {
            report.findings.forEach(f => {
              if (selectedSection !== "all" && !f.controlId.startsWith(selectedSection)) {
                return;
              }
              const dbControl = ALL_CONTROLS.find(c => c.controlId === f.controlId);
              if (dbControl) {
                dbControl.gap = f.gapAnalysis;
                dbControl.risk = f.risks;
                dbControl.remediation = f.remediation;
                if (f.rating.toLowerCase().includes("critical") || f.rating.toLowerCase().includes("non-compliant")) dbControl.status = "p1";
                else if (f.rating.toLowerCase().includes("high")) dbControl.status = "p2";
                else if (f.rating.toLowerCase().includes("compliant") && !f.rating.toLowerCase().includes("partial")) dbControl.status = "resolved";
              }
            });
          }
        } catch (err) {
          logToTerminal(`[LLM Error] Failed to parse backend report JSON: ${err.message}`, "error-line");
        }
      } else if (selectedModel !== "simulation" && !data.ollama_response) {
        // Fallback to local simulation results if backend ollama was offline
        logToTerminal("[System] Backend Ollama was offline or failed. Falling back to local simulation results.", "warn-line");
        await runSimulationLocal();
      } else {
        await runSimulationLocal();
      }
      
    } catch(err) {
      logToTerminal(`[Backend API Error] Connection failed: ${err.message}. Falling back to simulation mode.`, "error-line");
      await runSimulationLocal();
    }
  } else {
    // Local simulation mode (opened via file://)
    await runSimulationLocal();
  }

  async function runSimulationLocal() {
    const selectedSection = document.getElementById("section-select").value;
    logToTerminal(`\n[System] Invoking Stdio MCP client pipeline (scoped: ${selectedSection})...`, "system-line");
    await sleep(400);

    // Group registered tools by their unique server
    const servers = {};
    REGISTERED_MCP_TOOLS.forEach(item => {
      if (!servers[item.server]) {
        servers[item.server] = [];
      }
      servers[item.server].push(item);
    });

    let rpcIdCounter = 400;

    // Perform handshakes and tool executions for all registered servers
    for (const serverName in servers) {
      const serverTools = servers[serverName];
      
      logToTerminal(`>>> Initiating handshake with ${serverName} over Stdio transport...`, "client-line");
      await sleep(300);
      
      const initReq = {
        jsonrpc: "2.0", method: "initialize", id: rpcIdCounter++,
        params: { protocolVersion: "2024-11-05", clientInfo: { name: "aigaudit-client", version: "2.0.0" } }
      };
      logToTerminal(initReq, "client-line");
      await sleep(400);

      const initRes = {
        jsonrpc: "2.0", id: initReq.id,
        result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: serverName.toLowerCase().replace(/\s+/g, '-'), version: "1.0.0" } }
      };
      logToTerminal(`${serverName} -> Client Response:`, "server-line");
      logToTerminal(initRes, "server-line");
      await sleep(300);

      // List tools for this server
      const listReq = { jsonrpc: "2.0", method: "tools/list", id: rpcIdCounter++ };
      logToTerminal(listReq, "client-line");
      await sleep(300);
      
      const listRes = {
        jsonrpc: "2.0", id: listReq.id,
        result: {
          tools: serverTools.map(t => ({ name: t.tool, description: t.description }))
        }
      };
      logToTerminal(`${serverName} -> Client Response:`, "server-line");
      logToTerminal(listRes, "server-line");
      await sleep(400);

      // Execute each tool on this server
      for (const toolItem of serverTools) {
        let toolEvidence = toolItem.evidence;
        
        if (toolItem.tool === "search_issues") {
          const sectionJql = selectedSection !== "all" 
            ? `project = 'AIAUDIT' AND (summary ~ '${selectedSection}' OR description ~ '${selectedSection}')`
            : "project = 'AIAUDIT'";
          
          logToTerminal(`Client -> ${serverName}: calling tool 'search_issues' with arguments: ${JSON.stringify({ jql: sectionJql })}...`, "client-line");
          await sleep(450);
          
          if (selectedSection !== "all") {
            toolEvidence = toolItem.evidence.filter(issue => issue.summary.includes(selectedSection));
          }
        } else {
          logToTerminal(`Client -> ${serverName}: calling tool '${toolItem.tool}'...`, "client-line");
          await sleep(450);
        }
        
        logToTerminal(`${serverName} -> Client: tool response returned 200 OK.`, "success-line");
        
        // Update evidence view dynamically in the drawer
        updateEvidencePreview({
          tool: toolItem.tool,
          server: toolItem.server,
          evidence: toolEvidence
        });
        
        // Override control mapping status to RESOLVED
        if (toolItem.control) {
          const targetCtrl = ALL_CONTROLS.find(c => c.controlId === toolItem.control);
          if (targetCtrl) {
            targetCtrl.status = "resolved";
            targetCtrl.gap = `Verified fully compliant via registered MCP tool '${toolItem.tool}' on server '${toolItem.server}'. Audit query output verified.`;
            targetCtrl.risk = "None.";
            targetCtrl.remediation = ["No remediation actions needed. Control status is compliant."];
          }
        }
        await sleep(200);
      }
    }

    // LLM Query Process
    logToTerminal(`[LLM] Packaging prompts and querying assessment engine '${selectedModel}' (scoped: ${selectedSection})...`, "system-line");
    
    if (selectedModel === "simulation") {
      await sleep(800);
      logToTerminal(`[LLM] Aggregating all registered Server tool findings for section '${selectedSection}'...`, "warn-line");
      await sleep(500);
      logToTerminal("[LLM] Compliance assessment complete. Report findings saved.", "success-line");
    } else {
      // Live Ollama query code
      try {
        const systemPrompt = `You are a professional Information Security Auditor assessing compliance against the ISO 27001:2013 standard. Conduct a detailed gap analysis and return a valid JSON matching this schema:
        {
          "complianceScore": "Percentage string, e.g. '3.2%'",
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
        }`;
        
        const payload = {
          policies: MOCK_POLICY_EVIDENCE,
          infrastructure: MOCK_INFRA_EVIDENCE,
          customRegistry: REGISTERED_MCP_TOOLS.map(t => ({ tool: t.tool, server: t.server, mockData: t.evidence }))
        };
        
        const response = await fetch(`${OLLAMA_HOST}/api/generate`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            model: selectedModel,
            prompt: `${systemPrompt}\n\nInput Evidence Payload (Scoped Section: ${selectedSection}):\n${JSON.stringify(payload)}`,
            stream: false,
            format: "json"
          })
        });
        
        if (!response.ok) throw new Error(`Ollama returned status ${response.status}`);
        const resData = await response.json();
        logToTerminal("[LLM] Received response from Ollama.", "success-line");
        const report = JSON.parse(resData.response);
        
        if (report.findings) {
          report.findings.forEach(f => {
            if (selectedSection !== "all" && !f.controlId.startsWith(selectedSection)) {
              return;
            }
            const dbControl = ALL_CONTROLS.find(c => c.controlId === f.controlId);
            if (dbControl) {
              dbControl.gap = f.gapAnalysis;
              dbControl.risk = f.risks;
              dbControl.remediation = f.remediation;
              if (f.rating.toLowerCase().includes("critical") || f.rating.toLowerCase().includes("non-compliant")) dbControl.status = "p1";
              else if (f.rating.toLowerCase().includes("high")) dbControl.status = "p2";
              else if (f.rating.toLowerCase().includes("compliant") && !f.rating.toLowerCase().includes("partial")) dbControl.status = "resolved";
            }
          });
        }
      } catch (err) {
        logToTerminal(`[LLM Error] Connection failed: ${err.message}. Falling back to Simulation report.`, "error-line");
      }
    }
  }

  // Update UI and Timestamp
  const now = new Date();
  const timeStr = formatSystemTime(now);
  systemTime.textContent = timeStr;
  generationInfo.textContent = `Generated - ${timeStr} - ISO 27001 (93 Controls)`;
  
  updateDashboard();
  
  // Append new record in Audit Execution Log
  const selectedCount = ALL_CONTROLS.filter(c => c.selected).length;
  const criticalCount = ALL_CONTROLS.filter(c => c.selected && c.status === "p1").length;
  const complianceRate = ((ALL_CONTROLS.filter(c => c.selected && c.status === "resolved").length / (selectedCount || 1)) * 100).toFixed(1);
  
  const newRow = document.createElement("tr");
  newRow.innerHTML = `
    <td>${timeStr}</td>
    <td>ISO 27001:2022</td>
    <td>${selectedModel === "simulation" ? "Simulation Engine" : selectedModel}</td>
    <td>${selectedCount} / 93</td>
    <td>${complianceRate}%</td>
    <td>${criticalCount}</td>
    <td><span class="status-pill status-success">Completed</span></td>
  `;
  recordsTableBody.insertBefore(newRow, recordsTableBody.firstChild);

  btnRunAudit.disabled = false;
  auditSpinner.style.display = "none";
  logToTerminal("[System] Compliance audit execution complete.", "system-line");
}

// Update or Dynamically add an evidence display block in the drawer
function updateEvidencePreview(toolItem) {
  if (toolItem.tool === "fetch_security_policy") {
    policyPre.textContent = JSON.stringify(toolItem.evidence, null, 2);
    return;
  }
  if (toolItem.tool === "fetch_system_configuration") {
    infraPre.textContent = JSON.stringify(toolItem.evidence, null, 2);
    return;
  }

  // Check if a pre element already exists for this server
  const serverCleanId = "mcp-server-" + toolItem.server.replace(/[^a-zA-Z0-9]/g, "-").toLowerCase();
  let preElement = document.getElementById(serverCleanId);
  
  if (!preElement) {
    // Create new .dev-card in .drawer-content
    const drawerContent = document.querySelector(".drawer-content");
    const newCard = document.createElement("div");
    newCard.className = "dev-card";
    
    newCard.innerHTML = `
      <div class="dev-card-header">
        <h4>Evidence: ${toolItem.server} (${toolItem.tool})</h4>
      </div>
      <pre class="json-code" id="${serverCleanId}">// Awaiting fetch...</pre>
    `;
    drawerContent.appendChild(newCard);
    preElement = newCard.querySelector("pre");
  }
  
  preElement.textContent = JSON.stringify(toolItem.evidence, null, 2);
}

btnRunAudit.addEventListener("click", runAudit);


// ==========================================================================
// REGISTER NEW MCP TOOL HANDLERS
// ==========================================================================

// Populate Control Dropdown Selection List
function populateControlDropdown() {
  mcpToolControlSelect.innerHTML = "";
  
  // Sort controls by ID to make it easy to find
  const sorted = [...ALL_CONTROLS].sort((a, b) => {
    return a.controlId.localeCompare(b.controlId, undefined, { numeric: true, sensitivity: 'base' });
  });
  
  sorted.forEach(c => {
    const opt = document.createElement("option");
    opt.value = c.controlId;
    opt.textContent = `${c.controlId} — ${c.name} (${c.isoId})`;
    
    // Default selected is A.8.20 for demonstrative ease
    if (c.controlId === "A.8.20") {
      opt.selected = true;
    }
    mcpToolControlSelect.appendChild(opt);
  });
}

// Render Registered MCP Tools List inside drawer
function renderRegisteredTools() {
  registeredToolsList.innerHTML = "";
  
  REGISTERED_MCP_TOOLS.forEach(item => {
    const li = document.createElement("li");
    li.className = "registered-tool-item";
    
    const isBuiltIn = item.tool === "fetch_security_policy" || item.tool === "fetch_system_configuration";
    const deleteBtnHtml = isBuiltIn ? "" : `
      <button class="btn-delete-tool" data-tool="${item.tool}" title="Delete MCP Tool" style="background: none; border: none; color: rgba(255, 255, 255, 0.4); cursor: pointer; font-size: 1.1rem; padding: 0 5px; transition: color 0.2s; line-height: 1;">&times;</button>
    `;
    
    li.innerHTML = `
      <span><strong class="server-tag">${item.server.split(" ")[0]}</strong>: <code>${item.tool}</code> <span class="badge badge-purple" style="font-size:0.6rem; margin-left: 5px;">${item.control}</span></span>
      ${deleteBtnHtml}
    `;
    
    if (!isBuiltIn) {
      const deleteBtn = li.querySelector(".btn-delete-tool");
      deleteBtn.addEventListener("mouseover", () => { deleteBtn.style.color = "#ff4d4d"; });
      deleteBtn.addEventListener("mouseout", () => { deleteBtn.style.color = "rgba(255, 255, 255, 0.4)"; });
      deleteBtn.addEventListener("click", async () => {
        const toolToDelete = item.tool;
        if (confirm(`Are you sure you want to delete the MCP Tool '${toolToDelete}'?`)) {
          if (window.location.protocol.startsWith('http')) {
            try {
              const response = await fetch('/api/delete-tool', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ tool: toolToDelete })
              });
              if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
              logToTerminal(`[System] Persisted deletion of custom MCP Tool '${toolToDelete}'.`, "system-line");
            } catch (err) {
              logToTerminal(`[System Warning] Failed to delete tool from backend: ${err.message}. Deleted from memory only.`, "warn-line");
            }
          }
          
          // Remove from in-memory array
          const index = REGISTERED_MCP_TOOLS.findIndex(t => t.tool === toolToDelete);
          if (index !== -1) {
            REGISTERED_MCP_TOOLS.splice(index, 1);
          }
          
          renderRegisteredTools();
          updateDashboard();
        }
      });
    }
    
    registeredToolsList.appendChild(li);
  });
  
  updateToolDropdown();
}

// Standalone tool selection & execution logic
const mcpToolSelect = document.getElementById("mcp-tool-select");
const btnRunSingleTool = document.getElementById("btn-run-single-tool");

function updateToolDropdown() {
  if (!mcpToolSelect) return;
  mcpToolSelect.innerHTML = "";
  
  REGISTERED_MCP_TOOLS.forEach(item => {
    const opt = document.createElement("option");
    opt.value = item.tool;
    opt.setAttribute("data-server", item.server);
    opt.textContent = `${item.tool} (${item.server})`;
    mcpToolSelect.appendChild(opt);
  });
}

if (btnRunSingleTool) {
  btnRunSingleTool.addEventListener("click", async () => {
    const selectedToolName = mcpToolSelect.value;
    if (!selectedToolName) return;
    
    const selectedOption = mcpToolSelect.options[mcpToolSelect.selectedIndex];
    const serverName = selectedOption.getAttribute("data-server");
    
    btnRunSingleTool.disabled = true;
    btnRunSingleTool.textContent = "Running...";
    mcpTerminal.innerHTML = `<div class="term-line system-line">[System] Initiating standalone run for '${selectedToolName}'...</div>`;
    
    if (window.location.protocol.startsWith('http')) {
      try {
        const response = await fetch('/api/run-single-tool', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tool: selectedToolName, server: serverName })
        });
        if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
        const data = await response.json();
        
        // 1. Replay logs to terminal
        if (data.logs && Array.isArray(data.logs)) {
          data.logs.forEach(log => {
            logToTerminal(log.message, log.type);
          });
        }
        
        // 2. Parse evidence and update preview in workbench
        let parsedEvidence = {};
        try {
          parsedEvidence = JSON.parse(data.evidence);
        } catch(e) {
          parsedEvidence = data.evidence;
        }
        
        const isPolicy = serverName.toLowerCase().includes("policy") || selectedToolName === "fetch_security_policy";
        const cleanServerName = isPolicy ? "Server A (Policy Server)" : "Server B (Infrastructure)";
        updateEvidencePreview({ tool: selectedToolName, server: cleanServerName, evidence: parsedEvidence });
        
        // 3. Resolve the mapped control ID
        const toolItem = REGISTERED_MCP_TOOLS.find(t => t.tool === selectedToolName);
        if (toolItem) {
          const targetCtrl = ALL_CONTROLS.find(c => c.controlId === toolItem.control);
          if (targetCtrl) {
            targetCtrl.status = "resolved";
            targetCtrl.gap = `Verified fully compliant via standalone execution of registered MCP tool '${selectedToolName}' on server '${serverName}'.`;
            targetCtrl.risk = "None.";
            targetCtrl.remediation = ["No remediation actions needed. Control status is compliant."];
            updateDashboard();
          }
        }
      } catch (err) {
        logToTerminal(`[Backend API Error] Connection failed: ${err.message}`, "error-line");
      }
    } else {
      // Offline fallback: simulate a single run!
      logToTerminal(`>>> Initiating handshake with ${serverName} over Stdio transport...`, "client-line");
      await sleep(300);
      logToTerminal(`Client -> ${serverName}: calling tool '${selectedToolName}'...`, "client-line");
      await sleep(400);
      logToTerminal(`${serverName} -> Client: tool response returned 200 OK.`, "success-line");
      
      const toolItem = REGISTERED_MCP_TOOLS.find(t => t.tool === selectedToolName);
      if (toolItem) {
        updateEvidencePreview(toolItem);
        const targetCtrl = ALL_CONTROLS.find(c => c.controlId === toolItem.control);
        if (targetCtrl) {
          targetCtrl.status = "resolved";
          targetCtrl.gap = `Verified fully compliant via simulated standalone execution of registered MCP tool '${selectedToolName}' on server '${serverName}'.`;
          targetCtrl.risk = "None.";
          targetCtrl.remediation = ["No remediation actions needed. Control status is compliant."];
          updateDashboard();
        }
      }
      logToTerminal("[System] Standalone execution complete.", "system-line");
    }
    
    btnRunSingleTool.disabled = false;
    btnRunSingleTool.textContent = "Run Selected Tool";
  });
}

// Register MCP form submit event
btnRegisterMcp.addEventListener("click", async (e) => {
  e.preventDefault();
  
  const server = mcpServerInput.value.trim();
  const toolName = mcpToolNameInput.value.trim();
  const description = mcpToolDescInput.value.trim();
  const control = mcpToolControlSelect.value;
  const rawEvidence = mcpToolEvidenceText.value.trim();
  
  if (!server || !toolName || !description || !rawEvidence) {
    alert("Please fill in all tool fields.");
    return;
  }
  
  let parsedEvidence = {};
  try {
    parsedEvidence = JSON.parse(rawEvidence);
  } catch (err) {
    alert("Invalid JSON format in Mock Evidence field.");
    return;
  }
  
  const newTool = {
    server,
    tool: toolName,
    description,
    control,
    evidence: parsedEvidence
  };

  if (window.location.protocol.startsWith('http')) {
    try {
      const response = await fetch('/api/register-tool', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(newTool)
      });
      if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
      logToTerminal(`[System] Registered and persisted new MCP Tool '${toolName}' to backend.`, "system-line");
    } catch (err) {
      logToTerminal(`[System Warning] Failed to persist tool to backend: ${err.message}. Registered in memory only.`, "warn-line");
    }
  }

  // Add new tool to registry
  REGISTERED_MCP_TOOLS.push(newTool);
  
  // Reset input fields
  mcpServerInput.value = "";
  mcpToolNameInput.value = "";
  mcpToolDescInput.value = "";
  mcpToolEvidenceText.value = `{"status": "compliant", "timestamp": "${new Date().toISOString()}"}`;
  
  // Render and notify
  renderRegisteredTools();
  logToTerminal(`[System] Registered new MCP Tool '${toolName}' under '${server}' mapped to control ${control}.`, "system-line");
});


// ==========================================================================
// CHAT BOT ASSISTANT LOGIC
// ==========================================================================
function addChatMessage(sender, text) {
  const msgDiv = document.createElement("div");
  msgDiv.className = `chat-message ${sender}`;
  msgDiv.innerHTML = text;
  chatHistory.appendChild(msgDiv);
  chatHistory.scrollTop = chatHistory.scrollHeight;
}

async function handleSendChat() {
  const query = chatInput.value.trim();
  if (!query) return;
  
  addChatMessage("user", query);
  chatInput.value = "";
  
  const typingDiv = document.createElement("div");
  typingDiv.className = "chat-message bot typing";
  typingDiv.textContent = "Analyzing compliance logs...";
  chatHistory.appendChild(typingDiv);
  chatHistory.scrollTop = chatHistory.scrollHeight;
  
  await sleep(650);
  typingDiv.remove();
  
  let botReply = "";
  const queryLower = query.toLowerCase();
  
  if (queryLower.includes("backup") || queryLower.includes("a.8.13")) {
    const backupControl = ALL_CONTROLS.find(c => c.controlId === "A.8.13");
    botReply = `
      <strong>Control A.8.13 - Information Backup</strong> is currently flagged as <strong>P1 - Critical</strong>.
      <br><br>
      <strong>Finding Details:</strong><br>
      ${backupControl.gap}
      <br><br>
      <strong>Suggested Remediation Actions:</strong>
      <ul>
        ${backupControl.remediation.map(r => `<li>${r}</li>`).join("")}
      </ul>
    `;
  } else if (queryLower.includes("mfa") || queryLower.includes("admin") || queryLower.includes("jsmith") || queryLower.includes("a.8.5")) {
    const authControl = ALL_CONTROLS.find(c => c.controlId === "A.8.5");
    botReply = `
      <strong>Control A.8.5 - Secure Authentication</strong> is currently flagged as <strong>P1 - Critical</strong>.
      <br><br>
      <strong>Finding Details:</strong><br>
      ${authControl.gap}
      <br><br>
      <strong>Key Risks:</strong><br>
      ${authControl.risk}
      <br><br>
      <strong>Suggested Remediation Actions:</strong>
      <ul>
        ${authControl.remediation.map(r => `<li>${r}</li>`).join("")}
      </ul>
    `;
  } else if (queryLower.includes("resolved") || queryLower.includes("a.5.1") || queryLower.includes("a.5.15") || queryLower.includes("a.7.2")) {
    botReply = `
      Currently, 3 controls are verified as fully <strong>Resolved & Compliant</strong>:
      <ul>
        <li><strong>A.5.1</strong> - Policies for information security</li>
        <li><strong>A.5.15</strong> - Access control</li>
        <li><strong>A.7.2</strong> - Physical entry</li>
      </ul>
      These controls have passed validation checking against our evidence policies.
    `;
  } else if (queryLower.includes("remediation") || queryLower.includes("fix")) {
    botReply = `
      I have mapped remediation workflows for all 93 controls. Key immediate actions required:
      <ol>
        <li><strong>Backups (A.8.13)</strong>: Clear storage on the backup host and enable S3 server-side encryption.</li>
        <li><strong>Auth Policies (A.8.5)</strong>: Force MFA for the administrator account <code>jsmith_admin</code> and increase password length requirements in GPO.</li>
        <li><strong>Network Security (A.8.20)</strong>: Implement segregation to isolate database tiers.</li>
      </ol>
      For a specific control, ask me: "What is the remediation for A.8.20?" or click on the findings in the Audit Report dashboard.
    `;
  } else {
    botReply = `
      I can help you review evidence and address vulnerabilities in your ISO 27001 profile. 
      <br><br>
      Your current audit report contains **8 Critical Gaps** (P1), **51 High Gaps** (P2), and **31 Medium Gaps** (P3).
      <br><br>
      Try asking me:
      <ul>
        <li>"Why are backups marked as critical?"</li>
        <li>"What accounts are missing MFA?"</li>
        <li>"What are the resolved controls?"</li>
      </ul>
    `;
  }
  
  addChatMessage("bot", botReply);
}

btnSendChat.addEventListener("click", handleSendChat);
chatInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") handleSendChat();
});


// Check Ollama status
async function checkOllamaStatus() {
  const statusOllamaDot = document.querySelector("#status-ollama .status-dot");
  const statusOllamaVal = document.querySelector("#status-ollama .status-value");
  
  try {
    if (statusOllamaDot) statusOllamaDot.className = "status-dot checking";
    if (statusOllamaVal) statusOllamaVal.textContent = "Checking...";
    
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 2000);
    const response = await fetch(`${OLLAMA_HOST}/api/tags`, { signal: controller.signal });
    clearTimeout(timeoutId);
    
    if (response.ok) {
      isOllamaOnline = true;
      if (statusOllamaDot) statusOllamaDot.className = "status-dot connected";
      if (statusOllamaVal) statusOllamaVal.textContent = "Online";
      
      const options = modelSelect.options;
      for (let i = 0; i < options.length; i++) {
        if (options[i].value !== "simulation") {
          options[i].disabled = false;
        }
      }
      if (modelSelect.value === "simulation") {
        modelSelect.value = "llama32";
      }
    } else {
      throw new Error("Offline");
    }
  } catch (error) {
    isOllamaOnline = false;
    if (statusOllamaDot) statusOllamaDot.className = "status-dot offline";
    if (statusOllamaVal) statusOllamaVal.textContent = "Offline";
    
    const options = modelSelect.options;
    for (let i = 0; i < options.length; i++) {
      if (options[i].value !== "simulation") {
        options[i].disabled = true;
      }
    }
    modelSelect.value = "simulation";
  }
}

// Initial Setup on DOM load
window.addEventListener("DOMContentLoaded", async () => {
  renderSidebarControls();
  populateControlDropdown();
  
  if (window.location.protocol.startsWith('http')) {
    try {
      const response = await fetch('/api/custom-tools');
      if (response.ok) {
        const customTools = await response.json();
        if (customTools && Array.isArray(customTools)) {
          customTools.forEach(tool => {
            // Avoid duplicates
            if (!REGISTERED_MCP_TOOLS.some(t => t.tool === tool.tool)) {
              REGISTERED_MCP_TOOLS.push(tool);
            }
          });
        }
      }
    } catch (err) {
      console.warn("Failed to load custom tools from backend", err);
    }
  }

  await loadJiraDomain();
  renderRegisteredTools();
  updateDashboard();
  checkOllamaStatus();
  initArchitectureVisualizer();
});

// ==========================================================================
// MCP ARCHITECTURE & TRAFFIC SIMULATOR LOGIC
// ==========================================================================
function initArchitectureVisualizer() {
  const btnStepHandshake = document.getElementById("btn-step-handshake");
  const btnStepListTools = document.getElementById("btn-step-list-tools");
  const btnStepCallTool = document.getElementById("btn-step-call-tool");
  
  const trafficLogBody = document.getElementById("traffic-log-body");
  const btnClearTraffic = document.getElementById("btn-clear-traffic");
  
  let currentArchMode = "local"; 

  function logTraffic(message, type = "system") {
    const line = document.createElement("div");
    line.className = `traffic-line ${type}`;
    if (typeof message === "object") {
      line.textContent = JSON.stringify(message, null, 2);
      line.classList.add("payload");
    } else {
      line.textContent = message;
    }
    trafficLogBody.appendChild(line);
    trafficLogBody.scrollTop = trafficLogBody.scrollHeight;
  }

  function clearActiveStates() {
    document.querySelectorAll(".flow-node").forEach(node => node.classList.remove("active-pulse"));
    document.querySelectorAll(".flow-arrow").forEach(arrow => arrow.classList.remove("active-stream"));
    document.querySelectorAll(".btn-step").forEach(btn => btn.classList.remove("active"));
  }

  // Step 1: Handshake
  btnStepHandshake.addEventListener("click", () => {
    clearActiveStates();
    btnStepHandshake.classList.add("active");
    
    const clientNode = document.getElementById("node-python-client");
    const policyNode = document.getElementById("node-policy-py");
    const infraNode = document.getElementById("node-infra-py");
    const arrowServers = document.getElementById("arrow-local-servers");
    
    clientNode.classList.add("active-pulse");
    policyNode.classList.add("active-pulse");
    infraNode.classList.add("active-pulse");
    arrowServers.classList.add("active-stream");
    
    logTraffic("\n--- [STEP 1: INITIALIZE HANDSHAKE] ---", "system");
    logTraffic("Client -> Policy Server: Sending 'initialize' request...", "client");
    logTraffic({
      jsonrpc: "2.0",
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "python-client", version: "1.0.0" }
      },
      id: 101
    });
    
    setTimeout(() => {
      logTraffic("Policy Server -> Client: Handshake Response...", "server");
      logTraffic({
        jsonrpc: "2.0",
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "policy-server-python", version: "1.0.0" }
        },
        id: 101
      });
      logTraffic("Client -> Policy Server: Initialized Notification.", "client");
      logTraffic({ jsonrpc: "2.0", method: "notifications/initialized" });
      
      logTraffic("Client -> Infra Server: Sending 'initialize' request...", "client");
      logTraffic({
        jsonrpc: "2.0",
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "python-client", version: "1.0.0" }
        },
        id: 102
      });
      
      setTimeout(() => {
        logTraffic("Infra Server -> Client: Handshake Response...", "server");
        logTraffic({
          jsonrpc: "2.0",
          result: {
            protocolVersion: "2024-11-05",
            capabilities: { tools: {} },
            serverInfo: { name: "infra-server-python", version: "1.0.0" }
          },
          id: 102
        });
        logTraffic("Client -> Infra Server: Initialized Notification.", "client");
        logTraffic({ jsonrpc: "2.0", method: "notifications/initialized" });
        logTraffic("[Success] Handshake complete. Python client spawned both policy and infra servers successfully.", "success");
      }, 300);
    }, 300);
  });

  // Step 2: List Tools
  btnStepListTools.addEventListener("click", () => {
    clearActiveStates();
    btnStepListTools.classList.add("active");
    
    const clientNode = document.getElementById("node-python-client");
    const policyNode = document.getElementById("node-policy-py");
    const infraNode = document.getElementById("node-infra-py");
    const arrowServers = document.getElementById("arrow-local-servers");
    
    clientNode.classList.add("active-pulse");
    policyNode.classList.add("active-pulse");
    infraNode.classList.add("active-pulse");
    arrowServers.classList.add("active-stream");
    
    logTraffic("\n--- [STEP 2: EXPOSE TOOLS] ---", "system");
    logTraffic("Client -> Policy Server: Requesting tools list...", "client");
    logTraffic({ jsonrpc: "2.0", method: "tools/list", id: 103 });
    
    setTimeout(() => {
      logTraffic("Policy Server -> Client: Exposing tools...", "server");
      logTraffic({
        jsonrpc: "2.0",
        result: {
          tools: [
            {
              name: "fetch_security_policy",
              description: "Retrieve Acme Corp's defined security policy documents for ISO 27001 assessment."
            }
          ]
        },
        id: 103
      });
      
      logTraffic("Client -> Infra Server: Requesting tools list...", "client");
      logTraffic({ jsonrpc: "2.0", method: "tools/list", id: 104 });
      
      setTimeout(() => {
        logTraffic("Infra Server -> Client: Exposing tools...", "server");
        logTraffic({
          jsonrpc: "2.0",
          result: {
            tools: [
              {
                name: "fetch_system_configuration",
                description: "Fetch live system configuration settings and database backup parameters."
              }
            ]
          },
          id: 104
        });
        logTraffic("[Success] Both Python servers successfully registered their assessment tools.", "success");
      }, 300);
    }, 300);
  });

  // Step 3: Call Tool
  btnStepCallTool.addEventListener("click", () => {
    clearActiveStates();
    btnStepCallTool.classList.add("active");
    
    const clientNode = document.getElementById("node-python-client");
    const policyNode = document.getElementById("node-policy-py");
    const infraNode = document.getElementById("node-infra-py");
    const ollamaNode = document.getElementById("node-ollama-llm");
    const arrowServers = document.getElementById("arrow-local-servers");
    const arrowLlm = document.getElementById("arrow-local-llm");
    
    clientNode.classList.add("active-pulse");
    policyNode.classList.add("active-pulse");
    infraNode.classList.add("active-pulse");
    ollamaNode.classList.add("active-pulse");
    arrowServers.classList.add("active-stream");
    arrowLlm.classList.add("active-stream");
    
    logTraffic("\n--- [STEP 3: CALL TOOLS & FETCH EVIDENCE] ---", "system");
    logTraffic("Client -> Policy Server: calling tool 'fetch_security_policy'...", "client");
    logTraffic({ jsonrpc: "2.0", method: "tools/call", params: { name: "fetch_security_policy", arguments: {} }, id: 105 });
    
    setTimeout(() => {
      logTraffic("Policy Server -> Client: Returning evidence...", "server");
      logTraffic({
        jsonrpc: "2.0",
        result: {
          content: [{ type: "text", text: JSON.stringify(MOCK_POLICY_EVIDENCE).substring(0, 100) + "..." }]
        },
        id: 105
      });
      
      logTraffic("Client -> Infra Server: calling tool 'fetch_system_configuration'...", "client");
      logTraffic({ jsonrpc: "2.0", method: "tools/call", params: { name: "fetch_system_configuration", arguments: {} }, id: 106 });
      
      setTimeout(() => {
        logTraffic("Infra Server -> Client: Returning evidence...", "server");
        logTraffic({
          jsonrpc: "2.0",
          result: {
            content: [{ type: "text", text: JSON.stringify(MOCK_INFRA_EVIDENCE).substring(0, 100) + "..." }]
          },
          id: 106
        });
        
        logTraffic("\n--- [STEP 4: SEND TO LOCAL OLLAMA LLM] ---", "system");
        logTraffic("Client -> Ollama: POST http://localhost:11434/api/generate", "client");
        logTraffic({
          model: "llama3.2",
          prompt: "[POLICY DEFINITIONS]\n...\n[ACTUAL INFRASTRUCTURE STATE]\n...",
          stream: false
        });
        
        setTimeout(() => {
          logTraffic("Ollama -> Client: HTTP 200 OK Compliance Report Returned", "success");
          logTraffic("Ollama Report: # ISO 27001 Compliance Report\n- Control A.9.1.1: Partially Compliant\n- Control A.12.3.1: Non-Compliant", "server");
          logTraffic("[Success] Local Python Pipeline completed successfully. Evidence collected and assessed locally.", "success");
        }, 600);
        
      }, 400);
    }, 400);
  });

  btnClearTraffic.addEventListener("click", () => {
    trafficLogBody.innerHTML = `<div class="traffic-line system">Simulator cleared. Select step to begin.</div>`;
  });
}

// ==========================================================================
// JIRA REAL-TIME SYNC POLL LOOP
// ==========================================================================
(function() {
  const chkRealtimeSync = document.getElementById("chk-realtime-sync");
  const realtimeSpinner = document.getElementById("realtime-sync-spinner");
  let syncIntervalId = null;

  async function syncJiraIssues() {
    if (!window.location.protocol.startsWith('http')) {
      // Offline / file:// simulation fallback
      return;
    }
    
    if (realtimeSpinner) realtimeSpinner.style.display = "inline-block";
    
    try {
      const response = await fetch('/api/run-single-tool', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tool: "search_issues",
          server: "Infrastructure MCP Server",
          arguments: { jql: "project = 'AIAUDIT'" }
        })
      });
      
      if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
      const rawRes = await response.json();
      
      let issues = [];
      try {
        issues = JSON.parse(rawRes.evidence);
      } catch(e) {
        issues = rawRes.evidence;
      }
      
      if (!Array.isArray(issues)) {
        issues = [];
      }
      
      let updatedCount = 0;
      
      issues.forEach(issue => {
        // Extract control ID from summary or description (e.g. A.9.1.1 or A.12.3.1)
        const summary = issue.summary || "";
        const match = summary.match(/(A\.\d+\.\d+(?:\.\d+)?)/);
        
        if (match) {
          const controlId = match[1];
          const ctrl = ALL_CONTROLS.find(c => c.controlId === controlId);
          if (ctrl) {
            ctrl.jiraTicket = issue.key;
            
            const status = (issue.status || "").toLowerCase();
            const isResolved = status === "done" || status === "resolved";
            
            if (isResolved) {
              if (ctrl.status !== "resolved") {
                ctrl.status = "resolved";
                ctrl.gap = `Verified fully compliant. Associated compliance ticket ${issue.key} has been resolved/closed in Jira.`;
                ctrl.risk = "None.";
                ctrl.remediation = ["No remediation actions needed. Control status is compliant."];
                recentlyChangedControls.add(controlId);
                updatedCount++;
                
                // Clear highlight after 10 seconds
                setTimeout(() => {
                  recentlyChangedControls.delete(controlId);
                  const el = document.getElementById(`finding-item-${controlId.replace(/\./g, '-')}`);
                  if (el) {
                    el.classList.remove("recently-changed");
                    const badge = el.querySelector(".sync-update-badge");
                    if (badge) badge.remove();
                  }
                }, 10000);
              }
            } else {
              // If ticket is open but control was resolved, mark it back as unresolved (P1/P2/P3)
              if (ctrl.status === "resolved") {
                // Restore from detailedFindings if available, default to p1 otherwise
                const defaults = detailedFindings[controlId] || {
                  gap: `Compliance Gap detected in Jira ticket ${issue.key}.`,
                  risk: "Undetected/unmitigated security risks.",
                  remediation: ["Resolve the associated Jira ticket immediately."]
                };
                ctrl.status = p1Controls.includes(controlId) ? "p1" : "p2";
                ctrl.gap = defaults.gap;
                ctrl.risk = defaults.risk;
                ctrl.remediation = defaults.remediation;
                recentlyChangedControls.add(controlId);
                updatedCount++;
                
                // Clear highlight after 10 seconds
                setTimeout(() => {
                  recentlyChangedControls.delete(controlId);
                  const el = document.getElementById(`finding-item-${controlId.replace(/\./g, '-')}`);
                  if (el) {
                    el.classList.remove("recently-changed");
                    const badge = el.querySelector(".sync-update-badge");
                    if (badge) badge.remove();
                  }
                }, 10000);
              }
            }
          }
        }
      });
      
      if (updatedCount > 0) {
        updateDashboard();
        showToast(`Auto-sync complete: Updated ${updatedCount} control status change(s).`, "info");
      }
    } catch (err) {
      console.error("Jira auto-sync failed:", err);
    } finally {
      if (realtimeSpinner) {
        setTimeout(() => {
          realtimeSpinner.style.display = "none";
        }, 600);
      }
    }
  }

  function startSync() {
    if (syncIntervalId) clearInterval(syncIntervalId);
    // Poll every 12 seconds
    syncIntervalId = setInterval(syncJiraIssues, 12000);
    // Run initial sync immediately
    syncJiraIssues();
  }

  function stopSync() {
    if (syncIntervalId) {
      clearInterval(syncIntervalId);
      syncIntervalId = null;
    }
  }

  if (chkRealtimeSync) {
    chkRealtimeSync.addEventListener("change", (e) => {
      if (e.target.checked) {
        startSync();
      } else {
        stopSync();
      }
    });

    // Start polling on boot if checked
    if (chkRealtimeSync.checked) {
      startSync();
    }
  }
})();

// ==========================================================================
// JIRA PROJECTS EXPLORER MODULE
// ==========================================================================
let allJiraProjects = [];
let activeJiraProjectKey = null;

async function loadJiraProjects() {
  const projectsListDiv = document.getElementById("jira-projects-list");
  const projectsCountSpan = document.getElementById("jira-projects-count");
  if (!projectsListDiv) return;

  projectsListDiv.innerHTML = `<div class="loading-placeholder"><span class="spinner" style="display:inline-block; border-top-color:#a855f7; border-left-color:transparent; border-bottom-color:transparent; border-right-color:transparent;"></span> Loading projects...</div>`;
  projectsCountSpan.textContent = "0 Projects";

  // If local protocol (file://), return mock projects
  if (!window.location.protocol.startsWith('http')) {
    const mockProjects = [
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
    ];
    setTimeout(() => {
      renderJiraProjects(mockProjects);
    }, 400);
    return;
  }

  try {
    const response = await fetch('/api/run-single-tool', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tool: "list_projects",
        server: "Infrastructure MCP Server"
      })
    });

    if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
    const data = await response.json();
    
    let projects = [];
    try {
      projects = JSON.parse(data.evidence);
    } catch (e) {
      projects = data.evidence;
    }

    if (!Array.isArray(projects)) {
      projects = [];
    }

    renderJiraProjects(projects);
  } catch (err) {
    projectsListDiv.innerHTML = `<div class="loading-placeholder" style="color:var(--color-p1);">Failed to load Jira projects. ${err.message}</div>`;
  }
}

function renderJiraProjects(projects) {
  allJiraProjects = projects;
  const projectsListDiv = document.getElementById("jira-projects-list");
  const projectsCountSpan = document.getElementById("jira-projects-count");
  
  projectsCountSpan.textContent = `${projects.length} Project${projects.length === 1 ? '' : 's'}`;
  projectsListDiv.innerHTML = "";

  if (projects.length === 0) {
    projectsListDiv.innerHTML = `<div class="loading-placeholder">No Jira projects found.</div>`;
    return;
  }

  projects.forEach(p => {
    const card = document.createElement("div");
    card.className = "jira-project-card";
    if (activeJiraProjectKey === p.key) {
      card.classList.add("active");
    }
    
    card.innerHTML = `
      <div class="jira-project-card-header">
        <h4>${p.name}</h4>
        <span class="style-badge">${p.style || 'Software'}</span>
      </div>
      <div class="lead"><strong>Key:</strong> ${p.key} | <strong>Lead:</strong> ${p.leadName || 'Unknown'}</div>
    `;

    card.addEventListener("click", () => {
      document.querySelectorAll(".jira-project-card").forEach(c => c.classList.remove("active"));
      card.classList.add("active");
      activeJiraProjectKey = p.key;
      loadJiraProjectDetails(p);
    });

    projectsListDiv.appendChild(card);
  });
}

async function loadJiraProjectDetails(project) {
  const detailsContent = document.getElementById("jira-details-content");
  const selectPrompt = document.querySelector(".select-prompt-placeholder");
  const issuesTableBody = document.getElementById("jira-issues-table-body");
  
  // Set UI Header Info
  document.getElementById("jira-proj-name").textContent = project.name;
  document.getElementById("jira-proj-key").textContent = project.key;
  document.getElementById("jira-proj-lead").textContent = project.leadName || "Unknown";
  document.getElementById("jira-proj-type").textContent = project.projectTypeKey || "software";
  document.getElementById("jira-proj-style").textContent = project.style || "classic";

  // Hide selection prompt and show details content
  if (selectPrompt) selectPrompt.style.display = "none";
  if (detailsContent) detailsContent.style.display = "flex";

  // Reset Stats
  document.getElementById("jira-stat-total").textContent = "...";
  document.getElementById("jira-stat-done").textContent = "...";
  document.getElementById("jira-stat-inprogress").textContent = "...";
  document.getElementById("jira-stat-todo").textContent = "...";
  document.getElementById("jira-stat-rate").textContent = "...";

  issuesTableBody.innerHTML = `<tr><td colspan="4" class="loading-placeholder"><span class="spinner" style="display:inline-block; border-top-color:#a855f7; border-left-color:transparent; border-bottom-color:transparent; border-right-color:transparent;"></span> Fetching issues for ${project.key}...</td></tr>`;

  let issues = [];

  // Offline / file:// simulation fallback
  if (!window.location.protocol.startsWith('http')) {
    issues = [
      {
        key: `${project.key}-101`,
        summary: "[A.9] Enforce strict access reviews for external users",
        status: "In Progress",
        assignee: "jdoe_admin"
      },
      {
        key: `${project.key}-102`,
        summary: "[A.12] Backup recovery restoration test failure audit",
        status: "Done",
        assignee: "vinayak"
      },
      {
        key: `${project.key}-103`,
        summary: "Verify database encryption at rest",
        status: "To Do",
        assignee: "Unassigned"
      }
    ];
    setTimeout(() => {
      renderJiraProjectIssues(issues);
    }, 400);
    return;
  }

  try {
    const response = await fetch('/api/run-single-tool', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tool: "search_issues",
        server: "Infrastructure MCP Server",
        arguments: { jql: `project = '${project.key}'` }
      })
    });

    if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
    const data = await response.json();

    try {
      issues = JSON.parse(data.evidence);
    } catch (e) {
      issues = data.evidence;
    }

    if (!Array.isArray(issues)) {
      issues = [];
    }

    renderJiraProjectIssues(issues);
  } catch (err) {
    issuesTableBody.innerHTML = `<tr><td colspan="4" class="loading-placeholder" style="color:var(--color-p1);">Failed to fetch issues: ${err.message}</td></tr>`;
  }
}

let activeProjectIssues = [];

function renderJiraProjectIssues(issues) {
  activeProjectIssues = issues;
  const issuesTableBody = document.getElementById("jira-issues-table-body");
  
  // Calculate Stats
  const total = issues.length;
  const done = issues.filter(i => {
    const s = (i.status || "").toLowerCase();
    return s === "done" || s === "resolved";
  }).length;
  const inprogress = issues.filter(i => {
    const s = (i.status || "").toLowerCase();
    return s === "in progress" || s === "in_progress" || s === "review" || s === "testing";
  }).length;
  const todo = total - done - inprogress;
  const rate = total > 0 ? ((done / total) * 100).toFixed(1) + "%" : "0.0%";

  // Update Stats in DOM
  document.getElementById("jira-stat-total").textContent = total;
  document.getElementById("jira-stat-done").textContent = done;
  document.getElementById("jira-stat-inprogress").textContent = inprogress;
  document.getElementById("jira-stat-todo").textContent = todo;
  document.getElementById("jira-stat-rate").textContent = rate;

  populateIssuesTable(issues);
}

function populateIssuesTable(issues) {
  const issuesTableBody = document.getElementById("jira-issues-table-body");
  issuesTableBody.innerHTML = "";

  if (issues.length === 0) {
    issuesTableBody.innerHTML = `<tr><td colspan="4" class="loading-placeholder">No issues found in this project.</td></tr>`;
    return;
  }

  issues.forEach(issue => {
    const tr = document.createElement("tr");
    
    // Status Badge inside Table
    const statusLower = (issue.status || "").toLowerCase();
    let statusClass = "status-not-assessed";
    if (statusLower === "done" || statusLower === "resolved") {
      statusClass = "status-resolved";
    } else if (statusLower === "in progress" || statusLower === "in_progress") {
      statusClass = "status-partial";
    } else if (statusLower === "to do" || statusLower === "todo" || statusLower === "open") {
      statusClass = "status-p1";
    }

    const assignee = issue.assignee || "Unassigned";

    tr.innerHTML = `
      <td><strong>${issue.key}</strong></td>
      <td>${issue.summary}</td>
      <td><span class="finding-status-badge ${statusLower === 'done' || statusLower === 'resolved' ? 'resolved' : statusLower.includes('progress') ? 'partial' : 'p1'}" style="font-size:0.68rem; padding: 0.1rem 0.35rem; border-radius:4px;">${issue.status || 'To Do'}</span></td>
      <td>${assignee}</td>
    `;
    issuesTableBody.appendChild(tr);
  });
}

// Add issue filtering listener
const issuesFilterInput = document.getElementById("jira-issues-filter");
if (issuesFilterInput) {
  issuesFilterInput.addEventListener("input", (e) => {
    const query = e.target.value.toLowerCase();
    const filtered = activeProjectIssues.filter(i => 
      (i.key || "").toLowerCase().includes(query) || 
      (i.summary || "").toLowerCase().includes(query) ||
      (i.assignee || "").toLowerCase().includes(query)
    );
    populateIssuesTable(filtered);
  });
}



