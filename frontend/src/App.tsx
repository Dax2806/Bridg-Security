import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowUpRight,
  Boxes,
  Building2,
  ChevronRight,
  ClipboardList,
  Clock,
  Compass,
  Eye,
  EyeOff,
  FileCode,
  FileText,
  GitCompare,
  Globe,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  RefreshCw,
  Search,
  Settings as SettingsIcon,
  Shield,
  ShieldCheck,
  Tag,
  Target,
  Unlock,
  Users,
  X,
  LoaderCircle,
  CheckCircle2,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import "./App.css";
import { supabase } from "./lib/supabase";
import { apiRequest, getActiveOrganizationId, getActiveOrganizationName, setActiveOrganizationId } from "./lib/api";

import Targets from "./components/Targets";
import TargetDetails from "./components/TargetDetails";
import EndpointDetailsModal from "./components/EndpointDetailsModal";
import AssessmentDetails from "./components/AssessmentDetails";
import AssessmentComparison from "./components/AssessmentComparison";
import FindingDetailsModal from "./components/FindingDetailsModal";
import RiskAnalytics from "./components/RiskAnalytics";
import Reports from "./components/Reports";
import AuditLogs from "./components/AuditLogs";
import OrganizationSettings from "./components/OrganizationSettings";
import UserProfileModal from "./components/UserProfileModal";

export type View =
  | "overview"
  | "targets"
  | "target_details"
  | "inventory"
  | "endpoint_explorer"
  | "findings"
  | "assessments"
  | "assessment_details"
  | "assessment_compare"
  | "risk_analytics"
  | "reports"
  | "audit_logs"
  | "organization"
  | "team_members"
  | "settings";

type User = {
  email?: string;
};

type Finding = {
  id: string;
  target_id?: string;
  title: string;
  description?: string;
  severity: string;
  status: string;
  rule_id?: string;
  confidence?: string;
  risk_score?: number;
  risk_level?: string;
  created_at?: string;
  first_seen_at?: string;
  last_seen_at?: string;
  remediation?: string;
  fingerprint?: string;
  reopen_count?: number;
};

type Assessment = {
  id: string;
  target_id?: string;
  status: string;
  total_endpoints?: number;
  total_findings?: number;
  risk_score?: number;
  risk_level?: string;
  created_at?: string;
  started_at?: string;
  completed_at?: string;
};

type Endpoint = {
  id: string;
  target_id?: string;
  path: string;
  method: string;
  operation_id?: string;
  summary?: string;
  description?: string;
  auth_required?: boolean | null;
  tags?: string[];
  parameters?: any[];
  request_schema?: any;
  response_schema?: any;
  discovery_sources?: string[];
  last_seen_at?: string;
};

type TargetItem = {
  id: string;
  name: string;
  base_url: string;
  environment: string;
  status: string;
  endpoint_count?: number;
  risk_score?: number;
  risk_level?: string;
};

type DashboardSummary = {
  organization_id?: string;
  summary?: {
    total_targets?: number;
    total_endpoints?: number;
    total_findings?: number;
    active_findings?: number;
    resolved_findings?: number;
    reopened_findings?: number;
    organization_risk_score?: number;
    organization_risk_level?: string;
  };
  severity_distribution?: Record<string, number>;
  status_distribution?: Record<string, number>;
  risk_level_distribution?: Record<string, number>;
  target_risk_distribution?: Record<string, number>;
  latest_assessments?: Assessment[];
  recent_findings?: Finding[];
  endpoint_methods?: Record<string, number>;
};

type NavGroup = "Workspace" | "Security" | "Operations" | "Administration";

type NavigationItem = {
  id: View;
  label: string;
  icon: LucideIcon;
  group: NavGroup;
};

// Phase 3.1: Strict Sidebar Navigation Hierarchy
const navigation: NavigationItem[] = [
  // Workspace
  { id: "overview", label: "Overview", icon: LayoutDashboard, group: "Workspace" },
  { id: "targets", label: "Targets", icon: Target, group: "Workspace" },
  { id: "inventory", label: "API Inventory", icon: Boxes, group: "Workspace" },
  { id: "endpoint_explorer", label: "Endpoint Explorer", icon: Compass, group: "Workspace" },

  // Security
  { id: "findings", label: "Findings", icon: AlertTriangle, group: "Security" },
  { id: "assessments", label: "Assessments", icon: ClipboardList, group: "Security" },
  { id: "risk_analytics", label: "Risk Analytics", icon: Activity, group: "Security" },

  // Operations
  { id: "reports", label: "Reports", icon: FileText, group: "Operations" },
  { id: "audit_logs", label: "Audit Logs", icon: Shield, group: "Operations" },

  // Administration
  { id: "organization", label: "Organization", icon: Building2, group: "Administration" },
  { id: "team_members", label: "Team Members", icon: Users, group: "Administration" },
  { id: "settings", label: "Settings", icon: SettingsIcon, group: "Administration" },
];

const pageDescriptions: Record<string, string> = {
  overview: "Real-time attack surface posture, portfolio risk score, and vulnerability exposure.",
  targets: "Registered API assets authorized for vulnerability discovery and active security scans.",
  target_details: "Detailed asset posture, discovered endpoints, and scan configurations.",
  inventory: "Discovered API endpoint catalog, authentication enforcement, and operation parameters.",
  endpoint_explorer: "Interactive API route schema inspector, parameter specifications, and security policies.",
  findings: "Comprehensive vulnerability management lifecycle, triage workflow, and reopen tracking.",
  assessments: "Security scan execution history, compliance risk ratings, and methodology audit logs.",
  assessment_details: "Detailed assessment findings breakdown and downloadable compliance reports.",
  assessment_compare: "Comparative scan delta, newly detected exposures, and remediation regressions.",
  risk_analytics: "Multi-tier deterministic risk scoring model and posture distribution analytics.",
  reports: "Generate industry-standard executive PDF reports and audit-ready CSV exports.",
  audit_logs: "Immutable audit trail of administrative, assessment, and scanning operations.",
  organization: "Multi-tenant workspace switcher, organization profiles, and tenant isolation.",
  team_members: "Role-based access control (RBAC), team membership, and permission tiers.",
  settings: "Row-level security enforcement, cryptographic keys, and workspace policy configuration.",
};

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function severityClass(value?: string) {
  return `severity severity-${(value || "unknown").toLowerCase()}`;
}

function statusClass(value?: string) {
  return `status status-${(value || "unknown").toLowerCase().replaceAll(" ", "-")}`;
}

function EmptyState({
  title,
  description,
  actionLabel,
  onAction,
}: {
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
}) {
  return (
    <div className="empty-state">
      <div className="empty-state-icon">
        <Activity size={18} />
      </div>
      <h3>{title}</h3>
      <p>{description}</p>
      {actionLabel && onAction && (
        <button className="secondary-button" onClick={onAction} style={{ marginTop: "1rem" }}>
          {actionLabel}
        </button>
      )}
    </div>
  );
}

function MetricCard({
  label,
  value,
  icon: Icon,
  detail,
  accent,
  critical,
  onClick,
}: {
  label: string;
  value: string | number;
  icon: LucideIcon;
  detail?: string;
  accent?: boolean;
  critical?: boolean;
  onClick?: () => void;
}) {
  return (
    <div
      className={`metric-card ${accent ? "metric-accent" : ""} ${onClick ? "metric-card-interactive" : ""}`}
      onClick={onClick}
      style={{
        borderColor: critical ? "var(--sev-critical-border)" : undefined,
      }}
    >
      <div className="metric-card-header">
        <span className="metric-label">{label}</span>
        <div className="metric-icon-wrap" style={{ color: critical ? "var(--sev-critical)" : undefined }}>
          <Icon size={14} />
        </div>
      </div>
      <div className="metric-value" style={{ color: critical ? "var(--sev-critical)" : undefined }}>
        {value}
      </div>
      {detail && <div className="metric-detail">{detail}</div>}
    </div>
  );
}

// -------------------------------------------------------------
// OVERVIEW VIEW (ENTERPRISE DASHBOARD)
// -------------------------------------------------------------
function Overview({
  summary,
  targets,
  loading,
  onNavigate,
  onSelectFinding,
  onSelectAssessment,
  onSelectTarget,
}: {
  summary: DashboardSummary | null;
  targets: TargetItem[];
  loading: boolean;
  onNavigate: (view: View) => void;
  onSelectFinding: (findingId: string) => void;
  onSelectAssessment: (assessmentId: string) => void;
  onSelectTarget: (targetId: string) => void;
}) {
  if (loading && !summary) {
    return (
      <div className="page-loading">
        <LoaderCircle size={20} className="spin" />
        <span>Loading security posture dashboard...</span>
      </div>
    );
  }

  const s = summary?.summary || {};
  const recentFindings = summary?.recent_findings ?? [];
  const latestAssessments = summary?.latest_assessments ?? [];
  const riskScore = s.organization_risk_score ?? 0;
  const criticalCount = summary?.severity_distribution?.critical ?? 0;

  // Determine posture status label & color
  let postureStatus = "HEALTHY";
  let postureColor = "var(--sev-healthy)";
  if (riskScore > 70) {
    postureStatus = "CRITICAL RISK";
    postureColor = "var(--sev-critical)";
  } else if (riskScore > 40) {
    postureStatus = "ELEVATED RISK";
    postureColor = "var(--sev-high)";
  } else if (riskScore > 20) {
    postureStatus = "MODERATE RISK";
    postureColor = "var(--sev-medium)";
  }

  return (
    <div className="page-content">
      {/* POSTURE HERO BANNER */}
      <div className="posture-hero-banner">
        <div className="posture-hero-left">
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", marginBottom: "0.35rem" }}>
            <ShieldCheck size={16} color="var(--sev-healthy)" />
            <span className="eyebrow" style={{ color: "var(--sev-healthy)" }}>
              ENTERPRISE ATTACK SURFACE POSTURE
            </span>
          </div>
          <h2>API Security Posture &amp; Threat Defense</h2>
          <p>
            Deterministic vulnerability assessment and OWASP API Top 10 exposure analysis across all registered targets and cataloged endpoints.
          </p>

          <div style={{ display: "flex", gap: "1.25rem", marginTop: "1rem", flexWrap: "wrap" }}>
            <div>
              <span className="text-muted" style={{ fontSize: "0.68rem", display: "block" }}>DISCOVERED ENDPOINTS</span>
              <strong style={{ fontSize: "1rem", fontFamily: "var(--font-mono)" }}>{s.total_endpoints ?? 0}</strong>
            </div>
            <div>
              <span className="text-muted" style={{ fontSize: "0.68rem", display: "block" }}>ACTIVE TARGETS</span>
              <strong style={{ fontSize: "1rem", fontFamily: "var(--font-mono)" }}>{s.total_targets ?? 0}</strong>
            </div>
            <div>
              <span className="text-muted" style={{ fontSize: "0.68rem", display: "block" }}>ACTIVE VULNERABILITIES</span>
              <strong
                style={{
                  fontSize: "1rem",
                  fontFamily: "var(--font-mono)",
                  color: (s.active_findings ?? 0) > 0 ? "var(--sev-high)" : "var(--sev-healthy)",
                }}
              >
                {s.active_findings ?? 0}
              </strong>
            </div>
            <div>
              <span className="text-muted" style={{ fontSize: "0.68rem", display: "block" }}>CRITICAL SEVERITY</span>
              <strong
                style={{
                  fontSize: "1rem",
                  fontFamily: "var(--font-mono)",
                  color: criticalCount > 0 ? "var(--sev-critical)" : "var(--text-muted)",
                }}
              >
                {criticalCount}
              </strong>
            </div>
          </div>
        </div>

        <div
          className="posture-score-badge"
          onClick={() => onNavigate("risk_analytics")}
          style={{ cursor: "pointer" }}
          title="Inspect detailed risk analytics"
        >
          <div className="posture-score-num" style={{ color: postureColor }}>
            {riskScore}
          </div>
          <div className="posture-score-meta">
            <span className="posture-score-label">PORTFOLIO RISK SCORE</span>
            <span className="posture-score-status" style={{ color: postureColor }}>
              {postureStatus}
            </span>
            <span style={{ fontSize: "0.68rem", color: "var(--text-muted)", marginTop: "2px" }}>
              Scale: 0 (Safe) - 100 (Critical)
            </span>
          </div>
        </div>
      </div>

      {/* 6 METRIC CARDS */}
      <div className="metrics-grid">
        <MetricCard
          label="Registered Targets"
          value={s.total_targets ?? 0}
          icon={Target}
          detail="Authorized API assets"
          onClick={() => onNavigate("targets")}
        />
        <MetricCard
          label="Cataloged Endpoints"
          value={s.total_endpoints ?? 0}
          icon={Boxes}
          detail="Discovered route catalog"
          onClick={() => onNavigate("inventory")}
        />
        <MetricCard
          label="Total Findings"
          value={s.total_findings ?? 0}
          icon={AlertTriangle}
          detail="Detected exposures"
          onClick={() => onNavigate("findings")}
        />
        <MetricCard
          label="Active Open Findings"
          value={s.active_findings ?? 0}
          icon={Activity}
          detail={`${s.resolved_findings ?? 0} resolved, ${s.reopened_findings ?? 0} reopened`}
          onClick={() => onNavigate("findings")}
        />
        <MetricCard
          label="Critical Findings"
          value={criticalCount}
          icon={AlertCircle}
          detail={criticalCount > 0 ? "Immediate remediation required" : "Zero critical risks"}
          critical={criticalCount > 0}
          onClick={() => onNavigate("findings")}
        />
        <MetricCard
          label="Portfolio Risk"
          value={`${riskScore} / 100`}
          icon={Shield}
          detail={`Tier: ${postureStatus}`}
          accent
          onClick={() => onNavigate("risk_analytics")}
        />
      </div>

      {/* TWO-COLUMN WORKSPACE: RECENT FINDINGS & SEVERITY DISTRIBUTION */}
      <div className="overview-grid">
        {/* RECENT FINDINGS */}
        <section className="content-panel">
          <div className="panel-heading">
            <div>
              <h2>Recent Security Findings</h2>
              <p>Prioritized vulnerabilities requiring security triage.</p>
            </div>
            <button className="text-button" onClick={() => onNavigate("findings")}>
              View all <ArrowUpRight size={13} />
            </button>
          </div>

          {recentFindings.length === 0 ? (
            <EmptyState
              title="No security findings detected"
              description="Register API targets and run automated assessments to identify security exposures."
              actionLabel="Go to Targets"
              onAction={() => onNavigate("targets")}
            />
          ) : (
            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Vulnerability Title</th>
                    <th>Rule ID</th>
                    <th>Severity</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {recentFindings.slice(0, 6).map((f) => (
                    <tr
                      key={f.id}
                      onClick={() => onSelectFinding(f.id)}
                      style={{ cursor: "pointer" }}
                    >
                      <td>
                        <div className="table-primary" title={f.title}>{f.title}</div>
                        <div className="table-secondary" title={f.description}>{f.description?.slice(0, 75)}...</div>
                      </td>
                      <td className="font-mono text-muted" title={f.rule_id}>{f.rule_id}</td>
                      <td>
                        <span className={severityClass(f.severity)}>{f.severity}</span>
                      </td>
                      <td>
                        <span className={statusClass(f.status)}>{f.status}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* SEVERITY DISTRIBUTION */}
        <section className="content-panel">
          <div className="panel-heading">
            <div>
              <h2>Severity Distribution</h2>
              <p>Detected vulnerabilities grouped by OWASP severity tier.</p>
            </div>
          </div>

          <div className="severity-list">
            {[
              { id: "critical", label: "Critical" },
              { id: "high", label: "High" },
              { id: "medium", label: "Medium" },
              { id: "low", label: "Low" },
              { id: "informational", label: "Informational" },
            ].map(({ id, label }) => {
              const count = summary?.severity_distribution?.[id] ?? 0;
              const total = Math.max(s.total_findings ?? 0, 1);
              const percentage = Math.min((count / total) * 100, 100);

              return (
                <div className="severity-row" key={id}>
                  <div className="severity-row-label">
                    <span className={severityClass(id)}>{label}</span>
                    <span style={{ fontFamily: "var(--font-mono)", fontWeight: 600 }}>{count}</span>
                  </div>
                  <div className="severity-bar">
                    <div
                      className={`severity-bar-fill fill-${id}`}
                      style={{ width: `${count > 0 ? Math.max(percentage, 4) : 0}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>

          {/* TARGET RISK PREVIEW */}
          {targets.length > 0 && (
            <div style={{ marginTop: "1.25rem", borderTop: "1px solid var(--border-subtle)", paddingTop: "1rem" }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.6rem" }}>
                <span className="eyebrow">API TARGET RISK RANKING</span>
                <button className="text-button" onClick={() => onNavigate("targets")}>
                  Manage Targets <ChevronRight size={12} />
                </button>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: "0.35rem" }}>
                {targets.slice(0, 3).map((target) => (
                  <div
                    key={target.id}
                    onClick={() => onSelectTarget(target.id)}
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      padding: "0.5rem 0.7rem",
                      background: "var(--bg-surface)",
                      borderRadius: "var(--radius-sm)",
                      border: "1px solid var(--border-subtle)",
                      cursor: "pointer",
                    }}
                  >
                    <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", minWidth: 0 }}>
                      <Globe size={13} color="var(--text-secondary)" style={{ flexShrink: 0 }} />
                      <div style={{ minWidth: 0 }}>
                        <strong style={{ fontSize: "0.8rem", display: "block", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={target.name}>
                          {target.name}
                        </strong>
                        <span style={{ fontSize: "0.68rem", color: "var(--text-muted)", fontFamily: "var(--font-mono)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", display: "block" }} title={target.base_url}>
                          {target.base_url}
                        </span>
                      </div>
                    </div>

                    <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", flexShrink: 0 }}>
                      <span className={`env-badge env-${target.environment}`}>{target.environment}</span>
                      <span className="font-mono" style={{ fontSize: "0.76rem", color: "var(--sev-healthy)", fontWeight: 600 }}>
                        {target.risk_score != null ? `${target.risk_score} / 100` : "—"}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      </div>

      {/* RECENT ASSESSMENTS */}
      <section className="content-panel" style={{ marginTop: "1rem" }}>
        <div className="panel-heading">
          <div>
            <h2>Recent Security Assessments</h2>
            <p>Automated vulnerability scans and compliance evaluation logs.</p>
          </div>
          <button className="text-button" onClick={() => onNavigate("assessments")}>
            View scan history <ArrowUpRight size={13} />
          </button>
        </div>

        {latestAssessments.length === 0 ? (
          <EmptyState
            title="No assessments performed yet"
            description="Initiate an automated scan against an authorized target to populate vulnerability results."
            actionLabel="View API Targets"
            onAction={() => onNavigate("targets")}
          />
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Assessment ID</th>
                  <th>Status</th>
                  <th>Endpoints Analyzed</th>
                  <th>Findings</th>
                  <th>Risk Score</th>
                  <th>Completed Date</th>
                </tr>
              </thead>
              <tbody>
                {latestAssessments.slice(0, 5).map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => onSelectAssessment(a.id)}
                    style={{ cursor: "pointer" }}
                  >
                    <td className="font-mono table-primary" title={a.id}>{a.id.slice(0, 13)}...</td>
                    <td>
                      <span className={statusClass(a.status)}>{a.status}</span>
                    </td>
                    <td className="font-mono">{a.total_endpoints ?? 0}</td>
                    <td className="font-mono">{a.total_findings ?? 0}</td>
                    <td style={{ color: "var(--sev-healthy)", fontWeight: 600, fontFamily: "var(--font-mono)" }}>
                      {a.risk_score ?? 0} / 100
                    </td>
                    <td className="date-cell">{formatDate(a.completed_at || a.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

// -------------------------------------------------------------
// FINDINGS LIST VIEW
// -------------------------------------------------------------
function FindingsView({
  findings,
  loading,
  onSelectFinding,
}: {
  findings: Finding[];
  loading: boolean;
  onSelectFinding: (findingId: string) => void;
}) {
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");

  const filtered = findings.filter((f) => {
    const q = search.toLowerCase();
    const matchSearch =
      f.title.toLowerCase().includes(q) ||
      (f.rule_id || "").toLowerCase().includes(q) ||
      (f.description || "").toLowerCase().includes(q);
    const matchSev = severityFilter === "all" || f.severity === severityFilter;
    const matchStatus = statusFilter === "all" || f.status === statusFilter;
    return matchSearch && matchSev && matchStatus;
  });

  const criticalCount = findings.filter((f) => f.severity === "critical").length;
  const highCount = findings.filter((f) => f.severity === "high").length;
  const mediumCount = findings.filter((f) => f.severity === "medium").length;
  const lowCount = findings.filter((f) => f.severity === "low").length;
  const resolvedCount = findings.filter((f) => f.status === "resolved").length;

  return (
    <div className="page-content">
      {/* SUMMARY STATS BAR */}
      <div className="targets-summary">
        <div className="targets-summary-card">
          <span className="eyebrow">TOTAL FINDINGS</span>
          <strong>{findings.length}</strong>
          <span>Detected exposures</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-critical)" }}>CRITICAL</span>
          <strong style={{ color: "var(--sev-critical)" }}>{criticalCount}</strong>
          <span>Immediate triage</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-high)" }}>HIGH</span>
          <strong style={{ color: "var(--sev-high)" }}>{highCount}</strong>
          <span>Elevated exposure</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-medium)" }}>MEDIUM</span>
          <strong style={{ color: "var(--sev-medium)" }}>{mediumCount}</strong>
          <span>Misconfigurations</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-low)" }}>LOW</span>
          <strong style={{ color: "var(--sev-low)" }}>{lowCount}</strong>
          <span>Low exposure items</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-healthy)" }}>RESOLVED</span>
          <strong style={{ color: "var(--sev-healthy)" }}>{resolvedCount}</strong>
          <span>Remediated issues</span>
        </div>
      </div>

      <div className="content-panel">
        <div className="panel-heading" style={{ marginBottom: "1rem" }}>
          <div>
            <h2>Vulnerability Findings Catalog</h2>
            <p>Triage and track API vulnerabilities across their entire lifecycle.</p>
          </div>
          <span className="panel-count font-mono">{filtered.length} FINDINGS</span>
        </div>

        {/* FILTER BAR */}
        <div className="filter-bar">
          <div className="filter-group" style={{ flex: 1, minWidth: 220 }}>
            <Search size={14} />
            <input
              type="text"
              placeholder="Search by title, rule ID, or description..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <div className="filter-group">
            <span style={{ fontSize: "0.7rem", color: "var(--text-muted)" }}>Severity:</span>
            <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="informational">Informational</option>
            </select>
          </div>

          <div className="filter-group">
            <span style={{ fontSize: "0.7rem", color: "var(--text-muted)" }}>Status:</span>
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="all">All Statuses</option>
              <option value="open">Open</option>
              <option value="confirmed">Confirmed</option>
              <option value="false_positive">False Positive</option>
              <option value="resolved">Resolved</option>
              <option value="accepted_risk">Accepted Risk</option>
              <option value="reopened">Reopened</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="page-loading">
            <LoaderCircle size={20} className="spin" />
            <span>Loading vulnerability findings...</span>
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            title="No matching findings"
            description="Adjust your search filters or execute an assessment scan to evaluate risks."
          />
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Vulnerability Finding</th>
                  <th>Rule ID</th>
                  <th>Severity</th>
                  <th>Risk Score</th>
                  <th>Status</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((f) => (
                  <tr
                    key={f.id}
                    onClick={() => onSelectFinding(f.id)}
                    style={{ cursor: "pointer" }}
                  >
                    <td>
                      <div className="table-primary" title={f.title}>{f.title}</div>
                      <div className="table-secondary" title={f.description}>{f.description?.slice(0, 95)}...</div>
                    </td>
                    <td className="font-mono text-muted" title={f.rule_id}>{f.rule_id}</td>
                    <td>
                      <span className={severityClass(f.severity)}>{f.severity}</span>
                    </td>
                    <td style={{ color: "var(--sev-healthy)", fontWeight: 600, fontFamily: "var(--font-mono)" }}>
                      {f.risk_score ?? "—"}
                    </td>
                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: "0.35rem" }}>
                        <span className={statusClass(f.status)}>{f.status}</span>
                        {(f.reopen_count ?? 0) > 0 && (
                          <span
                            className="font-mono"
                            style={{
                              fontSize: "0.65rem",
                              background: "rgba(249, 115, 22, 0.15)",
                              color: "var(--sev-high)",
                              padding: "0.1rem 0.35rem",
                              borderRadius: "var(--radius-xs)",
                            }}
                            title={`Reopened ${f.reopen_count} time(s)`}
                          >
                            x{f.reopen_count}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="date-cell">
                      {formatDate(f.last_seen_at || f.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// -------------------------------------------------------------
// INVENTORY VIEW & ENDPOINT EXPLORER VIEW
// -------------------------------------------------------------
function InventoryView({
  endpoints,
  targets,
  loading,
  isExplorer = false,
  selectedTargetId = "all",
  onTargetFilterChange,
  onSelectEndpoint,
  onNavigateToTargets,
}: {
  endpoints: Endpoint[];
  targets: TargetItem[];
  loading: boolean;
  isExplorer?: boolean;
  selectedTargetId?: string;
  onTargetFilterChange?: (targetId: string) => void;
  onSelectEndpoint: (endpoint: Endpoint) => void;
  onNavigateToTargets?: () => void;
}) {
  const [search, setSearch] = useState("");
  const [methodFilter, setMethodFilter] = useState("all");
  const [authFilter, setAuthFilter] = useState("all");
  const [activeEndpointId, setActiveEndpointId] = useState<string | null>(null);

  const targetNameById = new Map(targets.map((t) => [t.id, t.name]));

  const scopedEndpoints =
    selectedTargetId === "all"
      ? endpoints
      : endpoints.filter((ep) => ep.target_id === selectedTargetId);

  const filtered = scopedEndpoints.filter((ep) => {
    const q = search.trim().toLowerCase();
    const matchSearch =
      !q ||
      (ep.path || "").toLowerCase().includes(q) ||
      (ep.operation_id || "").toLowerCase().includes(q) ||
      (ep.summary || "").toLowerCase().includes(q) ||
      (ep.description || "").toLowerCase().includes(q) ||
      (Array.isArray(ep.tags) && ep.tags.some((t) => t.toLowerCase().includes(q)));
    const matchMethod = methodFilter === "all" || (ep.method || "").toUpperCase() === methodFilter;
    const matchAuth =
      authFilter === "all" ||
      (authFilter === "auth" && ep.auth_required === true) ||
      (authFilter === "public" && ep.auth_required === false) ||
      (authFilter === "unspecified" && ep.auth_required == null);
    return matchSearch && matchMethod && matchAuth;
  });

  const activeEndpoint =
    filtered.find((ep) => ep.id === activeEndpointId) || filtered[0] || null;

  const authCount = scopedEndpoints.filter((ep) => ep.auth_required === true).length;
  const publicCount = scopedEndpoints.filter((ep) => ep.auth_required === false).length;

  const activeParams = Array.isArray(activeEndpoint?.parameters) ? activeEndpoint.parameters : [];

  return (
    <div className="page-content">
      {/* SUMMARY STATS BAR */}
      <div className="targets-summary">
        <div className="targets-summary-card">
          <span className="eyebrow">CATALOGED ROUTES</span>
          <strong>{scopedEndpoints.length}</strong>
          <span>{selectedTargetId === "all" ? "Total discovered endpoints" : "Target endpoints"}</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-healthy)" }}>AUTH REQUIRED</span>
          <strong style={{ color: "var(--sev-healthy)" }}>{authCount}</strong>
          <span>Secured endpoints</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-high)" }}>PUBLIC ACCESS</span>
          <strong style={{ color: "var(--sev-high)" }}>{publicCount}</strong>
          <span>Unauthenticated routes</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow">FILTERED MATCHES</span>
          <strong>{filtered.length}</strong>
          <span>Matching query</span>
        </div>
      </div>

      <div className="content-panel">
        <div className="panel-heading" style={{ marginBottom: "1rem", flexWrap: "wrap" }}>
          <div>
            <h2>{isExplorer ? "Endpoint Route Explorer & Schema Inspector" : "API Route Catalog"}</h2>
            <p>Discovered endpoint operations, schema specifications, and authentication enforcement.</p>
          </div>

          {/* METHOD QUICK FILTER PILLS */}
          <div style={{ display: "flex", gap: "0.3rem", flexWrap: "wrap" }}>
            {["all", "GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMethodFilter(m)}
                className={`secondary-button ${methodFilter === m ? "active" : ""}`}
                style={{
                  padding: "0.2rem 0.55rem",
                  fontSize: "0.7rem",
                  fontFamily: "var(--font-mono)",
                }}
              >
                {m.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        {/* SEARCH & FILTER BAR */}
        <div className="filter-bar">
          <div className="filter-group" style={{ flex: 1, minWidth: 220 }}>
            <Search size={14} />
            <input
              type="text"
              placeholder="Search endpoint by path, operation ID, summary, or tag..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          {targets.length > 0 && onTargetFilterChange && (
            <div className="filter-group">
              <span style={{ fontSize: "0.7rem", color: "var(--text-muted)" }}>Target:</span>
              <select
                value={selectedTargetId}
                onChange={(e) => onTargetFilterChange(e.target.value)}
                aria-label="Filter by API target"
              >
                <option value="all">All Targets</option>
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="filter-group">
            <span style={{ fontSize: "0.7rem", color: "var(--text-muted)" }}>Authentication:</span>
            <select value={authFilter} onChange={(e) => setAuthFilter(e.target.value)}>
              <option value="all">All Endpoints</option>
              <option value="auth">Authenticated Only</option>
              <option value="public">Public (No Auth)</option>
              <option value="unspecified">Unspecified</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="page-loading">
            <LoaderCircle size={20} className="spin" />
            <span>Retrieving endpoint catalog...</span>
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            title={endpoints.length === 0 ? "No discovered endpoints yet" : "No endpoints matching filters"}
            description={
              endpoints.length === 0
                ? "Register an API target and run OpenAPI Discovery to populate the endpoint inventory."
                : "Adjust your target, method, authentication, or search filters."
            }
            actionLabel={endpoints.length === 0 ? "Go to Targets" : undefined}
            onAction={endpoints.length === 0 ? onNavigateToTargets : undefined}
          />
        ) : isExplorer ? (
          <div className="explorer-split">
            <div className="explorer-list">
              {filtered.map((ep) => {
                const isSelected = activeEndpoint?.id === ep.id;
                const paramCount = Array.isArray(ep.parameters) ? ep.parameters.length : 0;
                const targetName = ep.target_id ? targetNameById.get(ep.target_id) : undefined;
                return (
                  <button
                    key={ep.id}
                    type="button"
                    className={`explorer-route-item ${isSelected ? "active" : ""}`}
                    onClick={() => setActiveEndpointId(ep.id)}
                  >
                    <div className="explorer-route-top">
                      <span className={`method-badge method-${(ep.method || "GET").toLowerCase()}`}>
                        {ep.method}
                      </span>
                      <span className="font-mono explorer-route-path" title={ep.path}>
                        {ep.path}
                      </span>
                    </div>
                    <div className="explorer-route-meta">
                      <span>{targetName || ep.summary || ep.operation_id || "API Route"}</span>
                      <span>
                        {ep.auth_required === true ? (
                          <Lock size={11} color="var(--sev-healthy)" />
                        ) : ep.auth_required === false ? (
                          <Unlock size={11} color="var(--sev-critical)" />
                        ) : null}
                        {paramCount}p
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            {activeEndpoint && (
              <div className="explorer-inspector">
                <div className="explorer-inspector-header">
                  <div className="endpoint-modal-title">
                    <span className={`method-badge method-${(activeEndpoint.method || "GET").toLowerCase()}`}>
                      {activeEndpoint.method}
                    </span>
                    <span className="font-mono endpoint-modal-path">{activeEndpoint.path}</span>
                  </div>
                  <button
                    type="button"
                    className="secondary-button"
                    style={{ padding: "4px 10px", fontSize: "0.74rem" }}
                    onClick={() => onSelectEndpoint(activeEndpoint)}
                  >
                    Expand Modal
                  </button>
                </div>

                <div className="endpoint-meta-bar">
                  <div className="meta-pill">
                    {activeEndpoint.auth_required === true ? (
                      <>
                        <Lock size={12} color="var(--sev-healthy)" /> <span>Authentication Required</span>
                      </>
                    ) : activeEndpoint.auth_required === false ? (
                      <>
                        <Unlock size={12} color="var(--sev-critical)" />{" "}
                        <span style={{ color: "var(--sev-critical)" }}>Public (No Auth)</span>
                      </>
                    ) : (
                      <span>Auth: Unspecified</span>
                    )}
                  </div>
                  {activeEndpoint.target_id && targetNameById.get(activeEndpoint.target_id) && (
                    <div className="meta-pill">
                      <Globe size={12} /> {targetNameById.get(activeEndpoint.target_id)}
                    </div>
                  )}
                  {activeEndpoint.operation_id && (
                    <div className="meta-pill font-mono">op: {activeEndpoint.operation_id}</div>
                  )}
                  <div className="meta-pill">
                    <Clock size={12} /> Last Seen: {formatDate(activeEndpoint.last_seen_at)}
                  </div>
                </div>

                {activeEndpoint.summary && (
                  <div className="endpoint-section">
                    <h4>Summary</h4>
                    <p>{activeEndpoint.summary}</p>
                  </div>
                )}

                {activeEndpoint.description && (
                  <div className="endpoint-section">
                    <h4>Description</h4>
                    <p>{activeEndpoint.description}</p>
                  </div>
                )}

                {Array.isArray(activeEndpoint.tags) && activeEndpoint.tags.length > 0 && (
                  <div className="endpoint-section">
                    <h4>Route Tags</h4>
                    <div className="tags-row">
                      {activeEndpoint.tags.map((tag, idx) => (
                        <span className="tag-pill" key={idx}>
                          <Tag size={10} /> {tag}
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                <div className="endpoint-section">
                  <h4>Request Parameters ({activeParams.length})</h4>
                  {activeParams.length === 0 ? (
                    <p style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>
                      No explicit parameters declared in OpenAPI specification.
                    </p>
                  ) : (
                    <div className="table-wrapper mini-table">
                      <table>
                        <thead>
                          <tr>
                            <th>Parameter Name</th>
                            <th>Location</th>
                            <th>Type</th>
                            <th>Required</th>
                            <th>Description</th>
                          </tr>
                        </thead>
                        <tbody>
                          {activeParams.map((param: any, idx: number) => (
                            <tr key={idx}>
                              <td className="font-mono table-primary">{param.name}</td>
                              <td>
                                <span className="location-badge">{param.in}</span>
                              </td>
                              <td className="font-mono text-muted">
                                {param.schema?.type || param.type || "string"}
                              </td>
                              <td>
                                {param.required ? (
                                  <span style={{ color: "var(--sev-critical)", fontWeight: 600 }}>Yes</span>
                                ) : (
                                  <span style={{ color: "var(--text-muted)" }}>No</span>
                                )}
                              </td>
                              <td style={{ color: "var(--text-muted)", fontSize: "0.78rem" }}>
                                {param.description || "—"}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {activeEndpoint.request_schema && (
                  <div className="endpoint-section">
                    <h4>
                      <FileCode size={13} /> Request Body JSON Schema
                    </h4>
                    <pre className="schema-viewer">
                      {JSON.stringify(activeEndpoint.request_schema, null, 2)}
                    </pre>
                  </div>
                )}

                {activeEndpoint.response_schema && (
                  <div className="endpoint-section">
                    <h4>
                      <FileCode size={13} /> Response Body JSON Schema
                    </h4>
                    <pre className="schema-viewer">
                      {JSON.stringify(activeEndpoint.response_schema, null, 2)}
                    </pre>
                  </div>
                )}
              </div>
            )}
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Method &amp; Path</th>
                  <th>Target</th>
                  <th>Summary / Operation</th>
                  <th>Authentication</th>
                  <th>Parameters</th>
                  <th>Source</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((ep) => {
                  const paramCount = Array.isArray(ep.parameters) ? ep.parameters.length : 0;
                  const sources =
                    Array.isArray(ep.discovery_sources) && ep.discovery_sources.length > 0
                      ? ep.discovery_sources.join(", ")
                      : "openapi";
                  const targetName = ep.target_id ? targetNameById.get(ep.target_id) : undefined;
                  return (
                    <tr
                      key={ep.id}
                      onClick={() => onSelectEndpoint(ep)}
                      style={{ cursor: "pointer" }}
                    >
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                          <span className={`method-badge method-${(ep.method || "GET").toLowerCase()}`}>
                            {ep.method}
                          </span>
                          <span className="font-mono table-primary" title={ep.path}>{ep.path}</span>
                        </div>
                      </td>
                      <td>
                        <span className="table-secondary" style={{ display: "block", marginTop: 0 }} title={targetName || ""}>
                          {targetName || "—"}
                        </span>
                      </td>
                      <td>
                        <div className="table-primary" title={ep.summary || ep.operation_id || ""}>
                          {ep.summary || ep.operation_id || "—"}
                        </div>
                      </td>
                      <td>
                        {ep.auth_required === true ? (
                          <span className="auth-pill auth-secured">
                            <Lock size={11} /> Required
                          </span>
                        ) : ep.auth_required === false ? (
                          <span className="auth-pill auth-public">
                            <Unlock size={11} /> Public
                          </span>
                        ) : (
                          <span className="auth-pill auth-unspecified">Unknown</span>
                        )}
                      </td>
                      <td className="font-mono" style={{ fontSize: "0.74rem" }}>
                        {paramCount} param(s)
                      </td>
                      <td>
                        <span className="source-tag">{sources}</span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="text-button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectEndpoint(ep);
                          }}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// -------------------------------------------------------------
// ASSESSMENTS LIST VIEW
// -------------------------------------------------------------
function AssessmentsView({
  assessments,
  loading,
  onSelectAssessment,
  onCompare,
}: {
  assessments: Assessment[];
  loading: boolean;
  onSelectAssessment: (assessmentId: string) => void;
  onCompare: (assessmentId?: string) => void;
}) {
  const completedScans = assessments.filter((a) => a.status === "completed").length;
  const avgRisk = assessments.length > 0
    ? Math.round(assessments.reduce((acc, curr) => acc + (curr.risk_score || 0), 0) / assessments.length)
    : 0;

  return (
    <div className="page-content">
      {/* SUMMARY STATS BAR */}
      <div className="targets-summary">
        <div className="targets-summary-card">
          <span className="eyebrow">TOTAL ASSESSMENTS</span>
          <strong>{assessments.length}</strong>
          <span>Recorded scan executions</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-healthy)" }}>COMPLETED SCANS</span>
          <strong style={{ color: "var(--sev-healthy)" }}>{completedScans}</strong>
          <span>Evaluated successfully</span>
        </div>
        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "#ffffff" }}>AVERAGE RISK</span>
          <strong style={{ color: "#ffffff" }}>{avgRisk} / 100</strong>
          <span>Mean posture rating</span>
        </div>
      </div>

      <div className="content-panel">
        <div className="panel-heading" style={{ marginBottom: "1rem" }}>
          <div>
            <h2>Security Assessment History</h2>
            <p>Scan executions, risk evaluation results, and vulnerability audit logs.</p>
          </div>
          <button className="secondary-button" onClick={() => onCompare()}>
            <GitCompare size={14} /> Compare Assessments
          </button>
        </div>

        {loading ? (
          <div className="page-loading">
            <LoaderCircle size={20} className="spin" />
            <span>Retrieving assessment history...</span>
          </div>
        ) : assessments.length === 0 ? (
          <EmptyState
            title="No assessments performed yet"
            description="Select an API target from Asset Management and initiate a security audit."
          />
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Assessment ID</th>
                  <th>Status</th>
                  <th>Endpoints</th>
                  <th>Findings</th>
                  <th>Risk Score</th>
                  <th>Risk Tier</th>
                  <th>Completed At</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {assessments.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => onSelectAssessment(a.id)}
                    style={{ cursor: "pointer" }}
                  >
                    <td className="font-mono table-primary" title={a.id}>{a.id.slice(0, 13)}...</td>
                    <td>
                      <span className={statusClass(a.status)}>{a.status}</span>
                    </td>
                    <td className="font-mono">{a.total_endpoints ?? 0}</td>
                    <td className="font-mono">{a.total_findings ?? 0}</td>
                    <td style={{ color: "var(--sev-healthy)", fontWeight: 600, fontFamily: "var(--font-mono)" }}>
                      {a.risk_score ?? 0} / 100
                    </td>
                    <td>
                      <span className={`severity severity-${(a.risk_level || "healthy").toLowerCase()}`}>
                        {a.risk_level || "healthy"}
                      </span>
                    </td>
                    <td className="date-cell">{formatDate(a.completed_at || a.created_at)}</td>
                    <td>
                      <div style={{ display: "flex", gap: "0.4rem" }}>
                        <button
                          className="text-button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectAssessment(a.id);
                          }}
                        >
                          Details
                        </button>
                        <button
                          className="text-button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onCompare(a.id);
                          }}
                        >
                          Compare
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// -------------------------------------------------------------
// ENTERPRISE SPLIT LOGIN SCREEN
// -------------------------------------------------------------
function LoginScreen({ onLogin }: { onLogin: (user: User) => void }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError("");

    try {
      const { data, error: loginError } = await supabase.auth.signInWithPassword({
        email: email.trim(),
        password,
      });

      if (loginError) throw loginError;
      if (data.user) {
        onLogin({ email: data.user.email });
      }
    } catch (err: any) {
      setError(err instanceof Error ? err.message : "Unable to sign in. Please check your credentials.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="auth-split-wrapper">
      {/* LEFT VISUAL BRAND PANEL */}
      <div className="auth-visual-panel">
        <div>
          <div className="auth-brand-lockup">
            <div className="auth-brand-symbol">
              <Shield size={20} />
            </div>
            <div>
              <h1>BRIDG SECURITY</h1>
              <span>ENTERPRISE API POSTURE PLATFORM</span>
            </div>
          </div>

          <div className="auth-hero-copy">
            <h2>Continuous API Discovery, Attack Surface Defense &amp; Risk Posture</h2>
            <p>
              Automated OpenAPI discovery, deterministic OWASP API Top 10 vulnerability detection, mathematical risk scoring, and unified remediation workflows.
            </p>

            <div className="auth-feature-list">
              <div className="auth-feature-item">
                <CheckCircle2 size={15} />
                <span>Continuous OpenAPI 3.0 &amp; Swagger Route Discovery</span>
              </div>
              <div className="auth-feature-item">
                <CheckCircle2 size={15} />
                <span>Deterministic OWASP API Security Risk Scoring Model</span>
              </div>
              <div className="auth-feature-item">
                <CheckCircle2 size={15} />
                <span>Vulnerability Lifecycle, Audit Trail &amp; Reopen Tracking</span>
              </div>
              <div className="auth-feature-item">
                <CheckCircle2 size={15} />
                <span>Zero-Trust Multi-Tenancy with PostgreSQL Row Level Security</span>
              </div>
            </div>
          </div>
        </div>

        <div className="system-indicator" style={{ alignSelf: "flex-start" }}>
          <span className="connection-dot" />
          <span>OWASP API Security Engine · Operational</span>
        </div>
      </div>

      {/* RIGHT AUTH FORM PANEL */}
      <div className="auth-form-panel">
        <div className="auth-form-container">
          <div className="auth-form-header">
            <span className="eyebrow" style={{ color: "#ffffff" }}>
              AUTHENTICATED ACCESS
            </span>
            <h3>Sign in to Bridg Platform</h3>
            <p>Enter your enterprise credentials to access your security workspace.</p>
          </div>

          <form onSubmit={handleLogin} className="login-form">
            <div className="form-group">
              <label htmlFor="login-email">Work Email</label>
              <input
                id="login-email"
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="analyst@enterprise.com"
                required
                autoComplete="email"
              />
            </div>

            <div className="form-group">
              <label htmlFor="login-password">Password</label>
              <div className="password-input-wrap">
                <input
                  id="login-password"
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  required
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  className="password-toggle-button"
                  onClick={() => setShowPassword(!showPassword)}
                  aria-label={showPassword ? "Hide password" : "Show password"}
                >
                  {showPassword ? <EyeOff size={14} /> : <Eye size={14} />}
                </button>
              </div>
            </div>

            {error && (
              <div className="alert-banner alert-danger">
                <AlertCircle size={14} />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              className="primary-button"
              style={{ width: "100%", padding: "8px" }}
              disabled={loading}
            >
              {loading ? (
                <>
                  <LoaderCircle size={14} className="spin" />
                  <span>Authenticating...</span>
                </>
              ) : (
                <>
                  <span>Sign In</span>
                  <ArrowUpRight size={14} />
                </>
              )}
            </button>
          </form>

          <div style={{ marginTop: "20px", borderTop: "1px solid var(--border-subtle)", paddingTop: "10px" }}>
            <span style={{ fontSize: "0.68rem", color: "var(--text-muted)", display: "block" }}>
              Protected by Bridg Zero-Trust Engine. Audited session with Row Level Security.
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

// -------------------------------------------------------------
// MAIN APPLICATION ROOT COMPONENT
// -------------------------------------------------------------
export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [view, setView] = useState<View>("overview");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    try {
      return localStorage.getItem("bridg_sidebar_collapsed") === "true";
    } catch {
      return false;
    }
  });
  const [currentOrgId, setCurrentOrgId] = useState<string>(getActiveOrganizationId());
  const [currentOrgName, setCurrentOrgName] = useState<string>(getActiveOrganizationName());

  // Entities & selections
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [assessments, setAssessments] = useState<Assessment[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [targets, setTargets] = useState<TargetItem[]>([]);

  // Selected item states for detail views & modals
  const [selectedTarget, setSelectedTarget] = useState<any | null>(null);
  const [selectedInventoryTargetId, setSelectedInventoryTargetId] = useState<string>("all");
  const [targetsRefreshNonce, setTargetsRefreshNonce] = useState<number>(0);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string | null>(null);
  const [compareAssessmentId, setCompareAssessmentId] = useState<string | undefined>(undefined);
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);
  const [selectedFindingData, setSelectedFindingData] = useState<any | null>(null);
  const [selectedEndpoint, setSelectedEndpoint] = useState<Endpoint | null>(null);
  const [showUserProfile, setShowUserProfile] = useState(false);

  // Loading & refresh indicators
  const [refreshing, setRefreshing] = useState(false);
  const [dashboardLoading, setDashboardLoading] = useState(false);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [assessmentsLoading, setAssessmentsLoading] = useState(false);
  const [inventoryLoading, setInventoryLoading] = useState(false);
  const [pageError, setPageError] = useState("");

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("bridg_sidebar_collapsed", String(next));
      } catch {}
      return next;
    });
  };

  const loadDashboard = useCallback(async () => {
    const activeOrg = getActiveOrganizationId();
    if (!activeOrg) {
      setSummary(null);
      return;
    }
    setDashboardLoading(true);
    try {
      const response = await apiRequest<DashboardSummary>(
        `/dashboard/summary?organization_id=${encodeURIComponent(activeOrg)}`
      );
      setSummary(response);
    } catch (error: any) {
      setPageError(error.message || "Failed to load dashboard metrics.");
    } finally {
      setDashboardLoading(false);
    }
  }, []);

  const loadTargets = useCallback(async () => {
    const activeOrg = getActiveOrganizationId();
    if (!activeOrg) {
      setTargets([]);
      return;
    }
    try {
      const response = await apiRequest<{ targets: TargetItem[] }>(
        `/targets/?organization_id=${encodeURIComponent(activeOrg)}`
      );
      setTargets(response.targets || []);
    } catch (error: any) {
      setPageError(error.message || "Failed to load targets.");
    }
  }, []);

  const loadFindings = useCallback(async () => {
    const activeOrg = getActiveOrganizationId();
    if (!activeOrg) {
      setFindings([]);
      return;
    }
    setFindingsLoading(true);
    try {
      const response = await apiRequest<{ findings: Finding[] }>(
        `/findings/?organization_id=${encodeURIComponent(activeOrg)}&limit=200`
      );
      setFindings(response.findings || []);
    } catch (error: any) {
      setPageError(error.message || "Failed to load findings.");
    } finally {
      setFindingsLoading(false);
    }
  }, []);

  const loadAssessments = useCallback(async () => {
    const activeOrg = getActiveOrganizationId();
    if (!activeOrg) {
      setAssessments([]);
      return;
    }
    setAssessmentsLoading(true);
    try {
      const response = await apiRequest<{ assessments: Assessment[] }>(
        `/assessments/?organization_id=${encodeURIComponent(activeOrg)}&limit=100`
      );
      setAssessments(response.assessments || []);
    } catch (error: any) {
      setPageError(error.message || "Failed to load assessments.");
    } finally {
      setAssessmentsLoading(false);
    }
  }, []);

  const loadInventory = useCallback(async () => {
    const activeOrg = getActiveOrganizationId();
    if (!activeOrg) {
      setEndpoints([]);
      return;
    }
    setInventoryLoading(true);
    try {
      const pageSize = 200;
      const allEndpoints: Endpoint[] = [];
      let offset = 0;

      while (true) {
        const response = await apiRequest<{ endpoints: Endpoint[] }>(
          `/endpoints/?organization_id=${encodeURIComponent(activeOrg)}&limit=${pageSize}&offset=${offset}`
        );
        const batch = response.endpoints || [];
        allEndpoints.push(...batch);
        if (batch.length < pageSize) {
          break;
        }
        offset += batch.length;
      }

      setEndpoints(allEndpoints);
    } catch (error: any) {
      setPageError(error.message || "Failed to load inventory.");
    } finally {
      setInventoryLoading(false);
    }
  }, []);

  const loadOrganizationDetails = useCallback(async (orgId: string) => {
    if (orgId) {
      try {
        const res = await apiRequest<{ success: boolean; organization: { id: string; name: string } }>(
          `/organizations/${encodeURIComponent(orgId)}`
        );
        if (res?.organization?.name) {
          setCurrentOrgName(res.organization.name);
          try {
            localStorage.setItem("bridg_active_org_name", res.organization.name);
          } catch {}
          return;
        }
      } catch {}
    }

    try {
      const res = await apiRequest<{ success: boolean; organizations: Array<{ id: string; name: string }> }>(
        `/organizations/`
      );
      const match = (orgId && res.organizations?.find((o) => o.id === orgId)) || res.organizations?.[0];
      if (match?.id) {
        if (match.id !== orgId) {
          setActiveOrganizationId(match.id, match.name);
        } else if (match.name) {
          setCurrentOrgName(match.name);
          try {
            localStorage.setItem("bridg_active_org_name", match.name);
          } catch {}
        }
      }
    } catch {}
  }, []);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    setPageError("");
    const activeOrg = getActiveOrganizationId();
    await Promise.all([
      loadDashboard(),
      loadTargets(),
      loadFindings(),
      loadAssessments(),
      loadInventory(),
      loadOrganizationDetails(activeOrg),
    ]);
    setRefreshing(false);
  }, [loadDashboard, loadTargets, loadFindings, loadAssessments, loadInventory, loadOrganizationDetails]);

  const refreshCurrentView = useCallback(async () => {
    setRefreshing(true);
    setPageError("");
    const activeOrg = getActiveOrganizationId();
    void loadOrganizationDetails(activeOrg);
    if (view === "overview") await Promise.all([loadDashboard(), loadTargets()]);
    if (view === "targets") await loadTargets();
    if (view === "findings") await loadFindings();
    if (view === "inventory" || view === "endpoint_explorer") {
      await Promise.all([loadInventory(), loadTargets()]);
    }
    if (view === "assessments") await loadAssessments();
    if (view === "risk_analytics") await loadDashboard();
    setRefreshing(false);
  }, [view, loadDashboard, loadTargets, loadFindings, loadInventory, loadAssessments, loadOrganizationDetails]);

  // Auth session check
  useEffect(() => {
    let mounted = true;
    async function checkSession() {
      try {
        const {
          data: { session },
        } = await supabase.auth.getSession();
        if (mounted) {
          setUser(session?.user ? { email: session.user.email } : null);
        }
      } catch (error) {
        console.error("Session check failed:", error);
      } finally {
        if (mounted) setAuthLoading(false);
      }
    }
    void checkSession();

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) => {
      setUser(session?.user ? { email: session.user.email } : null);
    });

    return () => {
      mounted = false;
      subscription.unsubscribe();
    };
  }, []);

  useEffect(() => {
    if (user) {
      void refreshCurrentView();
      void loadOrganizationDetails(currentOrgId);
    }
  }, [user, refreshCurrentView, loadOrganizationDetails, currentOrgId]);

  useEffect(() => {
    const handleOrgChange = (e: any) => {
      const nextId = getActiveOrganizationId();
      setCurrentOrgId(nextId);
      setSelectedTarget(null);
      setSelectedInventoryTargetId("all");
      const nextName = e?.detail?.name || getActiveOrganizationName();
      if (nextName) {
        setCurrentOrgName(nextName);
      } else {
        void loadOrganizationDetails(nextId);
      }
      void refreshAll();
    };
    window.addEventListener("bridg_org_changed", handleOrgChange);
    return () => window.removeEventListener("bridg_org_changed", handleOrgChange);
  }, [refreshAll, loadOrganizationDetails]);

  // Handle finding click
  async function openFindingDetails(findingId: string) {
    setSelectedFindingId(findingId);
    try {
      const activeOrg = getActiveOrganizationId();
      const res = await apiRequest<any>(
        `/findings/${findingId}?organization_id=${encodeURIComponent(activeOrg)}`
      );
      setSelectedFindingData(res.finding);
    } catch {
      const localFinding = findings.find((f) => f.id === findingId);
      setSelectedFindingData(localFinding || null);
    }
  }

  // Handle target click
  async function openTargetDetails(targetId: string) {
    try {
      const res = await apiRequest<any>(`/targets/${targetId}`);
      setSelectedTarget(res.target);
      setView("target_details");
    } catch (err: any) {
      setPageError(err.message || "Failed to load target details.");
    }
  }

  async function refreshSelectedTarget(targetId: string) {
    await refreshAll();
    try {
      const res = await apiRequest<any>(`/targets/${targetId}`);
      setSelectedTarget(res.target);
    } catch {
      // Target may have been deleted; keep existing navigation behavior
    }
  }

  // Handle assessment click
  function openAssessmentDetails(assessmentId: string) {
    setSelectedAssessmentId(assessmentId);
    setView("assessment_details");
  }

  // Handle compare click
  function openComparison(assessmentId?: string) {
    setCompareAssessmentId(assessmentId);
    setView("assessment_compare");
  }

  async function handleLogout() {
    await supabase.auth.signOut();
    setUser(null);
    setSummary(null);
    setFindings([]);
    setAssessments([]);
    setEndpoints([]);
    setTargets([]);
    setShowUserProfile(false);
  }

  function navigate(nextView: View) {
    setView(nextView);
    setMobileMenuOpen(false);
    setPageError("");
  }

  if (authLoading) {
    return (
      <div className="auth-loading">
        <div className="loading-mark">
          <Shield size={22} />
        </div>
        <span>Initializing Bridg Security Platform...</span>
      </div>
    );
  }

  if (!user) {
    return <LoginScreen onLogin={setUser} />;
  }

  const currentPage = navigation.find((item) => item.id === view);
  const currentGroup = currentPage?.group || "Workspace";

  const navigationGroups: NavGroup[] = [
    "Workspace",
    "Security",
    "Operations",
    "Administration",
  ];

  return (
    <div className="app-shell">
      {mobileMenuOpen && (
        <button
          className="mobile-overlay"
          aria-label="Close navigation"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* FIXED / COLLAPSIBLE SIDEBAR */}
      <aside className={`sidebar ${sidebarCollapsed ? "collapsed" : ""} ${mobileMenuOpen ? "sidebar-open" : ""}`}>
        <div className="sidebar-header">
          {sidebarCollapsed ? (
            <button
              className="sidebar-collapsed-header-btn"
              onClick={toggleSidebar}
              title="Expand sidebar"
              aria-label="Expand sidebar"
            >
              <div className="brand-mark">
                <Shield size={14} />
              </div>
              <div className="brand-mark-hover">
                <PanelLeftOpen size={14} />
              </div>
            </button>
          ) : (
            <>
              <div className="brand" onClick={() => navigate("overview")} style={{ cursor: "pointer" }}>
                <div className="brand-mark">
                  <Shield size={14} />
                </div>
                <div className="brand-copy">
                  <strong>BRIDG</strong>
                  <span>SECURITY</span>
                </div>
              </div>

              <div style={{ display: "flex", alignItems: "center" }}>
                <button
                  className="sidebar-toggle-btn"
                  onClick={toggleSidebar}
                  title="Collapse sidebar"
                  aria-label="Collapse sidebar"
                >
                  <PanelLeftClose size={14} />
                </button>

                <button
                  className="mobile-close"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close navigation menu"
                >
                  <X size={15} />
                </button>
              </div>
            </>
          )}
        </div>

        {/* TENANT PILL WIDGET */}
        <div
          className="workspace-badge"
          onClick={() => navigate("organization")}
          title={`Active Organization: ${currentOrgName || currentOrgId || "Workspace"} · Click to switch`}
        >
          <Building2 size={13} color="var(--text-secondary)" style={{ flexShrink: 0 }} />
          <span>{currentOrgName || (currentOrgId ? `${currentOrgId.slice(0, 8)}...` : "Workspace")}</span>
        </div>

        {/* PHASE 3.1: GROUPED NAVIGATION */}
        <div className="nav-groups-container">
          {navigationGroups.map((group) => {
            const items = navigation.filter((item) => item.group === group);
            if (items.length === 0) return null;

            return (
              <div className="nav-group" key={group}>
                <div className="nav-group-label">{group}</div>
                {items.map((item) => {
                  const Icon = item.icon;
                  const isActive = view === item.id;
                  return (
                    <button
                      key={item.id}
                      className={`nav-item ${isActive ? "nav-item-active active" : ""}`}
                      onClick={() => navigate(item.id)}
                      title={sidebarCollapsed ? item.label : undefined}
                    >
                      <Icon size={14} />
                      <span>{item.label}</span>
                    </button>
                  );
                })}
              </div>
            );
          })}
        </div>

        {/* SIDEBAR FOOTER */}
        <div className="sidebar-bottom">
          <div className="connection-status">
            <span className="connection-dot" />
            <span>RLS Multi-Tenancy</span>
          </div>

          <div
            className="sidebar-user"
            onClick={() => setShowUserProfile(true)}
            style={{ cursor: "pointer" }}
            title="Manage profile"
          >
            <div className="user-avatar">
              {(user.email?.[0] || "U").toUpperCase()}
            </div>
            <div className="user-info">
              <strong>{user.email || "Security Analyst"}</strong>
              <span>Organization Member</span>
            </div>
            <button
              className="logout-button"
              onClick={(e) => {
                e.stopPropagation();
                void handleLogout();
              }}
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut size={13} />
            </button>
          </div>
        </div>
      </aside>

      {/* MAIN APPLICATION VIEW */}
      <main className={`main-area ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
        {/* PHASE 3.2: TOPBAR */}
        <header className="topbar">
          <div className="topbar-left">
            {sidebarCollapsed && (
              <button
                className="sidebar-toggle-btn topbar-toggle-btn"
                onClick={toggleSidebar}
                title="Expand sidebar"
                aria-label="Expand sidebar"
              >
                <PanelLeftOpen size={14} />
              </button>
            )}
            <button
              className="mobile-menu-button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
            >
              <Menu size={16} />
            </button>

            <div className="breadcrumbs">
              BRIDG <span>/</span> {currentGroup} <span>/</span> <strong>{currentPage?.label || "Workspace"}</strong>
            </div>
          </div>

          <div className="topbar-right">
            {/* ACTIVE ORG BADGE */}
            <button
              className="secondary-button"
              style={{ padding: "3px 8px", fontSize: "0.72rem", gap: "5px" }}
              onClick={() => navigate("organization")}
              title={`Switch organization · Active: ${currentOrgName || currentOrgId || "Organization"}`}
            >
              <Building2 size={11} color="var(--text-secondary)" />
              <span>{currentOrgName || (currentOrgId ? currentOrgId.slice(0, 8) : "Organization")}</span>
            </button>

            {/* SYSTEM STATUS INDICATOR */}
            <div className="system-indicator">
              <span className="connection-dot" />
              <span>OWASP Engine · Online</span>
            </div>

            {/* QUICK REFRESH BUTTON */}
            <button
              className="refresh-button"
              onClick={() => {
                if (view === "targets") {
                  setTargetsRefreshNonce((n) => n + 1);
                }
                void refreshCurrentView();
              }}
              disabled={refreshing}
              title="Refresh live data"
            >
              <RefreshCw size={12} className={refreshing ? "spin" : ""} />
              <span>Refresh</span>
            </button>

            {/* USER PROFILE PILL */}
            <button
              className="icon-button"
              style={{
                borderRadius: "var(--radius-pill)",
                width: "26px",
                height: "26px",
                background: "var(--bg-surface)",
                border: "1px solid var(--border-subtle)",
              }}
              onClick={() => setShowUserProfile(true)}
              title="User profile"
            >
              <strong style={{ fontSize: "0.72rem", color: "#ffffff" }}>
                {(user.email?.[0] || "U").toUpperCase()}
              </strong>
            </button>
          </div>
        </header>

        {/* PHASE 3.3: CONTENT HEADER */}
        <div className="content-header">
          <div className="content-header-copy">
            <h1 className="page-title">{currentPage?.label || "Security Workspace"}</h1>
            <p className="page-description">
              {pageDescriptions[view] || "API Security Posture & Threat Management Platform"}
            </p>
          </div>
        </div>

        {/* GLOBAL ERROR BANNER */}
        {pageError && (
          <div style={{ padding: "0 24px", marginTop: "10px" }}>
            <div className="alert-banner alert-danger">
              <AlertTriangle size={14} />
              <span>{pageError}</span>
              <button onClick={() => setPageError("")} aria-label="Dismiss error" style={{ marginLeft: "auto" }}>
                <X size={14} />
              </button>
            </div>
          </div>
        )}

        {/* VIEW ROUTING */}
        {view === "overview" && (
          <Overview
            summary={summary}
            targets={targets}
            loading={dashboardLoading}
            onNavigate={navigate}
            onSelectFinding={openFindingDetails}
            onSelectAssessment={openAssessmentDetails}
            onSelectTarget={openTargetDetails}
          />
        )}

        {view === "targets" && (
          <Targets
            key={`${currentOrgId}-${targetsRefreshNonce}`}
            onAssessmentComplete={refreshAll}
            onSelectTarget={openTargetDetails}
          />
        )}

        {view === "target_details" && (
          selectedTarget ? (
            <TargetDetails
              key={selectedTarget.id}
              target={selectedTarget}
              onBack={() => setView("targets")}
              onTargetUpdated={() => refreshSelectedTarget(selectedTarget.id)}
              onNavigateToInventory={(targetId) => {
                setSelectedInventoryTargetId(targetId || "all");
                setView("inventory");
              }}
              onNavigateToAssessments={() => setView("assessments")}
              onNavigateToFindings={() => setView("findings")}
            />
          ) : (
            <div className="page-content">
              <div className="alert-banner alert-warning">No target selected.</div>
              <button className="secondary-button" onClick={() => setView("targets")} style={{ marginTop: "1rem" }}>
                Back to Targets
              </button>
            </div>
          )
        )}

        {view === "inventory" && (
          <InventoryView
            endpoints={endpoints}
            targets={targets}
            loading={inventoryLoading}
            selectedTargetId={selectedInventoryTargetId}
            onTargetFilterChange={setSelectedInventoryTargetId}
            onSelectEndpoint={(ep) => setSelectedEndpoint(ep)}
            onNavigateToTargets={() => navigate("targets")}
          />
        )}

        {view === "endpoint_explorer" && (
          <InventoryView
            endpoints={endpoints}
            targets={targets}
            loading={inventoryLoading}
            isExplorer={true}
            selectedTargetId={selectedInventoryTargetId}
            onTargetFilterChange={setSelectedInventoryTargetId}
            onSelectEndpoint={(ep) => setSelectedEndpoint(ep)}
            onNavigateToTargets={() => navigate("targets")}
          />
        )}

        {view === "findings" && (
          <FindingsView
            findings={findings}
            loading={findingsLoading}
            onSelectFinding={openFindingDetails}
          />
        )}

        {view === "assessments" && (
          <AssessmentsView
            assessments={assessments}
            loading={assessmentsLoading}
            onSelectAssessment={openAssessmentDetails}
            onCompare={openComparison}
          />
        )}

        {view === "assessment_details" && (
          selectedAssessmentId ? (
            <AssessmentDetails
              key={selectedAssessmentId}
              assessmentId={selectedAssessmentId}
              onBack={() => setView("assessments")}
              onSelectFinding={openFindingDetails}
              onCompare={(assId) => openComparison(assId)}
            />
          ) : (
            <div className="page-content">
              <div className="alert-banner alert-warning">No assessment selected.</div>
              <button className="secondary-button" onClick={() => setView("assessments")} style={{ marginTop: "1rem" }}>
                Back to Assessments
              </button>
            </div>
          )
        )}

        {view === "assessment_compare" && (
          <AssessmentComparison
            key={`${compareAssessmentId}-${currentOrgId}`}
            initialBaseId={compareAssessmentId}
            onBack={() => setView("assessments")}
            onSelectFinding={openFindingDetails}
          />
        )}

        {view === "risk_analytics" && (
          <RiskAnalytics key={currentOrgId} onSelectTarget={openTargetDetails} />
        )}

        {view === "reports" && <Reports key={currentOrgId} />}

        {view === "audit_logs" && <AuditLogs key={currentOrgId} />}

        {view === "organization" && (
          <OrganizationSettings
            key={`${currentOrgId}-org`}
            initialTab="organization"
            onOrganizationSwitched={refreshAll}
          />
        )}

        {view === "team_members" && (
          <OrganizationSettings
            key={`${currentOrgId}-members`}
            initialTab="team_members"
            onOrganizationSwitched={refreshAll}
          />
        )}

        {view === "settings" && (
          <OrganizationSettings
            key={`${currentOrgId}-settings`}
            initialTab="settings"
            onOrganizationSwitched={refreshAll}
          />
        )}

        {/* MODAL OVERLAYS */}
        {selectedEndpoint && (
          <EndpointDetailsModal
            endpoint={selectedEndpoint}
            onClose={() => setSelectedEndpoint(null)}
          />
        )}

        {selectedFindingId && selectedFindingData && (
          <FindingDetailsModal
            finding={selectedFindingData}
            onClose={() => {
              setSelectedFindingId(null);
              setSelectedFindingData(null);
            }}
            onStatusUpdated={() => {
              void loadFindings();
              void loadDashboard();
            }}
          />
        )}

        {showUserProfile && (
          <UserProfileModal
            onClose={() => setShowUserProfile(false)}
            onSignOut={handleLogout}
          />
        )}

        {/* FOOTER */}
        <footer className="app-footer">
          <span>BRIDG SECURITY PLATFORM · ENTERPRISE API DEFENSE</span>
          <span>Zero-Trust Architecture &amp; Deterministic Posture Model</span>
        </footer>
      </main>
    </div>
  );
}
