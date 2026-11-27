import { useEffect, useState } from "react";
import {
  ArrowLeft,
  GitCompare,
  TrendingDown,
  TrendingUp,
  CheckCircle2,
  PlusCircle,
  RotateCcw,
  LoaderCircle,
  AlertTriangle,
} from "lucide-react";
import { apiRequest, getActiveOrganizationId } from "../lib/api";

type AssessmentComparisonProps = {
  initialBaseId?: string;
  initialCompareId?: string;
  onBack: () => void;
  onSelectFinding: (findingId: string) => void;
};

export default function AssessmentComparison({
  initialBaseId,
  initialCompareId,
  onBack,
  onSelectFinding,
}: AssessmentComparisonProps) {
  const [assessments, setAssessments] = useState<any[]>([]);
  const [baseId, setBaseId] = useState(initialBaseId || "");
  const [compareId, setCompareId] = useState(initialCompareId || "");
  const [comparison, setComparison] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [activeTab, setActiveTab] = useState<"new" | "resolved" | "reopened" | "persistent">("new");
  const [error, setError] = useState("");

  // Load available completed assessments
  useEffect(() => {
    async function loadList() {
      try {
        const activeOrg = getActiveOrganizationId();
        const res = await apiRequest<any>(
          `/assessments/?organization_id=${activeOrg}&status=completed&limit=50`
        );
        const list = res.assessments || [];
        setAssessments(list);
        if (!baseId && list.length > 1) {
          setBaseId(list[1].id);
        }
        if (!compareId && list.length > 0) {
          setCompareId(list[0].id);
        }
      } catch (err: any) {
        setError(err.message || "Failed to load assessments list.");
      }
    }
    loadList();
  }, [baseId, compareId]);

  // Run comparison when both base and compare IDs are chosen
  useEffect(() => {
    async function runCompare() {
      if (!baseId || !compareId || baseId === compareId) {
        setComparison(null);
        return;
      }
      setLoading(true);
      setError("");
      try {
        const activeOrg = getActiveOrganizationId();
        const res = await apiRequest<any>(
          `/assessments/compare?base_id=${baseId}&compare_id=${compareId}&organization_id=${activeOrg}`
        );
        setComparison(res);
      } catch (err: any) {
        setError(err.message || "Failed to compute assessment comparison delta.");
      } finally {
        setLoading(false);
      }
    }
    runCompare();
  }, [baseId, compareId]);

  const metrics = comparison?.metrics || {};

  return (
    <div className="page-content">
      {/* NAVIGATION */}
      <div className="detail-header-nav">
        <button className="text-button" onClick={onBack}>
          <ArrowLeft size={15} /> Back to Assessments
        </button>
      </div>

      <div className="panel-heading" style={{ marginBottom: "1rem" }}>
        <div>
          <h1>Assessment Delta &amp; Regression Analysis</h1>
          <p>Evaluate vulnerability progression, remediation efficacy, and regression between two scan records.</p>
        </div>
      </div>

      {/* SELECTORS CARD */}
      <div className="compare-selectors-card">
        <div className="selector-group">
          <label>Baseline Assessment (Previous)</label>
          <select value={baseId} onChange={(e) => setBaseId(e.target.value)}>
            <option value="">Select baseline scan...</option>
            {assessments.map((a) => (
              <option key={a.id} value={a.id}>
                {new Date(a.completed_at || a.created_at).toLocaleString()} — Score: {a.risk_score} ({a.id.slice(0, 8)})
              </option>
            ))}
          </select>
        </div>

        <div className="compare-icon-badge">
          <GitCompare size={20} />
        </div>

        <div className="selector-group">
          <label>Target Assessment (Recent)</label>
          <select value={compareId} onChange={(e) => setCompareId(e.target.value)}>
            <option value="">Select target scan...</option>
            {assessments.map((a) => (
              <option key={a.id} value={a.id}>
                {new Date(a.completed_at || a.created_at).toLocaleString()} — Score: {a.risk_score} ({a.id.slice(0, 8)})
              </option>
            ))}
          </select>
        </div>
      </div>

      {error && (
        <div className="alert-banner alert-danger">
          <AlertTriangle size={15} />
          <span>{error}</span>
        </div>
      )}

      {loading && (
        <div className="page-loading">
          <LoaderCircle size={20} className="spin" />
          <span>Computing assessment comparison delta...</span>
        </div>
      )}

      {comparison && !loading && (
        <>
          {/* DELTA METRICS */}
          <div className="metrics-grid">
            <div className="metric-card">
              <div className="metric-card-top">
                <span>Risk Score Delta</span>
                {metrics.risk_score_delta <= 0 ? (
                  <TrendingDown size={16} color="var(--sev-healthy)" />
                ) : (
                  <TrendingUp size={16} color="var(--sev-critical)" />
                )}
              </div>
              <div
                className="metric-value"
                style={{
                  color: metrics.risk_score_delta <= 0 ? "var(--sev-healthy)" : "var(--sev-critical)",
                }}
              >
                {metrics.risk_score_delta > 0 ? `+${metrics.risk_score_delta}` : metrics.risk_score_delta}
              </div>
              <div className="metric-detail">
                {comparison.base_assessment.risk_score} → {comparison.compare_assessment.risk_score}
              </div>
            </div>

            <div className="metric-card">
              <div className="metric-card-top">
                <span>New Findings</span>
                <PlusCircle size={16} color="var(--sev-critical)" />
              </div>
              <div className="metric-value font-mono" style={{ color: "var(--sev-critical)" }}>
                {metrics.new_findings_count ?? 0}
              </div>
              <div className="metric-detail">Introduced since baseline</div>
            </div>

            <div className="metric-card">
              <div className="metric-card-top">
                <span>Resolved Findings</span>
                <CheckCircle2 size={16} color="var(--sev-healthy)" />
              </div>
              <div className="metric-value font-mono" style={{ color: "var(--sev-healthy)" }}>
                {metrics.resolved_findings_count ?? 0}
              </div>
              <div className="metric-detail">Successfully remediated</div>
            </div>

            <div className="metric-card">
              <div className="metric-card-top">
                <span>Reopened Findings</span>
                <RotateCcw size={16} color="var(--sev-high)" />
              </div>
              <div className="metric-value font-mono" style={{ color: "var(--sev-high)" }}>
                {metrics.reopened_findings_count ?? 0}
              </div>
              <div className="metric-detail">Regressed vulnerabilities</div>
            </div>
          </div>

          {/* TABBED FINDINGS VIEW */}
          <div className="content-panel" style={{ marginTop: "1rem" }}>
            <div className="compare-tabs">
              <button
                className={`compare-tab ${activeTab === "new" ? "active" : ""}`}
                onClick={() => setActiveTab("new")}
              >
                New Findings ({comparison.new_findings?.length ?? 0})
              </button>
              <button
                className={`compare-tab ${activeTab === "resolved" ? "active" : ""}`}
                onClick={() => setActiveTab("resolved")}
              >
                Resolved Findings ({comparison.resolved_findings?.length ?? 0})
              </button>
              <button
                className={`compare-tab ${activeTab === "reopened" ? "active" : ""}`}
                onClick={() => setActiveTab("reopened")}
              >
                Reopened Findings ({comparison.reopened_findings?.length ?? 0})
              </button>
              <button
                className={`compare-tab ${activeTab === "persistent" ? "active" : ""}`}
                onClick={() => setActiveTab("persistent")}
              >
                Persistent Findings ({comparison.persistent_findings?.length ?? 0})
              </button>
            </div>

            <div className="table-wrapper">
              <table>
                <thead>
                  <tr>
                    <th>Finding Title</th>
                    <th>Rule ID</th>
                    <th>Severity</th>
                    <th>Lifecycle Status</th>
                  </tr>
                </thead>
                <tbody>
                  {(activeTab === "new"
                    ? comparison.new_findings
                    : activeTab === "resolved"
                    ? comparison.resolved_findings
                    : activeTab === "reopened"
                    ? comparison.reopened_findings
                    : comparison.persistent_findings
                  )?.map((f: any) => (
                    <tr
                      key={f.id}
                      onClick={() => onSelectFinding(f.id)}
                      style={{ cursor: "pointer" }}
                    >
                      <td>
                        <div className="table-primary" title={f.title}>{f.title}</div>
                        <div className="table-secondary" title={f.description}>{f.description?.slice(0, 90)}...</div>
                      </td>
                      <td className="font-mono text-muted" title={f.rule_id}>{f.rule_id}</td>
                      <td>
                        <span className={`severity severity-${(f.severity || "low").toLowerCase()}`}>
                          {f.severity}
                        </span>
                      </td>
                      <td>
                        <span className={`status status-${(f.status || "open").toLowerCase().replace(" ", "-")}`}>
                          {f.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {((activeTab === "new" && (comparison.new_findings?.length ?? 0) === 0) ||
                    (activeTab === "resolved" && (comparison.resolved_findings?.length ?? 0) === 0) ||
                    (activeTab === "reopened" && (comparison.reopened_findings?.length ?? 0) === 0) ||
                    (activeTab === "persistent" && (comparison.persistent_findings?.length ?? 0) === 0)) && (
                    <tr>
                      <td colSpan={4} style={{ textAlign: "center", padding: "2.5rem", color: "var(--text-muted)" }}>
                        No vulnerabilities recorded in this delta category.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
