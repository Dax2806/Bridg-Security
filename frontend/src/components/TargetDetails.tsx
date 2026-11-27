import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  ArrowLeft,
  Globe,
  Shield,
  Boxes,
  Radar,
  Edit2,
  Trash2,
  AlertTriangle,
  ExternalLink,
  CheckCircle2,
  LoaderCircle,
  X,
} from "lucide-react";
import { apiRequest, getActiveOrganizationId } from "../lib/api";

type TargetDetailsProps = {
  target: any;
  onBack: () => void;
  onTargetUpdated: () => Promise<void> | void;
  onNavigateToInventory: (targetId: string) => void;
  onNavigateToAssessments: (targetId: string) => void;
  onNavigateToFindings: (targetId: string) => void;
};

export default function TargetDetails({
  target,
  onBack,
  onTargetUpdated,
  onNavigateToInventory,
  onNavigateToAssessments,
  onNavigateToFindings,
}: TargetDetailsProps) {
  const [editing, setEditing] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [assessing, setAssessing] = useState(false);

  const [name, setName] = useState(target.name || "");
  const [description, setDescription] = useState(target.description || "");
  const [environment, setEnvironment] = useState(target.environment || "development");
  const [status, setStatus] = useState(target.status || "active");

  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    setName(target.name || "");
    setDescription(target.description || "");
    setEnvironment(target.environment || "development");
    setStatus(target.status || "active");
  }, [target]);

  async function handleUpdate(e: FormEvent) {
    e.preventDefault();
    setError("");
    setMessage("");

    try {
      await apiRequest(`/targets/${target.id}`, {
        method: "PATCH",
        body: JSON.stringify({
          name,
          description,
          environment,
          status,
        }),
      });
      setMessage("Target configuration updated successfully.");
      setEditing(false);
      await onTargetUpdated();
    } catch (err: any) {
      setError(err.message || "Failed to update target.");
    }
  }

  async function handleDelete() {
    setError("");
    try {
      await apiRequest(`/targets/${target.id}`, {
        method: "DELETE",
      });
      await onTargetUpdated();
      onBack();
    } catch (err: any) {
      setError(err.message || "Failed to delete target.");
    }
  }

  async function handleRunDiscovery() {
    setDiscovering(true);
    setError("");
    setMessage("");
    try {
      const res = await apiRequest<any>(`/discovery/targets/${target.id}/openapi`, {
        method: "POST",
      });
      if (res.success) {
        const count = res.endpoints_discovered ?? res.endpoints_saved ?? 0;
        setMessage(`Discovery completed: ${count} endpoints cataloged.`);
      } else {
        const detailedReason = Array.isArray(res.attempts)
          ? res.attempts.find((a: any) => a?.reason)?.reason
          : undefined;
        setError(
          detailedReason
            ? `${res.message || "No valid OpenAPI specification discovered."} (${detailedReason})`
            : res.message || "No OpenAPI specification discovered."
        );
      }
      await onTargetUpdated();
    } catch (err: any) {
      setError(err.message || "Discovery failed.");
    } finally {
      setDiscovering(false);
    }
  }

  async function handleRunAssessment() {
    setAssessing(true);
    setError("");
    setMessage("");
    try {
      const activeOrg = getActiveOrganizationId();
      const res = await apiRequest<any>(`/assessments/targets/${target.id}/run`, {
        method: "POST",
        body: JSON.stringify({
          organization_id: activeOrg,
          assessment_config: { mode: "passive" },
        }),
      });
      if (res.success) {
        setMessage(`Assessment completed. Risk Score: ${res.risk_score}/100 (${res.risk_level?.toUpperCase()}).`);
      }
      await onTargetUpdated();
    } catch (err: any) {
      setError(err.message || "Assessment execution failed.");
    } finally {
      setAssessing(false);
    }
  }

  const latestAssessment = target.latest_assessment;

  return (
    <div className="page-content">
      {/* NAVIGATION BAR */}
      <div className="detail-header-nav">
        <button className="text-button" onClick={onBack}>
          <ArrowLeft size={15} /> Back to API Targets
        </button>
      </div>

      {/* TARGET DETAIL HERO */}
      <div className="target-detail-hero">
        <div className="target-detail-main">
          <div className="target-title-row">
            <h1>{target.name}</h1>
            <span className={`status status-${(target.status || "active").toLowerCase()}`}>
              {target.status || "active"}
            </span>
            <span className={`env-badge env-${target.environment}`}>
              {target.environment}
            </span>
          </div>

          <div className="target-url-row">
            <Globe size={14} />
            <a href={target.base_url} target="_blank" rel="noreferrer" className="target-url" title={target.base_url}>
              {target.base_url} <ExternalLink size={11} />
            </a>
          </div>

          {target.description && <p className="target-desc">{target.description}</p>}
        </div>

        <div className="target-hero-actions">
          <button
            className="secondary-button"
            onClick={handleRunDiscovery}
            disabled={discovering}
            title="Inspect OpenAPI Schema"
          >
            {discovering ? <LoaderCircle size={14} className="spin" /> : <Radar size={14} />}
            Run Discovery
          </button>
          <button
            className="primary-button"
            onClick={handleRunAssessment}
            disabled={assessing}
            title="Execute OWASP Assessment"
          >
            {assessing ? <LoaderCircle size={14} className="spin" /> : <Shield size={14} />}
            Run Audit
          </button>
          <button className="secondary-button" onClick={() => setEditing(true)} title="Edit configuration">
            <Edit2 size={13} /> Edit
          </button>
          <button className="danger-button" onClick={() => setDeleting(true)} title="Delete target asset">
            <Trash2 size={13} /> Delete
          </button>
        </div>
      </div>

      {error && (
        <div className="alert-banner alert-danger">
          <AlertTriangle size={15} />
          <span>{error}</span>
          <button onClick={() => setError("")} style={{ marginLeft: "auto" }}>
            <X size={15} />
          </button>
        </div>
      )}

      {message && (
        <div className="alert-banner alert-success">
          <CheckCircle2 size={15} />
          <span>{message}</span>
          <button onClick={() => setMessage("")} style={{ marginLeft: "auto" }}>
            <X size={15} />
          </button>
        </div>
      )}

      {/* TARGET METRIC CARDS */}
      <div className="metrics-grid">
        <div className="metric-card metric-card-interactive" onClick={() => onNavigateToInventory(target.id)}>
          <div className="metric-card-top">
            <span>Discovered Endpoints</span>
            <Boxes size={15} />
          </div>
          <div className="metric-value">{target.endpoint_count ?? 0}</div>
          <div className="metric-detail">Click to view route catalog</div>
        </div>

        <div className="metric-card metric-card-interactive" onClick={() => onNavigateToAssessments(target.id)}>
          <div className="metric-card-top">
            <span>Security Posture</span>
            <Shield size={15} />
          </div>
          <div className="metric-value">{target.risk_score ?? 0} / 100</div>
          <div className="metric-detail">
            Tier: <strong style={{ textTransform: "capitalize", color: "#ffffff" }}>{target.risk_level ?? "healthy"}</strong>
          </div>
        </div>

        <div className="metric-card metric-card-interactive" onClick={() => onNavigateToFindings(target.id)}>
          <div className="metric-card-top">
            <span>Active Vulnerabilities</span>
            <AlertTriangle size={15} />
          </div>
          <div className="metric-value">{target.active_findings_count ?? 0}</div>
          <div className="metric-detail">Click to triage findings</div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <span>Authorization Status</span>
            <CheckCircle2 size={15} color="var(--sev-healthy)" />
          </div>
          <div className="metric-value" style={{ fontSize: "1.1rem" }}>Authorized</div>
          <div className="metric-detail">Ownership verified &amp; signed</div>
        </div>
      </div>

      {/* LATEST ASSESSMENT DETAILS SECTION */}
      <div className="content-panel" style={{ marginTop: "1rem" }}>
        <div className="panel-heading">
          <div>
            <h2>Latest Security Assessment</h2>
            <p>Most recent vulnerability scan results evaluated for this API asset.</p>
          </div>
          {latestAssessment && (
            <button className="text-button" onClick={() => onNavigateToAssessments(target.id)}>
              View Scan History
            </button>
          )}
        </div>

        {latestAssessment ? (
          <div className="latest-assessment-grid">
            <div className="ass-info-block">
              <span className="ass-label">Assessment ID</span>
              <span className="ass-value font-mono" title={latestAssessment.id}>{latestAssessment.id.slice(0, 13)}...</span>
            </div>
            <div className="ass-info-block">
              <span className="ass-label">Execution Status</span>
              <span className={`status status-${latestAssessment.status}`}>{latestAssessment.status}</span>
            </div>
            <div className="ass-info-block">
              <span className="ass-label">Endpoints Tested</span>
              <span className="ass-value font-mono">{latestAssessment.total_endpoints ?? 0}</span>
            </div>
            <div className="ass-info-block">
              <span className="ass-label">Detected Findings</span>
              <span className="ass-value font-mono">{latestAssessment.total_findings ?? 0}</span>
            </div>
            <div className="ass-info-block">
              <span className="ass-label">Risk Rating</span>
              <span className="ass-value font-mono" style={{ color: "var(--sev-healthy)" }}>
                {latestAssessment.risk_score ?? 0} / 100 ({latestAssessment.risk_level?.toUpperCase()})
              </span>
            </div>
            <div className="ass-info-block">
              <span className="ass-label">Completed Timestamp</span>
              <span className="ass-value font-mono" style={{ fontSize: "0.78rem" }}>
                {latestAssessment.completed_at ? new Date(latestAssessment.completed_at).toLocaleString() : "—"}
              </span>
            </div>
          </div>
        ) : (
          <div className="empty-state">
            <div className="empty-state-icon">
              <Radar size={20} />
            </div>
            <h3>No assessment completed yet</h3>
            <p>Click "Run Audit" above to evaluate this target against OWASP API Security Top 10 rules.</p>
          </div>
        )}
      </div>

      {/* EDIT MODAL */}
      {editing && (
        <div className="modal-overlay" onClick={() => setEditing(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Edit API Target Asset</h2>
              <button className="icon-button" onClick={() => setEditing(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleUpdate}>
              <div className="modal-body">
                <div className="form-group">
                  <label>Target Name</label>
                  <input
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                  />
                </div>
                <div className="form-group">
                  <label>Environment</label>
                  <select
                    value={environment}
                    onChange={(e) => setEnvironment(e.target.value as any)}
                  >
                    <option value="development">Development</option>
                    <option value="staging">Staging</option>
                    <option value="production">Production</option>
                  </select>
                </div>
                <div className="form-group">
                  <label>Status</label>
                  <select value={status} onChange={(e) => setStatus(e.target.value)}>
                    <option value="active">Active</option>
                    <option value="pending">Pending</option>
                    <option value="paused">Paused</option>
                    <option value="archived">Archived</option>
                  </select>
                </div>
                <div className="form-group">
                  <label>Description</label>
                  <textarea
                    value={description}
                    onChange={(e) => setDescription(e.target.value)}
                    rows={3}
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="secondary-button" onClick={() => setEditing(false)}>
                  Cancel
                </button>
                <button type="submit" className="primary-button">
                  Save Changes
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* DELETE CONFIRMATION MODAL */}
      {deleting && (
        <div className="modal-overlay" onClick={() => setDeleting(false)}>
          <div className="modal-dialog modal-danger" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Delete API Target Asset</h2>
              <button className="icon-button" onClick={() => setDeleting(false)}>
                <X size={16} />
              </button>
            </div>
            <div className="modal-body">
              <p style={{ fontSize: "0.86rem", color: "var(--text-primary)" }}>
                Are you sure you want to delete <strong>{target.name}</strong>?
              </p>
              <div className="modal-warning">
                This action will delete all cataloged endpoints, historical scan executions, and vulnerability findings associated with this asset. This deletion will be permanently recorded in the immutable audit trail.
              </div>
            </div>
            <div className="modal-footer">
              <button type="button" className="secondary-button" onClick={() => setDeleting(false)}>
                Cancel
              </button>
              <button type="button" className="danger-button" onClick={handleDelete}>
                Confirm Delete Target
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
