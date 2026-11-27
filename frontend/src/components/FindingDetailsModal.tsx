import { useState } from "react";
import type { FormEvent } from "react";
import {
  X,
  Shield,
  Clock,
  RotateCcw,
  CheckCircle2,
  FileCode,
  History,
  Send,
  LoaderCircle,
  AlertTriangle,
} from "lucide-react";
import { apiRequest, getActiveOrganizationId } from "../lib/api";

type FindingDetailsModalProps = {
  finding: any;
  onClose: () => void;
  onStatusUpdated: () => void;
};

export default function FindingDetailsModal({
  finding,
  onClose,
  onStatusUpdated,
}: FindingDetailsModalProps) {
  const [currentStatus, setCurrentStatus] = useState(finding.status || "open");
  const [justification, setJustification] = useState("");
  const [updating, setUpdating] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  if (!finding) return null;

  async function handleStatusChange(e: FormEvent) {
    e.preventDefault();
    setUpdating(true);
    setError("");
    setMessage("");

    try {
      const activeOrg = getActiveOrganizationId();
      await apiRequest(`/findings/${finding.id}/status`, {
        method: "PATCH",
        body: JSON.stringify({
          organization_id: activeOrg,
          status: currentStatus,
          justification,
        }),
      });
      setMessage("Finding lifecycle status updated successfully.");
      onStatusUpdated();
    } catch (err: any) {
      setError(err.message || "Failed to update finding status.");
    } finally {
      setUpdating(false);
    }
  }

  const occurrences = finding.occurrences || [];
  const reopenHistory = finding.reopen_history || [];

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-dialog modal-large" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <div className="finding-header-pills">
              <span className={`severity severity-${(finding.severity || "low").toLowerCase()}`}>
                {finding.severity}
              </span>
              <span className="font-mono text-muted" style={{ fontSize: "0.75rem" }}>
                {finding.rule_id}
              </span>
              <span className={`status status-${(finding.status || "open").toLowerCase().replace(" ", "-")}`}>
                {finding.status}
              </span>
            </div>
            <h2 style={{ marginTop: "6px" }}>{finding.title}</h2>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close modal">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {error && (
            <div className="alert-banner alert-danger">
              <AlertTriangle size={15} />
              <span>{error}</span>
            </div>
          )}
          {message && (
            <div className="alert-banner alert-success">
              <CheckCircle2 size={15} />
              <span>{message}</span>
            </div>
          )}

          {/* FINDING CORE METADATA BAR */}
          <div className="endpoint-meta-bar">
            <div className="meta-pill">
              <Shield size={13} color="var(--sev-healthy)" />
              <span>Risk Score: {finding.risk_score ?? "—"} / 10</span>
            </div>
            <div className="meta-pill">
              <span>Confidence: {finding.confidence}</span>
            </div>
            <div className="meta-pill">
              <Clock size={12} /> First Seen:{" "}
              {finding.first_seen_at ? new Date(finding.first_seen_at).toLocaleDateString() : "—"}
            </div>
            <div className="meta-pill">
              <Clock size={12} /> Last Seen:{" "}
              {finding.last_seen_at ? new Date(finding.last_seen_at).toLocaleDateString() : "—"}
            </div>
            {(finding.reopen_count ?? 0) > 0 && (
              <div className="meta-pill" style={{ color: "var(--sev-high)" }}>
                <RotateCcw size={12} /> Reopened: {finding.reopen_count} time(s)
              </div>
            )}
          </div>

          {/* DESCRIPTION */}
          <div className="endpoint-section">
            <h4>Description</h4>
            <p>{finding.description}</p>
          </div>

          {/* REMEDIATION */}
          {finding.remediation && (
            <div className="endpoint-section remediation-box">
              <h4>
                <CheckCircle2 size={14} color="var(--sev-healthy)" /> Recommended Remediation
              </h4>
              <p>{finding.remediation}</p>
            </div>
          )}

          {/* LIFECYCLE STATUS UPDATE FORM */}
          <div className="endpoint-section status-update-box">
            <h4>Update Lifecycle State</h4>
            <form onSubmit={handleStatusChange} className="status-update-form">
              <div className="status-form-row">
                <select
                  value={currentStatus}
                  onChange={(e) => setCurrentStatus(e.target.value)}
                  className="status-select"
                >
                  <option value="open">Open (Investigating)</option>
                  <option value="confirmed">Confirmed (Verified Vulnerability)</option>
                  <option value="false_positive">False Positive (Dismissed)</option>
                  <option value="resolved">Resolved (Remediated)</option>
                  <option value="accepted_risk">Accepted Risk (Business Justified)</option>
                  <option value="reopened">Reopened (Regressed)</option>
                </select>

                <input
                  type="text"
                  placeholder="Analyst justification note or ticket reference (e.g. SEC-104)..."
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                  className="status-note-input"
                />

                <button
                  type="submit"
                  className="primary-button"
                  disabled={updating || currentStatus === finding.status}
                >
                  {updating ? <LoaderCircle size={13} className="spin" /> : <Send size={13} />}
                  Update Status
                </button>
              </div>
            </form>
          </div>

          {/* CORRELATION FINGERPRINT */}
          {finding.fingerprint && (
            <div className="endpoint-section">
              <h4>Correlation Fingerprint (Deterministic ID)</h4>
              <code className="font-mono text-muted" style={{ fontSize: "0.74rem", wordBreak: "break-all" }}>
                {finding.fingerprint}
              </code>
            </div>
          )}

          {/* EVIDENCE JSON */}
          {finding.evidence && Object.keys(finding.evidence).length > 0 && (
            <div className="endpoint-section">
              <h4>
                <FileCode size={14} /> Diagnostic Evidence
              </h4>
              <pre className="schema-viewer">{JSON.stringify(finding.evidence, null, 2)}</pre>
            </div>
          )}

          {/* REOPEN AUDIT HISTORY */}
          {reopenHistory.length > 0 && (
            <div className="endpoint-section">
              <h4>
                <RotateCcw size={14} color="var(--sev-high)" /> Reopen Audit History ({reopenHistory.length})
              </h4>
              <ul style={{ paddingLeft: "1.2rem", fontSize: "0.8rem", color: "var(--text-muted)" }}>
                {reopenHistory.map((rh: any, idx: number) => (
                  <li key={idx} style={{ marginBottom: "0.25rem" }}>
                    <strong>{rh.detected_at ? new Date(rh.detected_at).toLocaleString() : `Event #${idx + 1}`}</strong>: {rh.reason || "Re-detected in subsequent assessment scan"}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* OCCURRENCE HISTORY TIMELINE */}
          {occurrences.length > 0 && (
            <div className="endpoint-section">
              <h4>
                <History size={14} /> Scan Detection Timeline ({occurrences.length} occurrences)
              </h4>
              <div className="table-wrapper mini-table">
                <table>
                  <thead>
                    <tr>
                      <th>Detected Timestamp</th>
                      <th>Assessment Scan</th>
                      <th>Severity</th>
                      <th>Confidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {occurrences.map((occ: any) => (
                      <tr key={occ.id}>
                        <td className="date-cell">{new Date(occ.detected_at).toLocaleString()}</td>
                        <td className="font-mono">{occ.assessment_id.slice(0, 13)}...</td>
                        <td>
                          <span className={`severity severity-${occ.severity}`}>{occ.severity}</span>
                        </td>
                        <td>{occ.confidence}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>

        <div className="modal-footer">
          <button className="primary-button" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
