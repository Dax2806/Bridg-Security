import { useEffect, useState } from "react";
import {
  Filter,
  Clock,
  ChevronLeft,
  ChevronRight,
  LoaderCircle,
  AlertTriangle,
} from "lucide-react";
import { apiRequest, getActiveOrganizationId } from "../lib/api";

export default function AuditLogs() {
  const [logs, setLogs] = useState<any[]>([]);
  const [actionFilter, setActionFilter] = useState("all");
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(0);
  const [error, setError] = useState("");
  const pageSize = 25;

  useEffect(() => {
    async function loadLogs() {
      setLoading(true);
      setError("");
      try {
        const activeOrg = getActiveOrganizationId();
        let path = `/audit-logs/?organization_id=${activeOrg}&limit=${pageSize}&offset=${
          page * pageSize
        }`;
        if (actionFilter !== "all") {
          path += `&action=${encodeURIComponent(actionFilter)}`;
        }
        const res = await apiRequest<any>(path);
        setLogs(res.logs || []);
      } catch (err: any) {
        setError(err.message || "Failed to load audit logs.");
      } finally {
        setLoading(false);
      }
    }
    loadLogs();
  }, [actionFilter, page]);

  return (
    <div className="page-content">
      <div className="panel-heading" style={{ marginBottom: "1rem" }}>
        <div>
          <h1>Security Audit Trail &amp; Event Stream</h1>
          <p>Immutable log of administrative, assessment, discovery, and finding lifecycle events.</p>
        </div>
      </div>

      {error && (
        <div className="alert-banner alert-danger">
          <AlertTriangle size={15} />
          <span>{error}</span>
        </div>
      )}

      {/* FILTER BAR */}
      <div className="filter-bar">
        <div className="filter-group">
          <Filter size={14} />
          <select
            value={actionFilter}
            onChange={(e) => {
              setActionFilter(e.target.value);
              setPage(0);
            }}
          >
            <option value="all">All Events</option>
            <option value="target.created">target.created</option>
            <option value="target.updated">target.updated</option>
            <option value="target.deleted">target.deleted</option>
            <option value="discovery.completed">discovery.completed</option>
            <option value="assessment.completed">assessment.completed</option>
            <option value="assessment.failed">assessment.failed</option>
            <option value="finding.status_updated">finding.status_updated</option>
            <option value="report.generated">report.generated</option>
            <option value="organization.created">organization.created</option>
          </select>
        </div>
        <span className="panel-count font-mono" style={{ marginLeft: "auto" }}>
          PAGE {page + 1}
        </span>
      </div>

      {/* AUDIT LOG TABLE */}
      <div className="content-panel" style={{ marginTop: "10px" }}>
        {loading ? (
          <div className="page-loading">
            <LoaderCircle size={20} className="spin" />
            <span>Retrieving immutable audit events...</span>
          </div>
        ) : logs.length === 0 ? (
          <div className="empty-state">
            <div className="empty-state-icon">
              <Clock size={20} />
            </div>
            <h3>No audit records found</h3>
            <p>Audit events are permanently recorded as administrative, assessment, or triage actions occur.</p>
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Action Event</th>
                  <th>Resource Target</th>
                  <th>Actor ID</th>
                  <th>Event Metadata</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((log) => (
                  <tr key={log.id}>
                    <td className="date-cell">
                      {new Date(log.created_at).toLocaleString()}
                    </td>
                    <td>
                      <span className="action-pill font-mono" title={log.action}>{log.action}</span>
                    </td>
                    <td>
                      <span className="table-primary">{log.resource_type || "—"}</span>
                      {log.resource_id && (
                        <div className="font-mono text-muted" style={{ fontSize: "0.72rem" }} title={log.resource_id}>
                          {log.resource_id.slice(0, 13)}...
                        </div>
                      )}
                    </td>
                    <td className="font-mono text-muted" style={{ fontSize: "0.76rem" }} title={log.actor_id || "system"}>
                      {log.actor_id ? log.actor_id.slice(0, 8) + "..." : "system"}
                    </td>
                    <td>
                      <pre className="audit-meta-preview">
                        {JSON.stringify(log.metadata || {}, null, 1)}
                      </pre>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* PAGINATION BAR */}
        <div className="pagination-bar">
          <button
            className="secondary-button"
            disabled={page === 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
          >
            <ChevronLeft size={14} /> Previous
          </button>
          <span className="page-indicator">Page {page + 1}</span>
          <button
            className="secondary-button"
            disabled={logs.length < pageSize}
            onClick={() => setPage((p) => p + 1)}
          >
            Next <ChevronRight size={14} />
          </button>
        </div>
      </div>
    </div>
  );
}
