import { useEffect, useState } from "react";
import {
  ArrowLeft,
  Download,
  FileText,
  Shield,
  AlertTriangle,
  GitCompare,
  Clock,
  CheckCircle2,
  Boxes,
  LoaderCircle,
} from "lucide-react";
import { apiRequest, apiDownload, getActiveOrganizationId } from "../lib/api";

type AssessmentDetailsProps = {
  assessmentId: string;
  onBack: () => void;
  onSelectFinding: (findingId: string) => void;
  onCompare: (assessmentId: string) => void;
};

export default function AssessmentDetails({
  assessmentId,
  onBack,
  onSelectFinding,
  onCompare,
}: AssessmentDetailsProps) {
  const [assessment, setAssessment] = useState<any>(null);
  const [findings, setFindings] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);
  const [exportingCsv, setExportingCsv] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      setError("");
      try {
        const assRes = await apiRequest<any>(`/assessments/${assessmentId}`);
        setAssessment(assRes.assessment);

        const findRes = await apiRequest<any>(`/assessments/${assessmentId}/findings?limit=500`);
        setFindings(findRes.findings || []);
      } catch (err: any) {
        setError(err.message || "Failed to load assessment details.");
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, [assessmentId]);

  async function handleDownloadPdf() {
    setDownloading(true);
    try {
      const activeOrg = getActiveOrganizationId();
      await apiDownload(
        `/reports/assessment/${assessmentId}/pdf?organization_id=${activeOrg}`,
        `bridg-assessment-${assessmentId.slice(0, 8)}.pdf`
      );
    } catch (err: any) {
      alert(err.message || "Failed to download PDF report.");
    } finally {
      setDownloading(false);
    }
  }

  async function handleDownloadCsv() {
    setExportingCsv(true);
    try {
      const activeOrg = getActiveOrganizationId();
      await apiDownload(
        `/reports/assessment/${assessmentId}/csv?organization_id=${activeOrg}`,
        `bridg-findings-${assessmentId.slice(0, 8)}.csv`
      );
    } catch (err: any) {
      alert(err.message || "Failed to export CSV.");
    } finally {
      setExportingCsv(false);
    }
  }

  if (loading) {
    return (
      <div className="page-loading">
        <LoaderCircle size={20} className="spin" />
        <span>Loading assessment record...</span>
      </div>
    );
  }

  if (error || !assessment) {
    return (
      <div className="page-content">
        <div className="detail-header-nav">
          <button className="text-button" onClick={onBack}>
            <ArrowLeft size={15} /> Back to Assessments
          </button>
        </div>
        <div className="alert-banner alert-danger">{error || "Assessment record not found."}</div>
      </div>
    );
  }

  const sevSummary = assessment.severity_summary || {};

  return (
    <div className="page-content">
      {/* NAVIGATION */}
      <div className="detail-header-nav">
        <button className="text-button" onClick={onBack}>
          <ArrowLeft size={15} /> Back to Assessments
        </button>
      </div>

      {/* HERO HEADER */}
      <div className="target-detail-hero">
        <div className="target-detail-main">
          <div className="target-title-row">
            <h1>Assessment: {assessment.id.slice(0, 13)}...</h1>
            <span className={`status status-${assessment.status}`}>{assessment.status}</span>
            <span className={`severity severity-${(assessment.risk_level || "healthy").toLowerCase()}`}>
              {assessment.risk_level || "healthy"}
            </span>
          </div>

          <div className="target-url-row">
            <Clock size={13} /> Completed:{" "}
            {assessment.completed_at
              ? new Date(assessment.completed_at).toLocaleString()
              : new Date(assessment.created_at).toLocaleString()}
          </div>
        </div>

        <div className="target-hero-actions">
          <button
            className="primary-button"
            onClick={handleDownloadPdf}
            disabled={downloading}
            title="Download Executive PDF"
          >
            {downloading ? <LoaderCircle size={14} className="spin" /> : <Download size={14} />}
            Download PDF Report
          </button>
          <button
            className="secondary-button"
            onClick={handleDownloadCsv}
            disabled={exportingCsv}
            title="Export Tabular CSV"
          >
            {exportingCsv ? <LoaderCircle size={14} className="spin" /> : <FileText size={14} />}
            Export CSV
          </button>
          <button
            className="secondary-button"
            onClick={() => onCompare(assessment.id)}
            title="Compare with another scan"
          >
            <GitCompare size={14} /> Compare Scan
          </button>
        </div>
      </div>

      {/* METRICS ROW */}
      <div className="metrics-grid">
        <div className="metric-card">
          <div className="metric-card-top">
            <span>Risk Score</span>
            <Shield size={15} />
          </div>
          <div className="metric-value" style={{ color: "var(--sev-healthy)" }}>
            {assessment.risk_score ?? 0} / 100
          </div>
          <div className="metric-detail">Tier: {assessment.risk_level?.toUpperCase()}</div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <span>Endpoints Tested</span>
            <Boxes size={15} />
          </div>
          <div className="metric-value font-mono">{assessment.total_endpoints ?? 0}</div>
          <div className="metric-detail">Discovered routes audited</div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <span>Vulnerabilities Detected</span>
            <AlertTriangle size={15} />
          </div>
          <div className="metric-value font-mono">{findings.length}</div>
          <div className="metric-detail">
            Critical: {sevSummary.critical ?? 0} · High: {sevSummary.high ?? 0}
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <span>Methodology</span>
            <CheckCircle2 size={15} color="var(--sev-healthy)" />
          </div>
          <div className="metric-value" style={{ fontSize: "1rem" }}>OWASP API Top 10</div>
          <div className="metric-detail">Engine: {assessment.risk_model_version || "risk_v2"}</div>
        </div>
      </div>

      {/* SEVERITY BREAKDOWN */}
      <div className="content-panel" style={{ marginTop: "1rem" }}>
        <div className="panel-heading">
          <h2>Severity Distribution</h2>
          <span className="panel-count font-mono">{findings.length} DETECTED</span>
        </div>
        <div className="severity-cards-row">
          {["critical", "high", "medium", "low", "informational"].map((sev) => (
            <div className={`sev-card sev-card-${sev}`} key={sev}>
              <div className="sev-card-label">{sev.toUpperCase()}</div>
              <div className="sev-card-count font-mono">{sevSummary[sev] ?? 0}</div>
            </div>
          ))}
        </div>
      </div>

      {/* FINDINGS TABLE */}
      <div className="content-panel" style={{ marginTop: "1rem" }}>
        <div className="panel-heading">
          <div>
            <h2>Detected Security Findings ({findings.length})</h2>
            <p>Select any finding to inspect evidence, occurrence timeline, and update lifecycle state.</p>
          </div>
        </div>

        {findings.length === 0 ? (
          <div className="empty-state">
            <div className="empty-state-icon">
              <CheckCircle2 size={20} color="var(--sev-healthy)" />
            </div>
            <h3>Zero vulnerabilities detected</h3>
            <p>All cataloged endpoints passed the configured OWASP rule evaluations without exposures.</p>
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>Vulnerability Finding</th>
                  <th>Rule ID</th>
                  <th>Severity</th>
                  <th>Confidence</th>
                  <th>Risk Score</th>
                  <th>Lifecycle Status</th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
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
                      <span className="confidence-pill">{f.confidence}</span>
                    </td>
                    <td style={{ color: "var(--sev-healthy)", fontWeight: 600, fontFamily: "var(--font-mono)" }}>
                      {f.risk_score ?? "—"}
                    </td>
                    <td>
                      <span className={`status status-${(f.status || "open").toLowerCase().replace(" ", "-")}`}>
                        {f.status}
                      </span>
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
