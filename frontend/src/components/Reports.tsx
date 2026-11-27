import { useEffect, useState } from "react";
import {
  FileText,
  Download,
  Shield,
  Boxes,
  AlertTriangle,
  LoaderCircle,
  CheckCircle2,
  X,
} from "lucide-react";
import { apiRequest, apiDownload, getActiveOrganizationId } from "../lib/api";

export default function Reports() {
  const [targets, setTargets] = useState<any[]>([]);
  const [assessments, setAssessments] = useState<any[]>([]);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [selectedAssessmentId, setSelectedAssessmentId] = useState("");

  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      setError("");
      try {
        const activeOrg = getActiveOrganizationId();
        const tgRes = await apiRequest<any>(`/targets/?organization_id=${activeOrg}`);
        const tgList = tgRes.targets || [];
        setTargets(tgList);
        if (tgList.length > 0) {
          setSelectedTargetId(tgList[0].id);
        }

        const assRes = await apiRequest<any>(
          `/assessments/?organization_id=${activeOrg}&status=completed&limit=50`
        );
        const assList = assRes.assessments || [];
        setAssessments(assList);
        if (assList.length > 0) {
          setSelectedAssessmentId(assList[0].id);
        }
      } catch (err: any) {
        setError(err.message || "Failed to load report target assets.");
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  async function handleDownloadOrgPdf() {
    setGenerating("org_pdf");
    setError("");
    setSuccess("");
    try {
      const activeOrg = getActiveOrganizationId();
      await apiDownload(
        `/reports/organization/${activeOrg}/summary/pdf`,
        `bridg-executive-summary-${activeOrg.slice(0, 8)}.pdf`
      );
      setSuccess("Executive Security Summary PDF generated and downloaded.");
    } catch (err: any) {
      setError(err.message || "Failed to generate report.");
    } finally {
      setGenerating(null);
    }
  }

  async function handleDownloadAssessmentPdf() {
    if (!selectedAssessmentId) {
      setError("Please select a completed assessment.");
      return;
    }
    setGenerating("ass_pdf");
    setError("");
    setSuccess("");
    try {
      const activeOrg = getActiveOrganizationId();
      await apiDownload(
        `/reports/assessment/${selectedAssessmentId}/pdf?organization_id=${activeOrg}`,
        `bridg-assessment-${selectedAssessmentId.slice(0, 8)}.pdf`
      );
      setSuccess("Technical Assessment PDF report generated and downloaded.");
    } catch (err: any) {
      setError(err.message || "Failed to generate report.");
    } finally {
      setGenerating(null);
    }
  }

  async function handleDownloadFindingsCsv() {
    if (!selectedAssessmentId) {
      setError("Please select an assessment.");
      return;
    }
    setGenerating("find_csv");
    setError("");
    setSuccess("");
    try {
      const activeOrg = getActiveOrganizationId();
      await apiDownload(
        `/reports/assessment/${selectedAssessmentId}/csv?organization_id=${activeOrg}`,
        `bridg-findings-${selectedAssessmentId.slice(0, 8)}.csv`
      );
      setSuccess("Vulnerability findings CSV exported successfully.");
    } catch (err: any) {
      setError(err.message || "Failed to export CSV.");
    } finally {
      setGenerating(null);
    }
  }

  async function handleDownloadInventoryCsv() {
    if (!selectedTargetId) {
      setError("Please select an API target asset.");
      return;
    }
    setGenerating("inv_csv");
    setError("");
    setSuccess("");
    try {
      const activeOrg = getActiveOrganizationId();
      await apiDownload(
        `/reports/target/${selectedTargetId}/inventory/csv?organization_id=${activeOrg}`,
        `bridg-inventory-${selectedTargetId.slice(0, 8)}.csv`
      );
      setSuccess("API endpoint route catalog CSV exported successfully.");
    } catch (err: any) {
      setError(err.message || "Failed to export CSV.");
    } finally {
      setGenerating(null);
    }
  }

  if (loading) {
    return (
      <div className="page-loading">
        <LoaderCircle size={20} className="spin" />
        <span>Loading security reporting center...</span>
      </div>
    );
  }

  return (
    <div className="page-content">
      <div className="panel-heading" style={{ marginBottom: "1.25rem" }}>
        <div>
          <h1>Security Reports &amp; Compliance Data Exports</h1>
          <p>Generate industry-standard executive PDF audit summaries and tabular CSV spreadsheets.</p>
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

      {success && (
        <div className="alert-banner alert-success">
          <CheckCircle2 size={15} />
          <span>{success}</span>
          <button onClick={() => setSuccess("")} style={{ marginLeft: "auto" }}>
            <X size={15} />
          </button>
        </div>
      )}

      <div className="reports-grid">
        {/* CARD 1: ORG EXECUTIVE PDF */}
        <div className="report-card">
          <div className="report-card-icon">
            <Shield size={20} color="var(--sev-healthy)" />
          </div>
          <div>
            <h3>Executive Portfolio Summary (PDF)</h3>
            <p>
              High-level attack surface posture summary across all registered API targets, including overall risk score, target distribution, and active vulnerability metrics.
            </p>
          </div>
          <button
            className="primary-button"
            onClick={handleDownloadOrgPdf}
            disabled={generating === "org_pdf"}
          >
            {generating === "org_pdf" ? (
              <LoaderCircle size={14} className="spin" />
            ) : (
              <Download size={14} />
            )}
            {generating === "org_pdf" ? "Generating..." : "Generate Executive PDF"}
          </button>
        </div>

        {/* CARD 2: ASSESSMENT PDF */}
        <div className="report-card">
          <div className="report-card-icon">
            <FileText size={20} color="#60a5fa" />
          </div>
          <div>
            <h3>Security Assessment Report (PDF)</h3>
            <p>
              Detailed technical scan report containing detected vulnerabilities, affected endpoints, confidence ratings, and actionable remediation steps.
            </p>
          </div>
          <div className="form-group" style={{ marginBottom: "0" }}>
            <label>Select Completed Scan</label>
            <select
              value={selectedAssessmentId}
              onChange={(e) => setSelectedAssessmentId(e.target.value)}
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {new Date(a.completed_at || a.created_at).toLocaleDateString()} — Risk: {a.risk_score} ({a.id.slice(0, 8)})
                </option>
              ))}
            </select>
          </div>
          <button
            className="primary-button"
            onClick={handleDownloadAssessmentPdf}
            disabled={generating === "ass_pdf" || !selectedAssessmentId}
          >
            {generating === "ass_pdf" ? (
              <LoaderCircle size={14} className="spin" />
            ) : (
              <Download size={14} />
            )}
            {generating === "ass_pdf" ? "Generating..." : "Download Assessment PDF"}
          </button>
        </div>

        {/* CARD 3: FINDINGS CSV */}
        <div className="report-card">
          <div className="report-card-icon">
            <AlertTriangle size={20} color="var(--sev-high)" />
          </div>
          <div>
            <h3>Vulnerabilities Export (CSV)</h3>
            <p>
              Tabular spreadsheet of all findings for seamless ingestion into Jira, ServiceNow, or corporate vulnerability management platforms.
            </p>
          </div>
          <div className="form-group" style={{ marginBottom: "0" }}>
            <label>Select Completed Scan</label>
            <select
              value={selectedAssessmentId}
              onChange={(e) => setSelectedAssessmentId(e.target.value)}
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {new Date(a.completed_at || a.created_at).toLocaleDateString()} — {a.id.slice(0, 8)}
                </option>
              ))}
            </select>
          </div>
          <button
            className="secondary-button"
            onClick={handleDownloadFindingsCsv}
            disabled={generating === "find_csv" || !selectedAssessmentId}
          >
            {generating === "find_csv" ? (
              <LoaderCircle size={14} className="spin" />
            ) : (
              <Download size={14} />
            )}
            {generating === "find_csv" ? "Exporting..." : "Export Findings CSV"}
          </button>
        </div>

        {/* CARD 4: INVENTORY CSV */}
        <div className="report-card">
          <div className="report-card-icon">
            <Boxes size={20} color="#c084fc" />
          </div>
          <div>
            <h3>API Route Inventory Export (CSV)</h3>
            <p>
              Complete catalog of discovered API endpoints, HTTP methods, authentication enforcement flags, and schema specifications.
            </p>
          </div>
          <div className="form-group" style={{ marginBottom: "0" }}>
            <label>Select API Target Asset</label>
            <select
              value={selectedTargetId}
              onChange={(e) => setSelectedTargetId(e.target.value)}
            >
              {targets.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name} ({t.endpoint_count ?? 0} endpoints)
                </option>
              ))}
            </select>
          </div>
          <button
            className="secondary-button"
            onClick={handleDownloadInventoryCsv}
            disabled={generating === "inv_csv" || !selectedTargetId}
          >
            {generating === "inv_csv" ? (
              <LoaderCircle size={14} className="spin" />
            ) : (
              <Download size={14} />
            )}
            {generating === "inv_csv" ? "Exporting..." : "Export Inventory CSV"}
          </button>
        </div>
      </div>
    </div>
  );
}
