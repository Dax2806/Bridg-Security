import { useEffect, useState } from "react";
import {
  Shield,
  Activity,
  AlertTriangle,
  CheckCircle2,
  LoaderCircle,
} from "lucide-react";
import { apiRequest, getActiveOrganizationId } from "../lib/api";

type RiskAnalyticsProps = {
  onSelectTarget: (targetId: string) => void;
};

export default function RiskAnalytics({ onSelectTarget }: RiskAnalyticsProps) {
  const [dashboard, setDashboard] = useState<any>(null);
  const [targets, setTargets] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      setError("");
      try {
        const activeOrg = getActiveOrganizationId();
        const dash = await apiRequest<any>(`/dashboard/summary?organization_id=${activeOrg}`);
        setDashboard(dash);

        const tg = await apiRequest<any>(`/targets/?organization_id=${activeOrg}`);
        setTargets(tg.targets || []);
      } catch (err: any) {
        setError(err.message || "Failed to load risk analytics.");
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  if (loading) {
    return (
      <div className="page-loading">
        <LoaderCircle size={20} className="spin" />
        <span>Computing organization portfolio risk profile...</span>
      </div>
    );
  }

  const summary = dashboard?.summary || {};
  const targetDist = dashboard?.target_risk_distribution || {};

  return (
    <div className="page-content">
      {/* HEADER */}
      <div className="panel-heading" style={{ marginBottom: "1rem" }}>
        <div>
          <h1>Risk Scoring &amp; Attack Surface Analytics</h1>
          <p>
            Deterministic, explainable security risk analysis across your entire authorized API portfolio.
          </p>
        </div>
      </div>

      {error && <div className="alert-banner alert-danger">{error}</div>}

      {/* HERO OVERVIEW METRICS */}
      <div className="metrics-grid">
        <div className="metric-card">
          <div className="metric-card-top">
            <span>Portfolio Risk Score</span>
            <Shield size={16} />
          </div>
          <div className="metric-value" style={{ color: "var(--sev-healthy)" }}>
            {summary.organization_risk_score ?? 0} / 100
          </div>
          <div className="metric-detail">
            Status: <strong style={{ textTransform: "capitalize", color: "#ffffff" }}>{summary.organization_risk_level ?? "Healthy"}</strong>
          </div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <span>Active Vulnerabilities</span>
            <AlertTriangle size={16} />
          </div>
          <div className="metric-value font-mono">{summary.active_findings ?? 0}</div>
          <div className="metric-detail">Open &amp; Reopened across targets</div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <span>Resolved Vulnerabilities</span>
            <CheckCircle2 size={16} color="var(--sev-healthy)" />
          </div>
          <div className="metric-value font-mono" style={{ color: "var(--sev-healthy)" }}>
            {summary.resolved_findings ?? 0}
          </div>
          <div className="metric-detail">Remediated via workflow</div>
        </div>

        <div className="metric-card">
          <div className="metric-card-top">
            <span>Risk Model Engine</span>
            <Activity size={16} />
          </div>
          <div className="metric-value" style={{ fontSize: "1rem" }}>risk_v2_comprehensive</div>
          <div className="metric-detail">Deterministic OWASP API mapping</div>
        </div>
      </div>

      {/* TARGET RISK DISTRIBUTION & RANKING */}
      <div className="content-panel" style={{ marginTop: "1rem" }}>
        <div className="panel-heading">
          <div>
            <h2>API Target Risk Posture</h2>
            <p>Risk distribution of all registered and authorized API assets.</p>
          </div>
          <span className="panel-count font-mono">{targets.length} ASSETS</span>
        </div>

        <div className="severity-cards-row">
          {["critical", "high", "medium", "low", "healthy"].map((lvl) => (
            <div className={`sev-card sev-card-${lvl}`} key={lvl}>
              <div className="sev-card-label">{lvl.toUpperCase()} TARGETS</div>
              <div className="sev-card-count font-mono">{targetDist[lvl] ?? 0}</div>
            </div>
          ))}
        </div>

        <div className="table-wrapper" style={{ marginTop: "14px" }}>
          <table>
            <thead>
              <tr>
                <th>Target Asset Name</th>
                <th>Base URL</th>
                <th>Environment</th>
                <th>Endpoints</th>
                <th>Risk Score</th>
                <th>Risk Level</th>
              </tr>
            </thead>
            <tbody>
              {targets.map((t) => (
                <tr
                  key={t.id}
                  onClick={() => onSelectTarget(t.id)}
                  style={{ cursor: "pointer" }}
                >
                  <td className="table-primary hover-link" title={t.name}>{t.name}</td>
                  <td className="font-mono text-muted" title={t.base_url}>{t.base_url}</td>
                  <td>
                    <span className={`env-badge env-${t.environment}`}>{t.environment}</span>
                  </td>
                  <td className="font-mono">{t.endpoint_count ?? 0}</td>
                  <td style={{ color: "var(--sev-healthy)", fontWeight: 600, fontFamily: "var(--font-mono)" }}>
                    {t.risk_score ?? 0} / 100
                  </td>
                  <td>
                    <span className={`severity severity-${t.risk_level || "healthy"}`}>
                      {t.risk_level || "healthy"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* EXPLAINABLE RISK MODEL SPECIFICATIONS */}
      <div className="content-panel" style={{ marginTop: "1rem" }}>
        <div className="panel-heading">
          <div>
            <h2>Explainable Risk Model Specifications</h2>
            <p>Mathematical transparency into deterministic scoring factors and impact curves.</p>
          </div>
        </div>

        <div className="model-spec-grid">
          <div className="spec-card">
            <h4>1. Severity Base Points</h4>
            <p style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
              Assigned from OWASP Top 10 severity mapping:
            </p>
            <ul>
              <li><strong>Critical:</strong> 10.0 base pts</li>
              <li><strong>High:</strong> 7.0 base pts</li>
              <li><strong>Medium:</strong> 4.0 base pts</li>
              <li><strong>Low:</strong> 2.0 base pts</li>
              <li><strong>Informational:</strong> 0.5 base pts</li>
            </ul>
          </div>

          <div className="spec-card">
            <h4>2. Confidence Multiplier</h4>
            <p style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
              Certainty discount applied to detection evidence:
            </p>
            <ul>
              <li><strong>High Confidence:</strong> 1.00x (Deterministic check)</li>
              <li><strong>Medium Confidence:</strong> 0.80x (Heuristic match)</li>
              <li><strong>Low Confidence:</strong> 0.50x (Indicator presence)</li>
            </ul>
          </div>

          <div className="spec-card">
            <h4>3. Exposure &amp; Environment</h4>
            <p style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
              Asset deployment weight multipliers:
            </p>
            <ul>
              <li><strong>Production:</strong> 1.25x environmental impact</li>
              <li><strong>Staging:</strong> 1.00x baseline weight</li>
              <li><strong>Development:</strong> 0.80x weight</li>
              <li><strong>Public Unauthenticated:</strong> +15% exposure penalty</li>
            </ul>
          </div>

          <div className="spec-card">
            <h4>4. Asymptotic Saturation</h4>
            <p style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
              Multi-vulnerability risk curve:
            </p>
            <p style={{ fontSize: "0.76rem", color: "var(--text-secondary)", marginTop: "6px", lineHeight: 1.45 }}>
              Scores scale smoothly from 0 to 100 with non-linear saturation. Critical exposures dominate posture, ensuring low-severity items cannot artificially saturate the portfolio risk rating.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}
