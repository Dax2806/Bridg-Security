import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  Plus,
  RefreshCw,
  Search,
  Globe,
  ShieldCheck,
  Radar,
  LoaderCircle,
  X,
  AlertCircle,
} from "lucide-react";
import { apiRequest, getActiveOrganizationId } from "../lib/api";

type Target = {
  id: string;
  organization_id: string;
  name: string;
  base_url: string;
  description?: string;
  environment: "production" | "staging" | "development";
  status: string;
  authorization_confirmed: boolean;
  created_at: string;
  endpoint_count?: number;
  risk_score?: number;
  risk_level?: string;
};

type AssessmentRunResult = {
  success: boolean;
  assessment_id: string;
  status: string;
  total_endpoints: number;
  total_findings: number;
  severity_summary: Record<string, number>;
  risk_score: number;
  risk_level: string;
  risk_model_version: string;
};

type TargetForm = {
  name: string;
  base_url: string;
  description: string;
  environment: "production" | "staging" | "development";
  authorization_confirmed: boolean;
};

const initialForm: TargetForm = {
  name: "",
  base_url: "",
  description: "",
  environment: "development",
  authorization_confirmed: false,
};

function formatDate(value?: string) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleDateString(undefined, {
    day: "2-digit",
    month: "short",
    year: "numeric",
  });
}

function getErrorMessage(error: unknown) {
  return error instanceof Error
    ? error.message
    : "An unexpected error occurred.";
}

export default function Targets({
  onAssessmentComplete,
  onSelectTarget,
}: {
  onAssessmentComplete: () => Promise<void>;
  onSelectTarget?: (targetId: string) => void;
}) {
  const [targets, setTargets] = useState<Target[]>([]);
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [discoveringId, setDiscoveringId] = useState<string | null>(null);
  const [assessingId, setAssessingId] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [search, setSearch] = useState("");
  const [environmentFilter, setEnvironmentFilter] = useState("all");

  const [form, setForm] = useState<TargetForm>(initialForm);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  // Load registered API targets
  const loadTargets = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const activeOrg = getActiveOrganizationId();
      if (!activeOrg) {
        throw new Error("Missing organization context. Check your settings.");
      }

      const result = await apiRequest<{
        success: boolean;
        targets: Target[];
      }>(
        `/targets/?organization_id=${encodeURIComponent(activeOrg)}`
      );

      setTargets(result.targets || []);
    } catch (err: unknown) {
      setError(getErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTargets();
  }, [loadTargets]);

  // Update form fields
  function updateForm<K extends keyof TargetForm>(
    key: K,
    value: TargetForm[K]
  ) {
    setForm((current) => ({
      ...current,
      [key]: value,
    }));
  }

  // Register a new API target
  async function registerTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();

    setSubmitting(true);
    setError("");
    setMessage("");

    try {
      const activeOrg = getActiveOrganizationId();
      if (!activeOrg) {
        throw new Error("Organization ID is not configured.");
      }

      if (!form.authorization_confirmed) {
        throw new Error(
          "You must confirm authorization before registering this API."
        );
      }

      const result = await apiRequest<{
        success: boolean;
        message?: string;
        target: Target;
      }>("/targets/", {
        method: "POST",
        body: JSON.stringify({
          organization_id: activeOrg,
          name: form.name.trim(),
          base_url: form.base_url.trim(),
          description: form.description.trim() || null,
          environment: form.environment,
          authorization_confirmed: true,
        }),
      });

      setTargets((current) => [
        result.target,
        ...current.filter((item) => item.id !== result.target.id),
      ]);

      setForm(initialForm);
      setShowForm(false);

      setMessage(
        result.message || `API target "${result.target.name}" registered successfully.`
      );
      void onAssessmentComplete();
    } catch (err: unknown) {
      setError(getErrorMessage(err));
    } finally {
      setSubmitting(false);
    }
  }

  // Discover API endpoints using the registered OpenAPI target
  async function discoverTarget(target: Target) {
    setDiscoveringId(target.id);
    setError("");
    setMessage("");

    try {
      const result = await apiRequest<{
        success?: boolean;
        message?: string;
        attempts?: Array<{ url?: string; status?: string; reason?: string; http_status?: number }>;
        total_endpoints?: number;
        endpoints_discovered?: number;
        endpoints_saved?: number;
        endpoint_count?: number;
      }>(
        `/discovery/targets/${target.id}/openapi`,
        {
          method: "POST",
        }
      );

      if (result.success === false) {
        const detailedReason = result.attempts?.find((a) => a.reason)?.reason;
        throw new Error(
          detailedReason
            ? `${result.message || "No valid OpenAPI specification was discovered."} (${detailedReason})`
            : result.message || "No valid OpenAPI specification was discovered."
        );
      }

      const discoveredCount =
        result.total_endpoints ??
        result.endpoints_discovered ??
        result.endpoints_saved ??
        result.endpoint_count;

      setMessage(
        typeof discoveredCount === "number"
          ? `Discovery completed. ${discoveredCount} endpoints discovered for ${target.name}.`
          : `Discovery request completed for ${target.name}.`
      );
      await onAssessmentComplete();
      void loadTargets();
    } catch (err: unknown) {
      setError(
        `Discovery failed for ${target.name}: ${getErrorMessage(err)}`
      );
    } finally {
      setDiscoveringId(null);
    }
  }

  // Run passive security assessment for an authorized target
  async function runAssessment(target: Target) {
    setAssessingId(target.id);
    setError("");
    setMessage("");

    try {
      const activeOrg = getActiveOrganizationId();
      if (!activeOrg) {
        throw new Error("Organization ID is not configured.");
      }

      const result = await apiRequest<AssessmentRunResult>(
        `/assessments/targets/${target.id}/run`,
        {
          method: "POST",
          body: JSON.stringify({
            organization_id: activeOrg,
            assessment_config: {},
          }),
        }
      );

      if (!result.success || result.status !== "completed") {
        throw new Error("Assessment did not complete successfully.");
      }

      setMessage(
        `Assessment completed for ${target.name}. ${result.total_endpoints} endpoints analyzed, ${result.total_findings} findings detected. Risk score: ${result.risk_score}/100 (${result.risk_level}).`
      );

      await onAssessmentComplete();
      void loadTargets();
    } catch (err: unknown) {
      setError(
        `Assessment failed for ${target.name}: ${getErrorMessage(err)}`
      );
    } finally {
      setAssessingId(null);
    }
  }

  // Search and environment filtering
  const filteredTargets = targets.filter((target) => {
    const query = search.toLowerCase();

    const matchesSearch =
      target.name.toLowerCase().includes(query) ||
      target.base_url.toLowerCase().includes(query) ||
      (target.description || "").toLowerCase().includes(query);

    const matchesEnvironment =
      environmentFilter === "all" ||
      target.environment === environmentFilter;

    return matchesSearch && matchesEnvironment;
  });

  const productionCount = targets.filter(
    (item) => item.environment === "production"
  ).length;

  const stagingCount = targets.filter(
    (item) => item.environment === "staging"
  ).length;

  const developmentCount = targets.filter(
    (item) => item.environment === "development"
  ).length;

  return (
    <div className="page-content">
      {/* TARGET SUMMARY */}
      <div className="targets-summary">
        <div className="targets-summary-card">
          <span className="eyebrow">REGISTERED ASSETS</span>
          <strong>{targets.length}</strong>
          <span>Authorized API targets</span>
        </div>

        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-critical)" }}>PRODUCTION</span>
          <strong style={{ color: "var(--sev-critical)" }}>{productionCount}</strong>
          <span>Live customer endpoints</span>
        </div>

        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-high)" }}>STAGING</span>
          <strong style={{ color: "var(--sev-high)" }}>{stagingCount}</strong>
          <span>Pre-release environments</span>
        </div>

        <div className="targets-summary-card">
          <span className="eyebrow" style={{ color: "var(--sev-low)" }}>DEVELOPMENT</span>
          <strong style={{ color: "var(--sev-low)" }}>{developmentCount}</strong>
          <span>Internal test surfaces</span>
        </div>
      </div>

      {/* TARGET MANAGEMENT PANEL */}
      <section className="content-panel">
        <div className="targets-toolbar">
          <div>
            <span className="eyebrow">API ASSET MANAGEMENT</span>
            <h3>Authorized API Targets</h3>
            <p className="targets-subtitle">
              Manage the registered API surfaces authorized for attack surface mapping and OWASP audits.
            </p>
          </div>

          <div className="targets-actions">
            <button
              type="button"
              className="secondary-button"
              onClick={() => void loadTargets()}
              disabled={loading}
              title="Refresh targets list"
            >
              <RefreshCw size={14} className={loading ? "spin" : ""} />
              Refresh
            </button>

            <button
              type="button"
              className="primary-button"
              onClick={() => {
                setError("");
                setMessage("");
                setShowForm((current) => !current);
              }}
            >
              {showForm ? <X size={15} /> : <Plus size={15} />}
              {showForm ? "Cancel" : "Register Target"}
            </button>
          </div>
        </div>

        {/* ERROR MESSAGE */}
        {error && (
          <div className="alert-banner alert-danger">
            <AlertCircle size={15} />
            <span>{error}</span>
            <button
              type="button"
              onClick={() => setError("")}
              aria-label="Dismiss error"
              style={{ marginLeft: "auto" }}
            >
              <X size={15} />
            </button>
          </div>
        )}

        {/* SUCCESS MESSAGE */}
        {message && (
          <div className="alert-banner alert-success">
            <ShieldCheck size={15} />
            <span>{message}</span>
            <button
              type="button"
              onClick={() => setMessage("")}
              aria-label="Dismiss message"
              style={{ marginLeft: "auto" }}
            >
              <X size={15} />
            </button>
          </div>
        )}

        {/* ADD TARGET FORM */}
        {showForm && (
          <form className="target-form" onSubmit={registerTarget}>
            <div className="target-form-heading">
              <div>
                <span className="eyebrow">NEW ASSET</span>
                <h3>Register Authorized API Target</h3>
              </div>
              <span className="form-required">* Required fields</span>
            </div>

            <div className="target-form-grid">
              <div className="target-field">
                <label htmlFor="target-name">Target Name *</label>
                <input
                  id="target-name"
                  type="text"
                  value={form.name}
                  onChange={(event) => updateForm("name", event.target.value)}
                  placeholder="e.g. Payments Gateway API"
                  minLength={2}
                  maxLength={100}
                  required
                />
              </div>

              <div className="target-field">
                <label htmlFor="target-url">Base URL *</label>
                <input
                  id="target-url"
                  type="url"
                  value={form.base_url}
                  onChange={(event) => updateForm("base_url", event.target.value)}
                  placeholder="https://api.example.com"
                  required
                />
              </div>

              <div className="target-field">
                <label htmlFor="target-environment">Environment *</label>
                <select
                  id="target-environment"
                  value={form.environment}
                  onChange={(event) =>
                    updateForm(
                      "environment",
                      event.target.value as TargetForm["environment"]
                    )
                  }
                >
                  <option value="production">Production</option>
                  <option value="staging">Staging</option>
                  <option value="development">Development</option>
                </select>
              </div>

              <div className="target-field">
                <label htmlFor="target-description">Description</label>
                <input
                  id="target-description"
                  type="text"
                  value={form.description}
                  onChange={(event) => updateForm("description", event.target.value)}
                  placeholder="Service purpose and scope..."
                  maxLength={500}
                />
              </div>
            </div>

            {/* AUTHORIZATION CONFIRMATION */}
            <label className="authorization-check">
              <input
                type="checkbox"
                checked={form.authorization_confirmed}
                onChange={(event) =>
                  updateForm("authorization_confirmed", event.target.checked)
                }
                required
              />
              <span>
                <strong>
                  I confirm that our organization owns or has explicit authorization to assess this target.
                </strong>
                <small>
                  Registration establishes tenant boundary mapping. Passive analysis is performed according to OWASP guidelines.
                </small>
              </span>
            </label>

            <div className="target-form-footer">
              <button
                type="button"
                className="secondary-button"
                onClick={() => {
                  setShowForm(false);
                  setForm(initialForm);
                  setError("");
                }}
              >
                Cancel
              </button>

              <button
                type="submit"
                className="primary-button"
                disabled={submitting}
              >
                {submitting ? (
                  <LoaderCircle size={15} className="spin" />
                ) : (
                  <Plus size={15} />
                )}
                {submitting ? "Registering..." : "Confirm & Register"}
              </button>
            </div>
          </form>
        )}

        {/* SEARCH AND FILTERS */}
        <div className="targets-list-toolbar">
          <div className="filter-group" style={{ flex: 1, minWidth: 240 }}>
            <Search size={15} />
            <input
              type="text"
              placeholder="Search targets by name, URL, or description..."
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>

          <select
            value={environmentFilter}
            onChange={(event) => setEnvironmentFilter(event.target.value)}
            aria-label="Filter by environment"
          >
            <option value="all">All environments</option>
            <option value="production">Production</option>
            <option value="staging">Staging</option>
            <option value="development">Development</option>
          </select>

          <span className="panel-count font-mono">
            {filteredTargets.length} TARGETS
          </span>
        </div>

        {/* TARGET LIST */}
        {loading ? (
          <div className="page-loading">
            <LoaderCircle size={20} className="spin" />
            <span>Loading registered API targets...</span>
          </div>
        ) : filteredTargets.length === 0 ? (
          <div className="empty-state">
            <div className="empty-state-icon">
              <Globe size={20} />
            </div>
            <h3>
              {targets.length === 0
                ? "No API targets registered"
                : "No matching targets"}
            </h3>
            <p>
              {targets.length === 0
                ? "Register an authorized API target to begin continuous OpenAPI discovery and vulnerability assessments."
                : "Try adjusting your search criteria or environment filter."}
            </p>
            {targets.length === 0 && (
              <button
                type="button"
                className="primary-button"
                onClick={() => setShowForm(true)}
                style={{ marginTop: "1rem" }}
              >
                <Plus size={15} /> Register First Target
              </button>
            )}
          </div>
        ) : (
          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>API Target Asset</th>
                  <th>Environment</th>
                  <th>Endpoints</th>
                  <th>Risk</th>
                  <th>Status</th>
                  <th>Registered</th>
                  <th>Authorization</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredTargets.map((target) => (
                  <tr key={target.id}>
                    <td>
                      <div
                        className="target-name-cell"
                        onClick={() => onSelectTarget?.(target.id)}
                        style={{ cursor: onSelectTarget ? "pointer" : "default" }}
                      >
                        <div className="target-icon">
                          <Globe size={15} />
                        </div>
                        <div style={{ minWidth: 0 }}>
                          <strong className="hover-link" title={target.name}>{target.name}</strong>
                          <span title={target.base_url}>{target.base_url}</span>
                        </div>
                      </div>
                    </td>

                    <td>
                      <span className={`env-badge env-${target.environment}`}>
                        {target.environment}
                      </span>
                    </td>

                    <td className="font-mono">
                      {target.endpoint_count ?? 0}
                    </td>

                    <td>
                      <span className={`severity severity-${(target.risk_level || "healthy").toLowerCase()}`}>
                        {target.risk_score != null ? `${target.risk_score} · ${target.risk_level || "healthy"}` : "healthy"}
                      </span>
                    </td>

                    <td>
                      <span className="target-status">
                        <i />
                        {target.status || "active"}
                      </span>
                    </td>

                    <td className="date-cell">
                      {formatDate(target.created_at)}
                    </td>

                    <td>
                      {target.authorization_confirmed ? (
                        <span className="authorization-valid">
                          <ShieldCheck size={14} /> Confirmed
                        </span>
                      ) : (
                        <span className="authorization-missing">Not confirmed</span>
                      )}
                    </td>

                    <td>
                      <div className="target-action-buttons">
                        {onSelectTarget && (
                          <button
                            type="button"
                            className="secondary-button"
                            style={{ padding: "4px 8px", fontSize: "0.76rem" }}
                            onClick={() => onSelectTarget(target.id)}
                          >
                            Details
                          </button>
                        )}
                        <button
                          type="button"
                          className="discover-button"
                          disabled={
                            !target.authorization_confirmed ||
                            discoveringId === target.id ||
                            assessingId === target.id
                          }
                          onClick={() => void discoverTarget(target)}
                          title="Run OpenAPI Discovery"
                        >
                          {discoveringId === target.id ? (
                            <LoaderCircle size={13} className="spin" />
                          ) : (
                            <Radar size={13} />
                          )}
                          {discoveringId === target.id ? "Discovering..." : "Discover"}
                        </button>

                        <button
                          type="button"
                          className="assessment-button"
                          disabled={
                            !target.authorization_confirmed ||
                            assessingId === target.id ||
                            discoveringId === target.id
                          }
                          onClick={() => void runAssessment(target)}
                          title="Run Security Assessment"
                        >
                          {assessingId === target.id ? (
                            <LoaderCircle size={13} className="spin" />
                          ) : (
                            <ShieldCheck size={13} />
                          )}
                          {assessingId === target.id ? "Assessing..." : "Run Audit"}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SECURITY NOTICE */}
      <div className="targets-note">
        <ShieldCheck size={14} />
        <span>
          Discovery uses registered OpenAPI 3.0 &amp; Swagger schemas. Zero intrusive payloads are delivered without explicit scan initiation.
        </span>
      </div>
    </div>
  );
}
