import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  Building2,
  Plus,
  Check,
  LoaderCircle,
  X,
  Shield,
  AlertTriangle,
  CheckCircle2,
  Users,
  Settings as SettingsIcon,
  Lock,
} from "lucide-react";
import {
  apiRequest,
  getActiveOrganizationId,
  setActiveOrganizationId,
} from "../lib/api";

type OrganizationSettingsProps = {
  initialTab?: "organization" | "team_members" | "settings";
  onOrganizationSwitched?: () => void;
};

export default function OrganizationSettings({
  initialTab = "organization",
  onOrganizationSwitched,
}: OrganizationSettingsProps) {
  const [activeTab, setActiveTab] = useState<"organization" | "team_members" | "settings">(initialTab);
  const [currentOrgId, setCurrentOrgId] = useState<string>(getActiveOrganizationId());
  const [organizations, setOrganizations] = useState<any[]>([]);
  const [org, setOrg] = useState<any>(null);
  const [members, setMembers] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  // Create Organization Form State
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newOrgName, setNewOrgName] = useState("");
  const [newOrgSlug, setNewOrgSlug] = useState("");
  const [creating, setCreating] = useState(false);

  // Member Role Management State
  const [selectedMember, setSelectedMember] = useState<any>(null);
  const [newRole, setNewRole] = useState("analyst");
  const [updating, setUpdating] = useState(false);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  async function loadData(targetOrgId?: string) {
    const activeId = targetOrgId || getActiveOrganizationId();
    setCurrentOrgId(activeId);
    setLoading(true);
    setError("");

    try {
      // 1. Fetch all organizations user belongs to
      try {
        const allOrgsRes = await apiRequest<any>("/organizations/");
        setOrganizations(allOrgsRes.organizations || []);
      } catch {
        setOrganizations([]);
      }

      // 2. Fetch active organization details
      if (activeId) {
        const orgRes = await apiRequest<any>(`/organizations/${activeId}`);
        setOrg(orgRes.organization);
        if (orgRes.organization?.name) {
          try {
            localStorage.setItem("bridg_active_org_name", orgRes.organization.name);
          } catch {}
        }

        const memRes = await apiRequest<any>(`/organizations/${activeId}/members`);
        setMembers(memRes.members || []);
      }
    } catch (err: any) {
      setError(err.message || "Failed to load organization workspace.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadData();
  }, []);

  function handleSwitchOrg(orgId: string, orgName?: string) {
    setActiveOrganizationId(orgId, orgName);
    setCurrentOrgId(orgId);
    setMessage(`Switched active organization to ${orgName || "selected workspace"}.`);
    void loadData(orgId);
    if (onOrganizationSwitched) {
      onOrganizationSwitched();
    }
  }

  async function handleCreateOrg(e: FormEvent) {
    e.preventDefault();
    if (!newOrgName.trim() || !newOrgSlug.trim()) {
      setError("Organization name and slug are required.");
      return;
    }

    setCreating(true);
    setError("");
    setMessage("");

    try {
      const res = await apiRequest<any>("/organizations/", {
        method: "POST",
        body: JSON.stringify({
          name: newOrgName.trim(),
          slug: newOrgSlug.trim().toLowerCase().replace(/[^a-z0-9-_]/g, "-"),
        }),
      });

      const createdId = res.organization_id;
      setMessage(`Organization "${newOrgName}" created successfully.`);
      setShowCreateModal(false);
      setNewOrgName("");
      setNewOrgSlug("");

      // Switch to newly created organization
      if (createdId) {
        handleSwitchOrg(createdId, newOrgName.trim());
      } else {
        await loadData();
      }
    } catch (err: any) {
      setError(err.message || "Failed to create organization.");
    } finally {
      setCreating(false);
    }
  }

  async function handleRoleUpdate(e: FormEvent) {
    e.preventDefault();
    if (!selectedMember || !currentOrgId) return;
    setUpdating(true);
    setError("");
    setMessage("");

    try {
      await apiRequest(`/organizations/${currentOrgId}/members/${selectedMember.user_id}`, {
        method: "PATCH",
        body: JSON.stringify({ role: newRole }),
      });
      setMessage("Member role updated successfully.");
      setSelectedMember(null);
      await loadData(currentOrgId);
    } catch (err: any) {
      setError(err.message || "Failed to update member role.");
    } finally {
      setUpdating(false);
    }
  }

  if (loading) {
    return (
      <div className="page-loading">
        <LoaderCircle size={20} className="spin" />
        <span>Loading administration workspace...</span>
      </div>
    );
  }

  return (
    <div className="page-content">
      {/* HEADER */}
      <div className="panel-heading" style={{ marginBottom: "1rem" }}>
        <div>
          <h1>Administration &amp; Tenant Workspace</h1>
          <p>Manage workspace boundaries, multi-tenant isolation, and team role-based access control.</p>
        </div>
        <button
          className="primary-button"
          onClick={() => setShowCreateModal(true)}
        >
          <Plus size={15} /> Create Organization
        </button>
      </div>

      {/* SEGMENTED TAB NAVIGATION */}
      <div className="compare-tabs">
        <button
          className={`compare-tab ${activeTab === "organization" ? "active" : ""}`}
          onClick={() => setActiveTab("organization")}
        >
          <Building2 size={13} style={{ display: "inline", marginRight: 5 }} />
          Organizations ({organizations.length})
        </button>
        <button
          className={`compare-tab ${activeTab === "team_members" ? "active" : ""}`}
          onClick={() => setActiveTab("team_members")}
        >
          <Users size={13} style={{ display: "inline", marginRight: 5 }} />
          Team Members ({members.length})
        </button>
        <button
          className={`compare-tab ${activeTab === "settings" ? "active" : ""}`}
          onClick={() => setActiveTab("settings")}
        >
          <SettingsIcon size={13} style={{ display: "inline", marginRight: 5 }} />
          Tenant Settings
        </button>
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

      {/* TAB 1: ORGANIZATIONS */}
      {activeTab === "organization" && (
        <>
          <div className="content-panel" style={{ marginBottom: "1rem" }}>
            <div className="panel-heading">
              <div>
                <h2>Your Organizations ({organizations.length})</h2>
                <p>Switch between organizations you own or have membership access to.</p>
              </div>
            </div>

            {organizations.length === 0 ? (
              <div style={{ color: "var(--text-muted)", fontSize: "0.82rem", padding: "12px 0" }}>
                No additional organizations found. Create a new organization above.
              </div>
            ) : (
              <div className="table-wrapper">
                <table>
                  <thead>
                    <tr>
                      <th>Organization Name</th>
                      <th>Tenant Slug</th>
                      <th>Organization ID</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {organizations.map((o) => {
                      const isActive = o.id === currentOrgId;
                      return (
                        <tr
                          key={o.id}
                          style={{
                            background: isActive ? "rgba(255, 255, 255, 0.03)" : undefined,
                          }}
                        >
                          <td>
                            <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                              <Building2 size={15} color={isActive ? "#ffffff" : "var(--text-muted)"} />
                              <strong style={{ color: isActive ? "#ffffff" : "var(--text-secondary)" }}>
                                {o.name}
                              </strong>
                            </div>
                          </td>
                          <td className="font-mono text-muted" title={o.slug}>{o.slug}</td>
                          <td className="font-mono text-muted" style={{ fontSize: "0.72rem" }} title={o.id}>
                            {o.id}
                          </td>
                          <td>
                            {isActive ? (
                              <span
                                className="status status-confirmed"
                                style={{ display: "inline-flex", alignItems: "center", gap: "4px" }}
                              >
                                <Check size={12} /> Active Tenant
                              </span>
                            ) : (
                              <span className="status status-open">Member</span>
                            )}
                          </td>
                          <td>
                            {isActive ? (
                              <span style={{ fontSize: "0.76rem", color: "var(--sev-healthy)", fontWeight: 500 }}>
                                Current Workspace
                              </span>
                            ) : (
                              <button
                                className="secondary-button"
                                onClick={() => handleSwitchOrg(o.id, o.name)}
                                style={{ padding: "4px 10px", fontSize: "0.76rem" }}
                              >
                                Switch To
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {org && (
            <div className="content-panel">
              <div className="panel-heading">
                <div>
                  <h2>Active Organization Profile: {org.name}</h2>
                  <p>Canonical tenant boundaries enforced by PostgreSQL Row Level Security.</p>
                </div>
              </div>
              <div className="org-profile-grid">
                <div className="org-field">
                  <span className="org-label">Organization Name</span>
                  <span className="org-value font-mono">{org.name}</span>
                </div>
                <div className="org-field">
                  <span className="org-label">Tenant Slug</span>
                  <span className="org-value font-mono">{org.slug}</span>
                </div>
                <div className="org-field">
                  <span className="org-label">Organization ID</span>
                  <span className="org-value font-mono" style={{ fontSize: "0.74rem" }}>
                    {org.id}
                  </span>
                </div>
                <div className="org-field">
                  <span className="org-label">Created Date</span>
                  <span className="org-value font-mono" style={{ fontSize: "0.78rem" }}>
                    {org.created_at ? new Date(org.created_at).toLocaleDateString() : "—"}
                  </span>
                </div>
              </div>
            </div>
          )}
        </>
      )}

      {/* TAB 2: TEAM MEMBERS */}
      {activeTab === "team_members" && (
        <div className="content-panel">
          <div className="panel-heading">
            <div>
              <h2>Active Tenant Members ({members.length})</h2>
              <p>Users authorized to access API targets, assessments, and findings in this tenant.</p>
            </div>
          </div>

          <div className="table-wrapper">
            <table>
              <thead>
                <tr>
                  <th>User Account</th>
                  <th>Role Tier</th>
                  <th>Joined Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {members.map((m) => (
                  <tr key={m.id || m.user_id}>
                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: "8px" }}>
                        <div className="user-avatar" style={{ width: 24, height: 24, fontSize: "0.7rem" }}>
                          {(m.profile?.full_name?.[0] || m.user_id?.[0] || "U").toUpperCase()}
                        </div>
                        <div>
                          <div className="table-primary">{m.profile?.full_name || "Platform Member"}</div>
                          <div className="font-mono text-muted" style={{ fontSize: "0.72rem" }}>
                            {m.user_id}
                          </div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <span className="status status-confirmed" style={{ textTransform: "capitalize" }}>
                        <Shield size={11} style={{ marginRight: 4, display: "inline" }} />
                        {m.role}
                      </span>
                    </td>
                    <td className="date-cell">
                      {m.created_at ? new Date(m.created_at).toLocaleDateString() : "—"}
                    </td>
                    <td>
                      <button
                        className="secondary-button"
                        onClick={() => {
                          setSelectedMember(m);
                          setNewRole(m.role || "analyst");
                        }}
                        style={{ padding: "4px 8px", fontSize: "0.76rem" }}
                      >
                        Change Role
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: SETTINGS */}
      {activeTab === "settings" && org && (
        <div className="content-panel">
          <div className="panel-heading">
            <div>
              <h2>Tenant Security &amp; Access Controls</h2>
              <p>Cryptographic boundaries and policy enforcement for {org.name}.</p>
            </div>
          </div>

          <div className="model-spec-grid">
            <div className="spec-card">
              <h4>Row Level Security (RLS)</h4>
              <p style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginTop: "4px" }}>
                Active on PostgreSQL tables: <code>targets</code>, <code>endpoints</code>, <code>assessments</code>, <code>findings</code>, and <code>audit_logs</code>.
              </p>
              <div style={{ marginTop: "8px", display: "inline-flex", alignItems: "center", gap: "5px", color: "var(--sev-healthy)", fontSize: "0.75rem", fontWeight: 600 }}>
                <CheckCircle2 size={13} /> Enforced Globally
              </div>
            </div>

            <div className="spec-card">
              <h4>Tenant Key Identifier</h4>
              <p style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginTop: "4px" }}>
                Canonical UUID passed via authenticated bearer token header:
              </p>
              <code className="font-mono" style={{ fontSize: "0.74rem", display: "block", marginTop: "6px", color: "#ffffff" }}>
                {org.id}
              </code>
            </div>

            <div className="spec-card">
              <h4>Audit Log Retention</h4>
              <p style={{ fontSize: "0.78rem", color: "var(--text-secondary)", marginTop: "4px" }}>
                Immutable write-only event stream tracking administrative, assessment, and finding lifecycle events.
              </p>
              <div style={{ marginTop: "8px", display: "inline-flex", alignItems: "center", gap: "5px", color: "#60a5fa", fontSize: "0.75rem", fontWeight: 600 }}>
                <Lock size={13} /> Immutable Compliance
              </div>
            </div>
          </div>
        </div>
      )}

      {/* CREATE ORGANIZATION MODAL */}
      {showCreateModal && (
        <div className="modal-overlay" onClick={() => setShowCreateModal(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Create New Organization Tenant</h2>
              <button className="icon-button" onClick={() => setShowCreateModal(false)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleCreateOrg}>
              <div className="modal-body">
                <p style={{ color: "var(--text-muted)", fontSize: "0.82rem", marginBottom: "14px" }}>
                  Create an isolated tenant workspace for your security team or client. You will automatically be assigned as Owner.
                </p>
                <div className="form-group">
                  <label>Organization Name</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. Acme Corporation"
                    value={newOrgName}
                    onChange={(e) => {
                      setNewOrgName(e.target.value);
                      if (!newOrgSlug) {
                        setNewOrgSlug(e.target.value.toLowerCase().replace(/[^a-z0-9]/g, "-"));
                      }
                    }}
                  />
                </div>
                <div className="form-group">
                  <label>Tenant Slug</label>
                  <input
                    type="text"
                    required
                    placeholder="e.g. acme-corporation"
                    value={newOrgSlug}
                    onChange={(e) => setNewOrgSlug(e.target.value.toLowerCase().replace(/[^a-z0-9-_]/g, "-"))}
                  />
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="secondary-button" onClick={() => setShowCreateModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="primary-button" disabled={creating}>
                  {creating ? <LoaderCircle size={14} className="spin" /> : "Create & Switch"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* EDIT ROLE MODAL */}
      {selectedMember && (
        <div className="modal-overlay" onClick={() => setSelectedMember(null)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2>Change Member Role</h2>
              <button className="icon-button" onClick={() => setSelectedMember(null)}>
                <X size={16} />
              </button>
            </div>
            <form onSubmit={handleRoleUpdate}>
              <div className="modal-body">
                <p style={{ color: "var(--text-muted)", fontSize: "0.8rem", marginBottom: "12px" }}>
                  User ID: <code className="font-mono">{selectedMember.user_id}</code>
                </p>
                <div className="form-group">
                  <label>Assign Role Tier</label>
                  <select
                    value={newRole}
                    onChange={(e) => setNewRole(e.target.value)}
                  >
                    <option value="owner">Owner (Full administrative permissions)</option>
                    <option value="admin">Admin (Manage targets, scans, and members)</option>
                    <option value="analyst">Analyst (Run scans and triage findings)</option>
                    <option value="auditor">Auditor (Read-only compliance reporting)</option>
                  </select>
                </div>
              </div>
              <div className="modal-footer">
                <button type="button" className="secondary-button" onClick={() => setSelectedMember(null)}>
                  Cancel
                </button>
                <button type="submit" className="primary-button" disabled={updating}>
                  {updating ? <LoaderCircle size={14} className="spin" /> : "Save Role"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
