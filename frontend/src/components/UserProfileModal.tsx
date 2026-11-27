import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { X, LogOut, LoaderCircle, CheckCircle2, AlertTriangle } from "lucide-react";
import { apiRequest } from "../lib/api";

type UserProfileModalProps = {
  onClose: () => void;
  onSignOut: () => void;
};

export default function UserProfileModal({
  onClose,
  onSignOut,
}: UserProfileModalProps) {
  const [profile, setProfile] = useState<any>(null);
  const [fullName, setFullName] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    async function loadProfile() {
      setLoading(true);
      try {
        const res = await apiRequest<any>("/auth/profile");
        setProfile(res.profile || {});
        setFullName(res.profile?.full_name || "");
      } catch (err: any) {
        setError(err.message || "Failed to load account profile.");
      } finally {
        setLoading(false);
      }
    }
    loadProfile();
  }, []);

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError("");
    setMessage("");

    try {
      await apiRequest("/auth/profile", {
        method: "PATCH",
        body: JSON.stringify({ full_name: fullName }),
      });
      setMessage("Profile name updated successfully.");
    } catch (err: any) {
      setError(err.message || "Failed to update profile.");
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h2>User Profile &amp; Session</h2>
          <button className="icon-button" onClick={onClose} aria-label="Close modal">
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleSave}>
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

            {loading ? (
              <div className="page-loading">
                <LoaderCircle size={20} className="spin" />
                <span>Loading account profile...</span>
              </div>
            ) : (
              <>
                <div className="form-group">
                  <label>Email Address</label>
                  <input
                    type="email"
                    value={profile?.email || ""}
                    disabled
                    className="disabled-input"
                  />
                </div>

                <div className="form-group">
                  <label>Full Name</label>
                  <input
                    type="text"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Security Analyst Name"
                    required
                  />
                </div>

                <div className="form-group">
                  <label>User Identifier (UUID)</label>
                  <input
                    type="text"
                    value={profile?.id || ""}
                    disabled
                    className="disabled-input font-mono"
                    style={{ fontSize: "0.72rem" }}
                  />
                </div>
              </>
            )}
          </div>

          <div className="modal-footer" style={{ justifyContent: "space-between" }}>
            <button
              type="button"
              className="danger-button"
              onClick={onSignOut}
            >
              <LogOut size={14} /> Sign Out
            </button>
            <div style={{ display: "flex", gap: "8px" }}>
              <button type="button" className="secondary-button" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="primary-button" disabled={saving || loading}>
                {saving ? <LoaderCircle size={14} className="spin" /> : "Save Profile"}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
