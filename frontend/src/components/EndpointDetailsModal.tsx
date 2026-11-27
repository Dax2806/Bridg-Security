import { X, Lock, Unlock, Clock, FileCode, Tag } from "lucide-react";

type EndpointDetailsModalProps = {
  endpoint: any;
  onClose: () => void;
};

export default function EndpointDetailsModal({
  endpoint,
  onClose,
}: EndpointDetailsModalProps) {
  if (!endpoint) return null;

  const parameters = Array.isArray(endpoint.parameters) ? endpoint.parameters : [];

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-dialog modal-large" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div className="endpoint-modal-title">
            <span className={`method-badge method-${(endpoint.method || "GET").toLowerCase()}`}>
              {endpoint.method}
            </span>
            <span className="font-mono endpoint-modal-path">{endpoint.path}</span>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close modal">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {/* METADATA BAR */}
          <div className="endpoint-meta-bar">
            <div className="meta-pill">
              {endpoint.auth_required === true ? (
                <>
                  <Lock size={12} color="var(--sev-healthy)" /> <span>Authentication Required</span>
                </>
              ) : endpoint.auth_required === false ? (
                <>
                  <Unlock size={12} color="var(--sev-critical)" /> <span style={{ color: "var(--sev-critical)" }}>Public (No Auth)</span>
                </>
              ) : (
                <span>Auth: Unspecified</span>
              )}
            </div>

            {endpoint.operation_id && (
              <div className="meta-pill font-mono">op: {endpoint.operation_id}</div>
            )}

            <div className="meta-pill">
              <Clock size={12} /> Last Seen:{" "}
              {endpoint.last_seen_at ? new Date(endpoint.last_seen_at).toLocaleDateString() : "—"}
            </div>
          </div>

          {/* SUMMARY */}
          {endpoint.summary && (
            <div className="endpoint-section">
              <h4>Summary</h4>
              <p>{endpoint.summary}</p>
            </div>
          )}

          {/* DESCRIPTION */}
          {endpoint.description && (
            <div className="endpoint-section">
              <h4>Description</h4>
              <p>{endpoint.description}</p>
            </div>
          )}

          {/* TAGS */}
          {Array.isArray(endpoint.tags) && endpoint.tags.length > 0 && (
            <div className="endpoint-section">
              <h4>Route Tags</h4>
              <div className="tags-row">
                {endpoint.tags.map((tag: string, idx: number) => (
                  <span className="tag-pill" key={idx}>
                    <Tag size={10} /> {tag}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* PARAMETERS SECTION */}
          <div className="endpoint-section">
            <h4>Request Parameters ({parameters.length})</h4>
            {parameters.length === 0 ? (
              <p style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>
                No explicit parameters declared in OpenAPI specification.
              </p>
            ) : (
              <div className="table-wrapper mini-table">
                <table>
                  <thead>
                    <tr>
                      <th>Parameter Name</th>
                      <th>Location</th>
                      <th>Type</th>
                      <th>Required</th>
                      <th>Description</th>
                    </tr>
                  </thead>
                  <tbody>
                    {parameters.map((param: any, idx: number) => (
                      <tr key={idx}>
                        <td className="font-mono table-primary">{param.name}</td>
                        <td>
                          <span className="location-badge">{param.in}</span>
                        </td>
                        <td className="font-mono text-muted">{param.schema?.type || param.type || "string"}</td>
                        <td>
                          {param.required ? (
                            <span style={{ color: "var(--sev-critical)", fontWeight: 600 }}>Yes</span>
                          ) : (
                            <span style={{ color: "var(--text-muted)" }}>No</span>
                          )}
                        </td>
                        <td style={{ color: "var(--text-muted)", fontSize: "0.78rem" }}>
                          {param.description || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* REQUEST SCHEMA */}
          {endpoint.request_schema && (
            <div className="endpoint-section">
              <h4>
                <FileCode size={13} /> Request Body JSON Schema
              </h4>
              <pre className="schema-viewer">
                {JSON.stringify(endpoint.request_schema, null, 2)}
              </pre>
            </div>
          )}

          {/* RESPONSE SCHEMA */}
          {endpoint.response_schema && (
            <div className="endpoint-section">
              <h4>
                <FileCode size={13} /> Response Body JSON Schema
              </h4>
              <pre className="schema-viewer">
                {JSON.stringify(endpoint.response_schema, null, 2)}
              </pre>
            </div>
          )}
        </div>

        <div className="modal-footer">
          <button className="primary-button" onClick={onClose}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}
