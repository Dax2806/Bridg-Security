import { supabase } from "./supabase";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000/api/v1";

function extractErrorMessage(body: any, fallback: string): string {
  const detail = body?.detail;
  if (typeof detail === "string" && detail.trim()) {
    return detail;
  }
  if (Array.isArray(detail) && detail.length > 0) {
    const messages = detail
      .map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object") {
          const loc = Array.isArray(item.loc) ? item.loc.slice(1).join(".") : "";
          const msg = item.msg || JSON.stringify(item);
          return loc ? `${loc}: ${msg}` : msg;
        }
        return String(item);
      })
      .filter(Boolean);
    if (messages.length > 0) {
      return messages.join("; ");
    }
  }
  if (detail && typeof detail === "object") {
    return detail.message || JSON.stringify(detail);
  }
  if (typeof body?.message === "string" && body.message.trim()) {
    return body.message;
  }
  return fallback;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const {
    data: { session },
    error: sessionError,
  } = await supabase.auth.getSession();

  if (sessionError || !session?.access_token) {
    throw new Error("Your session has expired. Please sign in again.");
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${session.access_token}`,
      ...options.headers,
    },
  });

  if (response.status === 401) {
    throw new Error("Authentication expired. Please sign in again.");
  }

  const body = await response.json().catch(() => null);

  if (!response.ok) {
    throw new Error(
      extractErrorMessage(body, `API request failed with status ${response.status}`),
    );
  }

  return body as T;
}

export async function apiDownload(
  path: string,
  defaultFilename: string,
): Promise<void> {
  const {
    data: { session },
    error: sessionError,
  } = await supabase.auth.getSession();

  if (sessionError || !session?.access_token) {
    throw new Error("Your session has expired. Please sign in again.");
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    headers: {
      Authorization: `Bearer ${session.access_token}`,
    },
  });

  if (!response.ok) {
    const errorBody = await response.json().catch(() => null);
    throw new Error(
      extractErrorMessage(errorBody, `Download failed with status ${response.status}`),
    );
  }

  const blob = await response.blob();
  const url = window.URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = defaultFilename;
  document.body.appendChild(a);
  a.click();
  window.URL.revokeObjectURL(url);
  document.body.removeChild(a);
}

const DEFAULT_ORG_ID = (import.meta.env.VITE_ORGANIZATION_ID as string) || "";

export function getActiveOrganizationId(): string {
  try {
    return localStorage.getItem("bridg_active_org_id") || DEFAULT_ORG_ID;
  } catch {
    return DEFAULT_ORG_ID;
  }
}

export function getActiveOrganizationName(): string {
  try {
    return localStorage.getItem("bridg_active_org_name") || "";
  } catch {
    return "";
  }
}

export function setActiveOrganizationId(orgId: string, orgName?: string): void {
  try {
    localStorage.setItem("bridg_active_org_id", orgId);
    if (orgName) {
      localStorage.setItem("bridg_active_org_name", orgName);
    }
  } catch {}
  organizationId = orgId;
  if (typeof window !== "undefined") {
    window.dispatchEvent(
      new CustomEvent("bridg_org_changed", { detail: { id: orgId, name: orgName } })
    );
  }
}

export let organizationId = getActiveOrganizationId();
