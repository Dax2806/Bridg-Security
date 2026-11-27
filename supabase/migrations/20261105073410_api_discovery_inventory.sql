
-- ============================================
-- Z SECURITY: API DISCOVERY AND INVENTORY
-- ============================================

-- Ensure API targets have a composite unique key.
-- This allows us to enforce organization ownership
-- through composite foreign keys.

CREATE UNIQUE INDEX IF NOT EXISTS
    api_targets_id_organization_id_uidx
ON public.api_targets (id, organization_id);


-- ============================================
-- 1. API ENDPOINTS
-- ============================================

CREATE TABLE IF NOT EXISTS public.api_endpoints (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organization_id UUID NOT NULL,
    target_id UUID NOT NULL,

    path TEXT NOT NULL,
    method TEXT NOT NULL,

    operation_id TEXT,
    summary TEXT,
    description TEXT,

    tags TEXT[] NOT NULL DEFAULT '{}',

    parameters JSONB NOT NULL DEFAULT '[]'::jsonb,

    request_schema JSONB,
    response_schema JSONB,

    auth_required BOOLEAN,

    discovery_sources TEXT[] NOT NULL DEFAULT '{}',

    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT api_endpoints_target_fk
        FOREIGN KEY (target_id, organization_id)
        REFERENCES public.api_targets (id, organization_id)
        ON DELETE CASCADE,

    CONSTRAINT api_endpoints_method_check
        CHECK (
            method IN (
                'GET', 'POST', 'PUT', 'PATCH',
                'DELETE', 'HEAD', 'OPTIONS'
            )
        ),

    CONSTRAINT api_endpoints_path_check
        CHECK (path LIKE '/%'),

    CONSTRAINT api_endpoints_sources_check
        CHECK (
            discovery_sources <@ ARRAY[
                'openapi', 'traffic', 'crawler'
            ]::TEXT[]
        ),

    CONSTRAINT api_endpoints_parameters_check
        CHECK (jsonb_typeof(parameters) = 'array')
);

-- Prevent duplicate endpoint records for the same target.
CREATE UNIQUE INDEX IF NOT EXISTS
    api_endpoints_target_method_path_uidx
ON public.api_endpoints (target_id, method, path);

CREATE UNIQUE INDEX IF NOT EXISTS
    api_endpoints_id_target_org_uidx
ON public.api_endpoints (id, target_id, organization_id);

CREATE INDEX IF NOT EXISTS
    api_endpoints_organization_idx
ON public.api_endpoints (organization_id);

CREATE INDEX IF NOT EXISTS
    api_endpoints_target_idx
ON public.api_endpoints (target_id);

CREATE INDEX IF NOT EXISTS
    api_endpoints_method_idx
ON public.api_endpoints (method);


-- ============================================
-- 2. API TRAFFIC EVENTS
-- ============================================

CREATE TABLE IF NOT EXISTS public.api_traffic_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organization_id UUID NOT NULL,
    target_id UUID NOT NULL,

    endpoint_id UUID,

    method TEXT NOT NULL,
    path TEXT NOT NULL,

    status_code INTEGER,

    source TEXT NOT NULL DEFAULT 'proxy',

    request_content_type TEXT,
    response_content_type TEXT,

    request_bytes BIGINT,
    response_bytes BIGINT,

    query_parameter_names TEXT[] NOT NULL DEFAULT '{}',
    header_names TEXT[] NOT NULL DEFAULT '{}',

    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT api_traffic_target_fk
        FOREIGN KEY (target_id, organization_id)
        REFERENCES public.api_targets (id, organization_id)
        ON DELETE CASCADE,

    CONSTRAINT api_traffic_endpoint_fk
        FOREIGN KEY (endpoint_id, target_id, organization_id)
        REFERENCES public.api_endpoints (id, target_id, organization_id),

    CONSTRAINT api_traffic_method_check
        CHECK (
            method IN (
                'GET', 'POST', 'PUT', 'PATCH',
                'DELETE', 'HEAD', 'OPTIONS'
            )
        ),

    CONSTRAINT api_traffic_status_check
        CHECK (
            status_code IS NULL OR
            status_code BETWEEN 100 AND 599
        ),

    CONSTRAINT api_traffic_source_check
        CHECK (source IN ('proxy', 'gateway', 'agent')),

    CONSTRAINT api_traffic_request_bytes_check
        CHECK (request_bytes IS NULL OR request_bytes >= 0),

    CONSTRAINT api_traffic_response_bytes_check
        CHECK (response_bytes IS NULL OR response_bytes >= 0)
);

CREATE INDEX IF NOT EXISTS
    api_traffic_organization_idx
ON public.api_traffic_events (organization_id);

CREATE INDEX IF NOT EXISTS
    api_traffic_target_idx
ON public.api_traffic_events (target_id);

CREATE INDEX IF NOT EXISTS
    api_traffic_endpoint_idx
ON public.api_traffic_events (endpoint_id);

CREATE INDEX IF NOT EXISTS
    api_traffic_observed_at_idx
ON public.api_traffic_events (observed_at DESC);


-- ============================================
-- 3. ENABLE ROW LEVEL SECURITY
-- ============================================

ALTER TABLE public.api_endpoints
ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.api_traffic_events
ENABLE ROW LEVEL SECURITY;


-- ============================================
-- 4. API ENDPOINT POLICIES
-- ============================================

CREATE POLICY "Members can view API endpoints"
ON public.api_endpoints
FOR SELECT
TO authenticated
USING (
    EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = api_endpoints.organization_id
          AND om.user_id = (SELECT auth.uid())
    )
);

CREATE POLICY "Members can insert API endpoints"
ON public.api_endpoints
FOR INSERT
TO authenticated
WITH CHECK (
    EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = api_endpoints.organization_id
          AND om.user_id = (SELECT auth.uid())
    )
);

CREATE POLICY "Members can update API endpoints"
ON public.api_endpoints
FOR UPDATE
TO authenticated
USING (
    EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = api_endpoints.organization_id
          AND om.user_id = (SELECT auth.uid())
    )
)
WITH CHECK (
    EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = api_endpoints.organization_id
          AND om.user_id = (SELECT auth.uid())
    )
);

CREATE POLICY "Owners and admins can delete API endpoints"
ON public.api_endpoints
FOR DELETE
TO authenticated
USING (
    EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = api_endpoints.organization_id
          AND om.user_id = (SELECT auth.uid())
          AND om.role IN ('owner', 'admin')
    )
);


-- ============================================
-- 5. API TRAFFIC EVENT POLICIES
-- ============================================

CREATE POLICY "Members can view API traffic events"
ON public.api_traffic_events
FOR SELECT
TO authenticated
USING (
    EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = api_traffic_events.organization_id
          AND om.user_id = (SELECT auth.uid())
    )
);

CREATE POLICY "Members can insert API traffic events"
ON public.api_traffic_events
FOR INSERT
TO authenticated
WITH CHECK (
    EXISTS (
        SELECT 1
        FROM public.organization_members om
        WHERE om.organization_id = api_traffic_events.organization_id
          AND om.user_id = (SELECT auth.uid())
    )
);


-- ============================================
-- 6. TABLE PERMISSIONS
-- ============================================

GRANT SELECT, INSERT, UPDATE, DELETE
ON public.api_endpoints TO authenticated;

GRANT SELECT, INSERT
ON public.api_traffic_events TO authenticated;
