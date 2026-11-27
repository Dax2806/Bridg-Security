
-- ============================================================
-- Z SECURITY - API SECURITY ASSESSMENT ENGINE
-- Migration: security_assessment_engine
-- ============================================================


-- ============================================================
-- 1. API SECURITY ASSESSMENTS TABLE
-- ============================================================

CREATE TABLE public.api_security_assessments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    organization_id UUID NOT NULL,
    target_id UUID NOT NULL,

    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (
            status IN (
                'pending',
                'running',
                'completed',
                'failed',
                'cancelled'
            )
        ),

    total_endpoints INTEGER NOT NULL DEFAULT 0
        CHECK (total_endpoints >= 0),

    total_findings INTEGER NOT NULL DEFAULT 0
        CHECK (total_findings >= 0),

    severity_summary JSONB NOT NULL DEFAULT
        '{"critical":0,"high":0,"medium":0,"low":0,"informational":0}'::jsonb,

    assessment_config JSONB NOT NULL DEFAULT '{}'::jsonb,

    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,

    created_by UUID REFERENCES auth.users(id)
        ON DELETE SET NULL,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_assessment_target
        FOREIGN KEY (target_id, organization_id)
        REFERENCES public.api_targets (id, organization_id)
        ON DELETE CASCADE,

    CONSTRAINT uq_assessment_tenant_reference
        UNIQUE (id, organization_id, target_id)
);


-- ============================================================
-- 2. API SECURITY FINDINGS TABLE
-- ============================================================

CREATE TABLE public.api_security_findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    assessment_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    target_id UUID NOT NULL,
    endpoint_id UUID,

    rule_id TEXT NOT NULL,

    title TEXT NOT NULL,
    description TEXT NOT NULL,

    severity TEXT NOT NULL
        CHECK (
            severity IN (
                'critical',
                'high',
                'medium',
                'low',
                'informational'
            )
        ),

    confidence TEXT NOT NULL
        CHECK (
            confidence IN (
                'high',
                'medium',
                'low'
            )
        ),

    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,

    remediation TEXT,

    status TEXT NOT NULL DEFAULT 'open'
        CHECK (
            status IN (
                'open',
                'confirmed',
                'false_positive',
                'resolved',
                'accepted_risk'
            )
        ),

    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    -- Assessment must belong to the same organization and target.
    CONSTRAINT fk_finding_assessment
        FOREIGN KEY (assessment_id, organization_id, target_id)
        REFERENCES public.api_security_assessments
            (id, organization_id, target_id)
        ON DELETE CASCADE,

    -- Endpoint must belong to the same organization and target.
    -- Column order matches the existing composite endpoint key.
    CONSTRAINT fk_finding_endpoint
        FOREIGN KEY (endpoint_id, target_id, organization_id)
        REFERENCES public.api_endpoints
            (id, target_id, organization_id)
        ON DELETE CASCADE
);


-- ============================================================
-- 3. INDEXES - ASSESSMENTS
-- ============================================================

CREATE INDEX idx_assessments_organization
    ON public.api_security_assessments (organization_id);

CREATE INDEX idx_assessments_target
    ON public.api_security_assessments (target_id);

CREATE INDEX idx_assessments_status
    ON public.api_security_assessments (status);

CREATE INDEX idx_assessments_created
    ON public.api_security_assessments (created_at DESC);


-- ============================================================
-- 4. INDEXES - FINDINGS
-- ============================================================

CREATE INDEX idx_findings_organization
    ON public.api_security_findings (organization_id);

CREATE INDEX idx_findings_assessment
    ON public.api_security_findings (assessment_id);

CREATE INDEX idx_findings_target
    ON public.api_security_findings (target_id);

CREATE INDEX idx_findings_endpoint
    ON public.api_security_findings (endpoint_id);

CREATE INDEX idx_findings_severity
    ON public.api_security_findings (severity);

CREATE INDEX idx_findings_status
    ON public.api_security_findings (status);

CREATE INDEX idx_findings_rule
    ON public.api_security_findings (rule_id);

CREATE INDEX idx_findings_created
    ON public.api_security_findings (created_at DESC);


-- ============================================================
-- 5. ENABLE ROW LEVEL SECURITY
-- ============================================================

ALTER TABLE public.api_security_assessments
    ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.api_security_findings
    ENABLE ROW LEVEL SECURITY;


-- ============================================================
-- 6. ASSESSMENT POLICIES
-- ============================================================

CREATE POLICY "Members can view organization assessments"
ON public.api_security_assessments
FOR SELECT
TO authenticated
USING (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member', 'auditor']::text[]
    )
);


CREATE POLICY "Authorized members can create assessments"
ON public.api_security_assessments
FOR INSERT
TO authenticated
WITH CHECK (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member']::text[]
    )
    AND created_by = auth.uid()
);


CREATE POLICY "Authorized members can update assessments"
ON public.api_security_assessments
FOR UPDATE
TO authenticated
USING (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member']::text[]
    )
)
WITH CHECK (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member']::text[]
    )
);


CREATE POLICY "Owners and admins can delete assessments"
ON public.api_security_assessments
FOR DELETE
TO authenticated
USING (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin']::text[]
    )
);


-- ============================================================
-- 7. FINDING POLICIES
-- ============================================================

CREATE POLICY "Members can view organization findings"
ON public.api_security_findings
FOR SELECT
TO authenticated
USING (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member', 'auditor']::text[]
    )
);


CREATE POLICY "Authorized members can create findings"
ON public.api_security_findings
FOR INSERT
TO authenticated
WITH CHECK (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member']::text[]
    )
);


CREATE POLICY "Authorized members can update findings"
ON public.api_security_findings
FOR UPDATE
TO authenticated
USING (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member']::text[]
    )
)
WITH CHECK (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'member']::text[]
    )
);


CREATE POLICY "Owners and admins can delete findings"
ON public.api_security_findings
FOR DELETE
TO authenticated
USING (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin']::text[]
    )
);


-- ============================================================
-- 8. TABLE PERMISSIONS
-- ============================================================

GRANT SELECT, INSERT, UPDATE, DELETE
ON public.api_security_assessments
TO authenticated;

GRANT SELECT, INSERT, UPDATE, DELETE
ON public.api_security_findings
TO authenticated;


-- ============================================================
-- END OF MIGRATION
-- ============================================================
