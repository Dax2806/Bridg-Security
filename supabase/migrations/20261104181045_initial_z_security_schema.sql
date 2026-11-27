
-- ============================================================
-- Z SECURITY | API SENTINEL
-- Migration: Initial multi-tenant database foundation
-- ============================================================

-- 1. ORGANIZATIONS
CREATE TABLE public.organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    created_by UUID NOT NULL REFERENCES auth.users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. USER PROFILES
CREATE TABLE public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    full_name TEXT,
    avatar_url TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. ORGANIZATION MEMBERS
CREATE TABLE public.organization_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL
        REFERENCES public.organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'analyst'
        CHECK (role IN ('owner', 'admin', 'analyst', 'auditor')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, user_id)
);

-- 4. AUTHORIZED API TARGETS
CREATE TABLE public.api_targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL
        REFERENCES public.organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    description TEXT,
    environment TEXT NOT NULL DEFAULT 'development'
        CHECK (environment IN ('development', 'staging', 'production')),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'paused', 'archived')),
    authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    created_by UUID NOT NULL REFERENCES auth.users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, name)
);

-- 5. AUDIT LOGS
CREATE TABLE public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID
        REFERENCES public.organizations(id) ON DELETE SET NULL,
    actor_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    resource_type TEXT,
    resource_id UUID,
    metadata JSONB NOT NULL DEFAULT '{}'::JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. INDEXES
CREATE INDEX idx_org_members_user
    ON public.organization_members(user_id);

CREATE INDEX idx_org_members_org
    ON public.organization_members(organization_id);

CREATE INDEX idx_api_targets_org
    ON public.api_targets(organization_id);

CREATE INDEX idx_audit_logs_org_created
    ON public.audit_logs(organization_id, created_at DESC);

-- 7. ORGANIZATION ROLE CHECK FUNCTION
-- SECURITY DEFINER avoids recursive RLS checks on membership table.
CREATE OR REPLACE FUNCTION public.has_org_role(
    _organization_id UUID,
    _roles TEXT[]
)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.organization_members AS m
        WHERE m.organization_id = _organization_id
          AND m.user_id = (SELECT auth.uid())
          AND m.role = ANY(_roles)
    );
$$;

REVOKE ALL ON FUNCTION public.has_org_role(UUID, TEXT[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.has_org_role(UUID, TEXT[]) TO authenticated;

-- 8. SECURE ORGANIZATION CREATION
-- Creates the organization and makes its creator the owner atomically.
CREATE OR REPLACE FUNCTION public.create_organization(
    _name TEXT,
    _slug TEXT
)
RETURNS UUID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
    new_organization_id UUID;
    current_user_id UUID := auth.uid();
BEGIN
    IF current_user_id IS NULL THEN
        RAISE EXCEPTION 'Authentication required';
    END IF;

    IF NULLIF(TRIM(_name), '') IS NULL
       OR NULLIF(TRIM(_slug), '') IS NULL THEN
        RAISE EXCEPTION 'Organization name and slug are required';
    END IF;

    INSERT INTO public.organizations (name, slug, created_by)
    VALUES (TRIM(_name), LOWER(TRIM(_slug)), current_user_id)
    RETURNING id INTO new_organization_id;

    INSERT INTO public.organization_members (
        organization_id, user_id, role
    )
    VALUES (new_organization_id, current_user_id, 'owner');

    RETURN new_organization_id;
END;
$$;

REVOKE ALL ON FUNCTION public.create_organization(TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.create_organization(TEXT, TEXT) TO authenticated;

-- 9. AUTOMATIC USER PROFILE CREATION
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    INSERT INTO public.profiles (id, full_name)
    VALUES (
        NEW.id,
        COALESCE(
            NEW.raw_user_meta_data ->> 'full_name',
            NEW.raw_user_meta_data ->> 'name'
        )
    );

    RETURN NEW;
END;
$$;

CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- 10. ENABLE ROW LEVEL SECURITY
ALTER TABLE public.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.api_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- 11. ORGANIZATION POLICIES
CREATE POLICY "Members can view their organizations"
ON public.organizations
FOR SELECT TO authenticated
USING (
    public.has_org_role(
        id, ARRAY['owner', 'admin', 'analyst', 'auditor']
    )
);

-- Organization creation is only through create_organization().

-- 12. PROFILE POLICIES
CREATE POLICY "Users can view their own profile"
ON public.profiles
FOR SELECT TO authenticated
USING (id = (SELECT auth.uid()));

CREATE POLICY "Users can update their own profile"
ON public.profiles
FOR UPDATE TO authenticated
USING (id = (SELECT auth.uid()))
WITH CHECK (id = (SELECT auth.uid()));

-- 13. MEMBERSHIP POLICIES
CREATE POLICY "Members can view their organization membership"
ON public.organization_members
FOR SELECT TO authenticated
USING (
    user_id = (SELECT auth.uid())
    OR public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'analyst', 'auditor']
    )
);

-- Membership writes will be handled by controlled backend operations.

-- 14. API TARGET POLICIES
CREATE POLICY "Organization members can view API targets"
ON public.api_targets
FOR SELECT TO authenticated
USING (
    public.has_org_role(
        organization_id,
        ARRAY['owner', 'admin', 'analyst', 'auditor']
    )
);

CREATE POLICY "Organization admins can create API targets"
ON public.api_targets
FOR INSERT TO authenticated
WITH CHECK (
    created_by = (SELECT auth.uid())
    AND public.has_org_role(
        organization_id, ARRAY['owner', 'admin']
    )
);

CREATE POLICY "Organization admins can update API targets"
ON public.api_targets
FOR UPDATE TO authenticated
USING (
    public.has_org_role(
        organization_id, ARRAY['owner', 'admin']
    )
)
WITH CHECK (
    public.has_org_role(
        organization_id, ARRAY['owner', 'admin']
    )
);

CREATE POLICY "Organization admins can delete API targets"
ON public.api_targets
FOR DELETE TO authenticated
USING (
    public.has_org_role(
        organization_id, ARRAY['owner', 'admin']
    )
);

-- 15. AUDIT LOG POLICIES
CREATE POLICY "Authorized members can read audit logs"
ON public.audit_logs
FOR SELECT TO authenticated
USING (
    organization_id IS NOT NULL
    AND public.has_org_role(
        organization_id, ARRAY['owner', 'admin', 'auditor']
    )
);

-- No authenticated INSERT, UPDATE or DELETE policies.
-- Audit writes will be performed through trusted backend operations.
