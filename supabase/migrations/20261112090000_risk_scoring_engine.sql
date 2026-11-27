-- Z SECURITY: RISK SCORING ENGINE

ALTER TABLE public.api_security_assessments
ADD COLUMN IF NOT EXISTS risk_score NUMERIC(5,2) NOT NULL DEFAULT 0,
ADD COLUMN IF NOT EXISTS risk_level TEXT NOT NULL DEFAULT 'healthy',
ADD COLUMN IF NOT EXISTS risk_model_version TEXT NOT NULL DEFAULT 'risk_v1';

ALTER TABLE public.api_security_findings
ADD COLUMN IF NOT EXISTS risk_score NUMERIC(5,2) NOT NULL DEFAULT 0,
ADD COLUMN IF NOT EXISTS risk_level TEXT NOT NULL DEFAULT 'healthy';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'assessment_risk_score_range'
    ) THEN
        ALTER TABLE public.api_security_assessments
        ADD CONSTRAINT assessment_risk_score_range
        CHECK (risk_score >= 0 AND risk_score <= 100);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'assessment_risk_level_valid'
    ) THEN
        ALTER TABLE public.api_security_assessments
        ADD CONSTRAINT assessment_risk_level_valid
        CHECK (risk_level IN ('healthy','low','medium','high','critical'));
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'finding_risk_score_range'
    ) THEN
        ALTER TABLE public.api_security_findings
        ADD CONSTRAINT finding_risk_score_range
        CHECK (risk_score >= 0 AND risk_score <= 10);
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'finding_risk_level_valid'
    ) THEN
        ALTER TABLE public.api_security_findings
        ADD CONSTRAINT finding_risk_level_valid
        CHECK (risk_level IN ('healthy','low','medium','high','critical'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_assessments_risk_score
ON public.api_security_assessments (organization_id, risk_score DESC);

CREATE INDEX IF NOT EXISTS idx_findings_risk_score
ON public.api_security_findings (organization_id, risk_score DESC);

-- Backfill existing findings using the initial deterministic model.
UPDATE public.api_security_findings
SET
    risk_score = ROUND(
        (
            CASE severity
                WHEN 'critical' THEN 10
                WHEN 'high' THEN 7
                WHEN 'medium' THEN 4
                WHEN 'low' THEN 2
                WHEN 'informational' THEN 1
                ELSE 0
            END
            *
            CASE confidence
                WHEN 'high' THEN 1.0
                WHEN 'medium' THEN 0.75
                WHEN 'low' THEN 0.5
                ELSE 0
            END
        )::numeric, 2
    );

UPDATE public.api_security_findings
SET risk_level = CASE
    WHEN risk_score >= 7.5 THEN 'critical'
    WHEN risk_score >= 5 THEN 'high'
    WHEN risk_score >= 2.5 THEN 'medium'
    WHEN risk_score > 0 THEN 'low'
    ELSE 'healthy'
END;

-- Backfill assessment scores from their findings.
WITH assessment_scores AS (
    SELECT
        assessment_id,
        LEAST(100, ROUND(SUM(risk_score) * 10, 2)) AS score
    FROM public.api_security_findings
    GROUP BY assessment_id
)
UPDATE public.api_security_assessments AS a
SET risk_score = COALESCE(s.score, 0),
    risk_level = CASE
        WHEN COALESCE(s.score, 0) >= 75 THEN 'critical'
        WHEN COALESCE(s.score, 0) >= 50 THEN 'high'
        WHEN COALESCE(s.score, 0) >= 20 THEN 'medium'
        WHEN COALESCE(s.score, 0) > 0 THEN 'low'
        ELSE 'healthy'
    END
FROM (
    SELECT
        a2.id,
        COALESCE(s2.score, 0) AS score
    FROM public.api_security_assessments a2
    LEFT JOIN assessment_scores s2 ON s2.assessment_id = a2.id
) s
WHERE a.id = s.id;

