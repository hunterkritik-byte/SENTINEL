-- Central database-side authorization predicate used by API policy checks.
CREATE OR REPLACE FUNCTION sentinel_authorization_is_current(
    p_authorization_id TEXT,
    p_project_id TEXT,
    p_asset_id TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
STABLE
AS $$
DECLARE
    authorization_matches BOOLEAN;
BEGIN
    IF COALESCE(p_authorization_id, '') = ''
       OR COALESCE(p_project_id, '') = ''
       OR COALESCE(p_asset_id, '') = '' THEN
        RETURN FALSE;
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM authorizations AS a
        WHERE a.id = p_authorization_id
          AND a.project_id = p_project_id
          AND a.asset_id = p_asset_id
          AND a.revoked_at IS NULL
          AND a.expires_at > now()
    )
    INTO authorization_matches;

    RETURN COALESCE(authorization_matches, FALSE);
END;
$$;

COMMENT ON FUNCTION sentinel_authorization_is_current(TEXT, TEXT, TEXT)
IS 'Fail-closed predicate for exact project/asset authorization scope.';
