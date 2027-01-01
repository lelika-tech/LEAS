CREATE TABLE IF NOT EXISTS reports (
    id bigserial PRIMARY KEY,
    title text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

DO $$
BEGIN
    GRANT SELECT ON reports TO analytics_reader;
    REVOKE INSERT, UPDATE, DELETE ON reports FROM PUBLIC;
EXCEPTION
    WHEN others THEN
        RAISE EXCEPTION 'grant setup for reports failed: %', SQLERRM;
END
$$;
