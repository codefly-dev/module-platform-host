-- The generic job worker may ask whether a candidate is admitted, without
-- receiving read access to installations, targets or datasources.
SET LOCAL lock_timeout = '15s';
GRANT CREATE ON SCHEMA public TO app_control_plane;
SET LOCAL ROLE app_control_plane;
CREATE FUNCTION public.module_queue_assignable(principal text, binding text, queue text, org text, source_id text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER
SET search_path TO pg_catalog, public, pg_temp AS $$
    SELECT current_setting('role', true) = 'app_job_worker'
       AND EXISTS (
           SELECT 1 FROM public.installations i
           JOIN public.solution_targets t ON t.id = i.target_id AND t.binding_id = i.registry_binding_id
           WHERE i.registry_principal_id::text = principal AND i.org_id::text = org
             AND i.registry_binding_id = binding AND i.status = 'active' AND t.closed_generation IS NULL
             AND i.scope->>'capabilities' = 'true'
             AND (i.scope->>'follows' = 'true' OR (i.scope->'queues') ? queue))
       AND (source_id IS NULL OR EXISTS (
           SELECT 1 FROM public.datasource_sources s WHERE s.id::text = source_id AND s.org_id::text = org))
$$;
REVOKE ALL ON FUNCTION public.module_queue_assignable(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.module_queue_assignable(text,text,text,text,text) TO app_job_worker;
RESET ROLE;
REVOKE CREATE ON SCHEMA public FROM app_control_plane;
