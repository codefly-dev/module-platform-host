-- Run as schema owner with the audit details dataset as the query default dataset.
DECLARE dataset_id STRING DEFAULT @@dataset_id;
DECLARE project_id STRING DEFAULT COALESCE(@@dataset_project_id, @@project_id);
ASSERT REGEXP_CONTAINS(dataset_id, r'^[A-Za-z0-9_]+$') AS 'Select the audit details dataset';
ASSERT REGEXP_CONTAINS(project_id, r'^[a-zA-Z0-9.:-]+$') AS 'Select the audit project';

EXECUTE IMMEDIATE FORMAT("""
CREATE TABLE IF NOT EXISTS `%s.%s.audit_facts` (
  event_id STRING NOT NULL,
  category STRING NOT NULL,
  namespace STRING NOT NULL,
  event_json STRING NOT NULL
)
PARTITION BY _PARTITIONDATE
CLUSTER BY event_id
""", project_id, dataset_id);

EXECUTE IMMEDIATE FORMAT("""
CREATE OR REPLACE VIEW `%s.%s.audit_events_committed` AS
WITH committed AS (
  SELECT category, namespace, PARSE_JSON(event_json) AS e
  FROM `%s.%s.audit_facts`
  QUALIFY ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY event_json) = 1
)
SELECT
  JSON_VALUE(e.ID) AS id,
  JSON_VALUE(e.EventType) AS event_type,
  INT64(e.SchemaVersion) AS schema_version,
  NULLIF(JSON_VALUE(e.ActorID), '') AS actor_id,
  JSON_VALUE(e.ActorType) AS actor_type,
  JSON_VALUE(e.Resource) AS resource,
  JSON_VALUE(e.ResourceID) AS resource_id,
  NULLIF(JSON_VALUE(e.OrgID), '') AS org_id,
  e.Payload AS payload,
  NULLIF(JSON_VALUE(e.IPAddress), '') AS ip_address,
  TIMESTAMP(JSON_VALUE(e.CreatedAt)) AS created_at,
  NULLIF(JSON_VALUE(e.ImpersonatedBy), '') AS impersonated_by,
  BOOL(e.IsImpersonated) AS is_impersonated,
  NULLIF(JSON_VALUE(e.ClientID), '') AS client_id,
  NULLIF(category, '') AS category,
  NULLIF(namespace, '') AS namespace
FROM committed
""", project_id, dataset_id, project_id, dataset_id);
