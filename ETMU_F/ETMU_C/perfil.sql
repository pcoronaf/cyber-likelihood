-- A2 / ETMU-C1.1 / SQLite
-- nodes y edges ya validados por grafo.py.
WITH
v AS (
  SELECT id FROM nodes
  WHERE owner IN (:org,'*')
    AND first_day <= :finish
    AND last_day >= :start
    AND known <= :cutoff
    AND origin IN ('local','catalog')
),
e AS (
  SELECT * FROM edges
  WHERE src IN v AND dst IN v
    AND owner IN (:org,'*')
    AND first_day <= :finish
    AND last_day >= :start
    AND known <= :cutoff
    AND origin IN ('local','catalog')
),
s AS (
  SELECT dst AS id FROM e
  WHERE src=:org AND layer=0
),
l1 AS (
  SELECT id FROM s
  UNION SELECT dst FROM e
  WHERE layer=1 AND src IN s
),
l2 AS (
  SELECT id FROM l1
  UNION SELECT dst FROM e
  WHERE layer=2 AND src IN l1
  UNION SELECT src FROM e
  WHERE layer=2 AND dst IN l1
),
l3 AS (
  SELECT id FROM l2
  UNION SELECT dst FROM e
  WHERE layer=3 AND src IN l2
  UNION SELECT src FROM e
  WHERE layer=3 AND dst IN l2
)
SELECT 'V' AS kind, id FROM l3
UNION ALL SELECT 'E', id FROM e
WHERE layer>0 AND src IN l3
  AND dst IN l3
ORDER BY kind,id;
