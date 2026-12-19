-- Run before upgrading to find catalog names that differ only in case.
SELECT lower(name) AS normalized_name, array_agg(name ORDER BY name) AS catalog_names
FROM lpcc.apps
GROUP BY lower(name)
HAVING count(*) > 1
ORDER BY normalized_name;
