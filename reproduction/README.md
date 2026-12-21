# Reproduction records

The source inventory covers selected root scripts, setup instructions and registry files in four historical commits. Each identifier is a Git blob ID. Commit timestamps describe repository history. They do not establish which code was executed or which sources were available during fieldwork.

| Revision | Default silhouette search | Recorded change |
| --- | --- | --- |
| 785b812 | 2 through 9 | April source snapshot |
| d022ad6 | 2 through 12 | Search range extended |
| 7f1f208 | 2 through 12 | Full metric registry and companion workbook |
| dbd6301 | 2 through 12 | KEV download script present |

Run from the root of a full Git clone with Python 3.8 or newer. These checks use only the standard library.

```sh
python -m unittest discover -s tests -p test_history.py
python reproduction/audit_history.py
python reproduction/audit_history.py --environment
```

The first command tests the audit utility. The second checks recorded Git objects and reads the default K range from the historical source. The third prints the current environment as a JSON template. It does not run the analysis. The tracked changes flag excludes untracked files.

For a real run, keep a separate private record of the start and finish, observation cutoff, input versions and acquisition times, data availability dates, configuration, seeds, verified outputs and exceptions. Keep dates unknown when there is no record. Preserve original runs and assign new IDs to recalculations. Do not commit private manifests, telemetry, field records or identifiers.
