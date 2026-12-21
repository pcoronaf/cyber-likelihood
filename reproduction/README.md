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

## Field observations and retrospective scoring

The field assessment used expert diagnosis informed by an early metric registry and the expected directions of exposure, motivation, traceability and systems update. Existing, modified and newly introduced controls may coexist. A ranking reconstructed with the later A5 procedure is an illustration of the model. It does not establish which recommendation was issued, or when. Record the observation period, the date each source became available and the execution date separately.

The organizational evaluation has two complete assessments per case. The observation horizon spans thirteen months. The first assessment took place in January 2025 and the second in March 2025 for every organization. These are the months of measurement. Scores were recalculated later using a common registry. February is the analytical boundary between two six-month outcome periods. Do not infer a common deployment date or expand two assessments into a monthly series.

### Outcome definitions

- Retain the local incident classification and record that harmonization was partial. The common criterion was an effect on the confidentiality, integrity or availability of information or technology-supported services.
- Compare the aggregate counts in the two six-month periods. For a positive baseline, reduction is `100 * (before - after) / before`. An undefined relative change must not be encoded as zero. A change reported with a negative sign for improvement needs sign reversal before correlating reductions.
- The duration endpoint is the percentage change in mean elapsed time from first recorded alert to formal incident closure. Absolute times, quantiles, the handling of individual exclusions and incident-level distributions cannot be recovered from aggregate changes.
- Use one paired record per organization. Compute the mean of individual relative reductions separately from the reduction in pooled totals. A paired t test of absolute count differences answers a different question from a test of percentage changes.

### Retrospective scoring profile

Preserve the historical registry. M6 and M7 were estimated retrospectively from external sources and analytical assumptions. The available records do not establish whether the central estimates were set before or after the first H1 correlations were calculated. In the reconstructed evaluation, exclude E1 if the asset denominator is unavailable. Use 24 organizational inputs and two sector estimates held constant across both assessments. For this profile, M6 is the sector proportion identifying at least one attack or breach during the preceding year. Use the proportion directly, without the historical division by two. Treat a midpoint estimate as imputed and record the rounding rule before scoring.

M7 is a sector proxy based on data sensitivity and regulatory relevance. Let J denote the analytical rating and D the share of confirmed sector breaches involving the selected data category. This index does not measure an organization's share of regulated assets.

```text
M7 = round_half_up(0.70 * J + 0.30 * D, 3)
M  = (sum(M1 through M5) + 0.50 * M6 + 0.75 * M7) / 6.25
```

The internal weights of M7 and the effective aggregation factors are distinct analytical assumptions. Never apply the factors twice. Keep the source year, category mapping, rationale and low, central and high values in a versioned input record. For sensitivity, combine low and high inputs independently across sectors and metrics, with the same pair in both periods. Report the central calculation separately. Scenario frequencies are not probabilities.

### Interpretation

The two motivating associations pair reduced exposure with fewer incidents and increased traceability with shorter time to closure. Report the unadjusted associations. Adjustment for baseline L was introduced after observing differences across organizations and is exploratory. Report adjustment for sector and the baseline of each construct separately. These observational comparisons cannot establish the causal effect of using the final prioritization algorithm.

The public source-history checks above do not reproduce confidential case data. Keep organizational records, recommendations, source documents and row-level outputs out of version control.
