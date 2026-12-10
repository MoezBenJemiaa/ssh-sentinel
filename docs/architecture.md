# Architecture

SSH Sentinel is a layered application. Dependencies point inwards: the presentation layers
(CLI, dashboard) depend on the pipeline, which depends on the domain layer. The domain layer
(`core/`, `detectors/`) has no dependency on Streamlit, the CLI or the file system layout.

```
 ┌──────────────────────────┐   ┌───────────────────────────────────────────┐
 │ main.py  (argparse CLI)  │   │ app.py + dashboard/  (Streamlit UI)       │
 │ analyze/report/hash/     │   │ overview, log_explorer, threats,          │
 │ monitor                  │   │ ip_investigation, analytics, reports,     │
 └────────────┬─────────────┘   │ live_monitor, settings (+ charts, state)  │
              │                 └──────────────────┬────────────────────────┘
              ▼                                    ▼
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ core/pipeline.py   analyze_file(): validate → hash → parse → detect →   │
 │                    statistics → (optional ML)  ⇒ AnalysisResult         │
 └──────┬──────────────┬─────────────────┬────────────────┬────────────────┘
        ▼              ▼                 ▼                ▼
 core/validation  core/integrity   core/parser      core/detection_engine
 (input checks)   (SHA-256)        (generator)      runs detectors/*
                                        │                 │
                                        ▼                 ▼
                                  core/models      detectors/base.Detector (ABC)
                                  core/enums       ├ brute_force.py      (deque window)
                                                   ├ user_enumeration.py
                                                   ├ compromise.py
                                                   └ anomaly_detector.py (optional sklearn)

 analysis/statistics.py     pandas aggregations (summary, top IPs, heatmap, IP profile)
 analysis/visualizations.py matplotlib PNGs for reports  → reports/charts/
 reports/report.py          Markdown + self-contained HTML → reports/generated/
 reports/exporters.py       JSON / CSV exports
 monitoring/file_monitor.py tail -f style incremental reader + MonitorSession
 enrichment/geoip.py        optional offline GeoLite2 lookups
 config.py                  paths, documented defaults, validated settings
```

## Data flow

1. **Validation** (`core/validation.py`): path, type and size checks.
2. **Evidence** (`core/integrity.py`): SHA-256 of the original file in 64 KiB blocks, plus name,
   size, modification time, analysis time and configuration, *before* parsing.
3. **Parsing** (`core/parser.py`): `LogParser.parse_file()` is a generator over the file's lines.
   Each line becomes zero or more immutable `LogEntry` objects; counters are kept in
   `ParseStatistics`.
4. **Detection** (`core/detection_engine.py`): the engine runs each registered `Detector` on the
   same entry list, isolates failing detectors, de-duplicates alerts by deterministic ID and sorts
   them by severity then time.
5. **Statistics** (`analysis/statistics.py`): entries are converted once into a pandas DataFrame
   used by every chart, table and report.
6. **Presentation**: the CLI prints and exports; the dashboard caches `AnalysisResult` keyed by
   file size/mtime and configuration; reports are rendered from the same object.

## Key design decisions

| Decision | Reason |
|---|---|
| Frozen, slotted dataclasses for `LogEntry` / `Alert` | Immutability makes sharing across layers safe; slots reduce memory for large logs. |
| `StrEnum` for event types, severities, rules | Readable JSON, type safety, a single source for labels and colours. |
| Detector ABC + engine | New rules are added by subclassing `Detector`; the engine and UI need no change. |
| Deterministic alert IDs (SHA-256 of rule/IP/time span) | Natural de-duplication and stable IDs across reruns and exports. |
| Shared `core/pipeline.py` | The CLI and dashboard cannot diverge: both call `analyze_file`. |
| `message repeated N times` expanded to N events | Repeated failures are real attempts and must count toward thresholds. |
| ML results kept separate from alerts | Anomalies are not confirmed attacks; they must not inflate alert counts. |
| Self-contained HTML report | A single file is easy to archive as evidence and to share. |

## Extending the platform

```python
from detectors.base import Detector, group_by_ip
from core.enums import RuleType


class MyDetector(Detector):
    rule = RuleType.BRUTE_FORCE  # or add a new RuleType member
    name = "my_rule"

    def detect(self, entries):
        ...
        return alerts


engine.register(MyDetector())
```
