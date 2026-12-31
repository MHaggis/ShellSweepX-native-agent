# Live ShellSweepX review screenshots — controlled benign fixtures

These screenshots were captured from the **actual running final review code** at `8bcb16b57387ec9ce03cbb663e4e0ed6f79930b9`, not a UI mock or seeded database. All inputs were deliberately harmless synthetic fixtures. Neither customer data nor malware, live provider keys, external AI or VirusTotal calls were used.

The original model was reconstructed using the repository's hash-verified numeric compatibility bridge (legacy scikit-learn 1.3.0 → current 1.10.0; all 5,000 features and benign inference parity preserved). The local app used the locked Python 3.13 runtime and real SQLite storage, with the freshly built Astro assets. The browser accessed only loopback.

| Actual test result | Count |
| --- | ---: |
| Manual uploads | 36 |
| Native metadata reports | 24 |
| Explicitly reviewed native content submissions | 4 |
| Analyzed files | 40 |
| Remaining metadata-only candidates | 20 |
| Active synthetic agents | 4 |
| Matches of the harmless literal YARA rule | 25 |
| Model flags on benign fixtures | 6 (15%) |

**Important:** the model flags on known-benign fixtures are detector outputs, not confirmed webshells or a model accuracy benchmark. The synthetic YARA rule matched a literal benign marker. No database result rows were manually inserted.

## Screenshots

- [Live Astro dashboard](shellsweep-live-desktop.png)
- [Full dashboard including recent detections and agent activity](shellsweep-live-desktop-full.png)
- [Mobile overview](shellsweep-live-mobile.png)
- [Light theme](shellsweep-live-light.png)
- [Classic analysis view showing the actual harmless YARA match and native reviewed-content result](shellsweep-live-analysis-yara.png)

The review branch containing these files is documentation-only and separate from the tested code branch.
