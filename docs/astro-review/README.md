# Actual Astro workspace review — controlled benign fixtures

All views were captured from the **actual running ShellSweepX staging code at 67242c7fc80bef22572dc0b8275c3bb841a6f866**. The original model was reconstructed via the repository's hash-verified compatibility bridge (5,000 preserved features, benign prediction parity). The current locked Python runtime served freshly built Astro assets and native server-rendered forms. No production data, malware, customer info, credentials, external AI or VirusTotal requests were used.

The actual app received 24 harmless manual uploads, 20 native metadata reports, four explicitly reviewed native content submissions and one upload from the browser. The resulting dashboard showed **29 analyzed files, 16 remaining metadata-only candidates, four fixture agents and 10 model flags on known-benign samples (34.48%)**. The classifier's flags are **not confirmed webshells or an accuracy benchmark**. The initial 28 analyzed files had 16 matches from a deliberately harmless literal YARA rule. The actual browser triggered a YARA re-scan of all 29 findings.

Browser checks passed: overview, Analysis, Agents, Settings, desktop and mobile, navigation, theme persistence, upload/search/content details, explicit AI triage with no API key configured, agent configuration save, YARA add/edit/rescan/delete. Both provider key fields were blank. No browser errors, non-loopback requests or mobile horizontal overflow. All inputs were deliberately benign synthetic fixtures; no result rows were inserted directly.

| Display | Desktop | Mobile |
|---|---|---|
| Overview | [Screenshot](overview-desktop.png) | [Screenshot](overview-mobile.png) |
| Analysis | [Screenshot](analysis-desktop.png) | [Screenshot](analysis-mobile.png) |
| Agents | [Screenshot](agents-desktop.png) | [Screenshot](agents-mobile.png) |
| Settings | [Screenshot](settings-desktop.png) | [Screenshot](settings-mobile.png) |

The code branch is independently CI-verified; this separate documentation branch does not change the application.
