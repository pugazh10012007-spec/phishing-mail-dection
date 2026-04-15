# Phishing Email Detection & Awareness System

This project analyzes realistic phishing email samples, flags common warning signs, classifies risk clearly, and explains each risk in simple non-technical language.

## Objectives covered
- Analyze phishing-style email samples
- Identify common phishing indicators
- Classify risk (`Low`, `Medium`, `High`, `Critical`)
- Explain findings in plain language
- Generate an awareness document to help users avoid phishing attacks

## Project structure
- `main.py` - entry point for analysis and report generation
- `web_app.py` - local web server for interactive browser interface
- `src/detector.py` - phishing indicator detection, scoring, and classification
- `src/awareness.py` - awareness report generation
- `data/email_samples.json` - sample dataset (phishing + legitimate emails)
- `AWARENESS_GUIDE.md` - ready-to-share user awareness document
- `web/index.html` - web dashboard UI
- `output/` - generated analysis outputs

## Run
```bash
python main.py
```

## Validate dataset
```bash
python validate_dataset.py
```
Or validate a custom file:
```bash
python validate_dataset.py --file path/to/samples.json
```

## Run web interface
```bash
python web_app.py
```
Then open:
```text
http://127.0.0.1:8080
```

## Generated output
After running:
- `output/analysis_results.json`: per-email findings and summary metrics
- `output/awareness_report.md`: auto-generated awareness report from detected trends

## Notes
- Uses rule-based detection (no external dependencies).
- You can add your own samples in `data/email_samples.json` to extend the project.
- Dataset shape is documented in `schemas/email_sample.schema.json`.
- Tune detector behavior in `config/detector_config.json` (indicator weights + risk thresholds).
