# TES-SOC — LLM-Powered Security Incident Correlation Dashboard

A full-stack Python application that ingests high-volume physical and cyber security telemetry CSVs (door unlocks, failed logins, IAM modifications, network scans, endpoint alerts) and uses a cloud LLM (**Google Gemini** or **OpenAI**) with structured JSON schemas to correlate multi-stage attack chains into deduplicated security incidents.

## Project Structure

- `app.py` — Interactive Streamlit SOC dashboard with telemetry charts, CSV upload, incident cards, and event drill-downs.
- `backend.py` — Pydantic structured output schemas, log pre-filtering/compression, cloud LLM connectors (`google-genai` & `openai`), and an offline heuristic fallback mode.
- `generate_mock_events.py` — CLI & library generator that builds realistic security event CSVs containing benign operational noise interleaved with multi-stage cyber-physical attack chains.
- `requirements.txt` — Python dependencies.

## Quickstart

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. (Optional) Generate a standalone mock CSV via CLI
python generate_mock_events.py --output sample_security_events.csv --noise 150

# 3. Set your cloud LLM API key (or use Demo Heuristic mode inside the UI)
export GEMINI_API_KEY="your-api-key-here"
# or: export OPENAI_API_KEY="your-api-key-here"

# 4. Launch the dashboard
streamlit run app.py
```
