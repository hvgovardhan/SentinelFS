# SentinelFS Backend

FastAPI + SQLite + ReportLab forensic analysis engine.

## Run Server
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

## Run Tests
```powershell
.\.venv\Scripts\python.exe -m pytest tests -v
```
