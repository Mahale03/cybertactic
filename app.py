"""CyberTactic AI — FastAPI server.

Run:  uvicorn app:app --reload
Then open http://127.0.0.1:8000
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse

from detector import analyze_email
from detector import llm

app = FastAPI(title="CyberTactic AI", version="1.0.0")

INDEX = (Path(__file__).parent / "static" / "index.html").read_text(encoding="utf-8")


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return INDEX


@app.get("/api/status")
def status() -> dict:
    return {"llm_enabled": llm.available(), "engine": "hybrid" if llm.available() else "heuristic"}


@app.post("/api/analyze")
async def analyze(
    text: str = Form(default=""),
    file: UploadFile | None = File(default=None),
) -> JSONResponse:
    raw = text or ""
    is_eml = False
    if file is not None:
        content = await file.read()
        raw = content.decode("utf-8", errors="replace")
        is_eml = file.filename.lower().endswith(".eml")

    if not raw.strip():
        return JSONResponse(
            {"error": "Provide email text or upload an .eml file."}, status_code=400
        )

    report = analyze_email(raw, is_eml=is_eml)
    return JSONResponse(report)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=False)
