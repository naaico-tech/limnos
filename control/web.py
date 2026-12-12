"""Answering requests: every page answers JSON when the request sends `Accept: application/json`, and
HTML from templates/ otherwise."""
from pathlib import Path

from fastapi import HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

templates = Jinja2Templates(directory=Path(__file__).with_name("templates"))


def wants_json(request):
    return "application/json" in request.headers.get("accept", "")


def page(request, template, user, **data):
    if wants_json(request):
        return JSONResponse(jsonable_encoder(data))
    return templates.TemplateResponse(request, template, {"me": user, **data})


def done(request, url, **data):
    """Answer a successful change: JSON for API clients, a redirect for the browser."""
    return JSONResponse(jsonable_encoder(data)) if wants_json(request) else RedirectResponse(url, 303)


def bad(message):
    raise HTTPException(400, message)
