"""HTTP endpoints to view, add and delete report recipients."""

from __future__ import annotations

import hmac
import os

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from taintguard.api.sentinel import get_sentinel
from taintguard.sentinel.contacts import ContactBook


def require_admin(x_admin_key: str = Header(default="")) -> None:
    """If TG_ADMIN_KEY is set, callers must send it. Unset means open (local demo)."""
    expected = os.environ.get("TG_ADMIN_KEY", "")
    if expected and not hmac.compare_digest(x_admin_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Admin key required")


router = APIRouter(
    prefix="/api/sentinel/contacts", tags=["contacts"], dependencies=[Depends(require_admin)]
)


class ContactRequest(BaseModel):
    email: str


def _book() -> ContactBook:
    sentinel = get_sentinel()
    return ContactBook(sentinel.store, sentinel.escalation.contacts)


@router.get("")
def list_contacts() -> list[str]:
    return _book().list()


@router.post("")
def add_contact(request: ContactRequest) -> list[str]:
    book = _book()
    try:
        book.add(request.email)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return book.list()


@router.delete("")
def delete_contact(email: str) -> list[str]:
    book = _book()
    if not book.remove(email):
        raise HTTPException(status_code=404, detail="That address is not on the list")
    return book.list()