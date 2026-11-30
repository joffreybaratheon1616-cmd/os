# ==============================================================================
# Private Session Manager — Centralized Multi-Language System (i18n)
# ==============================================================================
"""
Per-user language storage backed by MongoDB (via db_manager) with English fallback.
Never uses a global mutable language variable.
"""

import json
import os
from typing import Dict, Optional, Tuple

from db import db_manager

SUPPORTED_LANGUAGES: Tuple[Tuple[str, str], ...] = (
    ("en", "🇬🇧 English"),
    ("hi", "🇮🇳 हिन्दी"),
    ("ru", "🇷🇺 Русский"),
    ("bn", "🇧🇩 বাংলা"),
    ("ur", "🇵🇰 اردو"),
)
SUPPORTED_LANG_CODES = {code for code, _ in SUPPORTED_LANGUAGES}
DEFAULT_LANGUAGE = "en"

_TRANSLATIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "translations")
_CATALOG: Dict[str, Dict[str, str]] = {}


def load_translations(force_reload: bool = False) -> Dict[str, Dict[str, str]]:
    """Load all language JSON files from translations/ directory."""
    if _CATALOG and not force_reload:
        return _CATALOG
    _CATALOG.clear()
    for code, _ in SUPPORTED_LANGUAGES:
        path = os.path.join(_TRANSLATIONS_DIR, f"{code}.json")
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                _CATALOG[code] = {str(k): str(v) for k, v in data.items()}
            else:
                _CATALOG[code] = {}
        else:
            _CATALOG[code] = {}
    return _CATALOG


def normalize_lang(lang: Optional[str]) -> str:
    code = str(lang or DEFAULT_LANGUAGE).strip().lower()
    return code if code in SUPPORTED_LANG_CODES else DEFAULT_LANGUAGE


def get_user_lang(user_id: Optional[int]) -> str:
    """Synchronously read per-user language from db_manager cache (defaults to 'en')."""
    if user_id is None:
        return DEFAULT_LANGUAGE
    return normalize_lang(db_manager.get_cached_user_language(user_id, default=DEFAULT_LANGUAGE))


async def fetch_user_lang(user_id: Optional[int]) -> str:
    """Asynchronously fetch per-user language from MongoDB (defaults to 'en')."""
    if user_id is None:
        return DEFAULT_LANGUAGE
    lang = await db_manager.get_user_language(user_id, default=DEFAULT_LANGUAGE)
    return normalize_lang(lang)


async def set_user_lang(user_id: int, lang_code: str) -> str:
    """Persist a user's selected language independently in MongoDB."""
    code = normalize_lang(lang_code)
    await db_manager.set_user_language(int(user_id), code)
    return code


def t(key: str, lang: Optional[str] = None, **kwargs) -> str:
    """Translate a key for a given language with English fallback and safe formatting."""
    catalog = load_translations()
    code = normalize_lang(lang)
    text = catalog.get(code, {}).get(key)
    if text is None:
        text = catalog.get(DEFAULT_LANGUAGE, {}).get(key, key)
    if kwargs:
        try:
            return text.format(**kwargs)
        except Exception:
            return text
    return text


def t_user(key: str, user_id: Optional[int] = None, **kwargs) -> str:
    """Translate a key using a specific user's configured language."""
    return t(key, lang=get_user_lang(user_id), **kwargs)


def language_button_label(code: str, current_lang: str) -> str:
    """Return button label with ✅ next to the currently selected language."""
    norm_current = normalize_lang(current_lang)
    for lang_code, label in SUPPORTED_LANGUAGES:
        if lang_code == code:
            return f"{label} ✅" if lang_code == norm_current else label
    return code


load_translations()
