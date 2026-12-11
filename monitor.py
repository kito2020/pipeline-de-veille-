"""Collecte des alertes cyber récentes depuis des flux RSS et le catalogue CISA KEV."""

from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import re
import tempfile
from collections import OrderedDict
from datetime import datetime, time, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import feedparser
import requests


LOGGER = logging.getLogger("veille")
STATE_FILE = Path(os.getenv("STATE_FILE", "seen.json"))
STATE_LIMIT = 5000
WINDOW_HOURS = int(os.getenv("WINDOW_HOURS", "24"))
KEYWORDS = tuple(
    keyword.strip().casefold()
    for keyword in os.getenv(
        "KEYWORDS", "CVE-,RCE,0-day,zero-day,Python,Kubernetes,Docker,Linux,APT"
    ).split(",")
    if keyword.strip()
)
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HTTP_TIMEOUT = (5, 20)

# Flux complets ou spécialisés annoncés par les éditeurs.
RSS_FEEDS = {
    "CERT-FR": "https://cert.cyber.gouv.fr/actualite/feed/",
    "Sekoia": "https://www.sekoia.com/blog/rss.xml",
    "Synacktiv": "https://www.synacktiv.com/en/feed/lastblog.xml",
    "Unit 42": "https://unit42.paloaltonetworks.com/feed/",
    "Google Project Zero": "https://googleprojectzero.blogspot.com/feeds/posts/default?alt=rss",
}


class _TextExtractor(HTMLParser):
    """Extrait le texte d'un résumé HTML sans conserver ses balises."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def plain_text(value: Any) -> str:
    if not value:
        return ""
    parser = _TextExtractor()
    try:
        parser.feed(str(value))
        parser.close()
        return re.sub(r"\s+", " ", html.unescape(" ".join(parser.parts))).strip()
    except Exception:
        return re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", str(value))).strip()


def load_seen() -> OrderedDict[str, None]:
    """Charge les identifiants dans leur ordre d'enregistrement."""
    if not STATE_FILE.exists():
        return OrderedDict()
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        values = data.get("seen", []) if isinstance(data, dict) else data
        if not isinstance(values, list):
            raise ValueError("le champ 'seen' doit être une liste")
        return OrderedDict((str(item), None) for item in values if item)
    except (OSError, json.JSONDecodeError, ValueError, TypeError) as exc:
        # Ne pas repartir d'un état vide : cela renverrait toutes les alertes historiques.
        raise RuntimeError(f"Impossible de lire {STATE_FILE}: {exc}") from exc


def remember(seen: OrderedDict[str, None], identifier: str) -> None:
    seen[identifier] = None
    seen.move_to_end(identifier)
    while len(seen) > STATE_LIMIT:
        seen.popitem(last=False)


def save_seen(seen: OrderedDict[str, None]) -> None:
    """Écrit l'état de façon atomique pour éviter un JSON tronqué."""
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=STATE_FILE.parent,
            prefix=f".{STATE_FILE.name}.", suffix=".tmp", delete=False,
        ) as temporary:
            temporary_path = temporary.name
            json.dump({"seen": list(seen.keys())[-STATE_LIMIT:]}, temporary, indent=2)
            temporary.write("\n")
        os.replace(temporary_path, STATE_FILE)
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.unlink(temporary_path)


def webhook_kind(url: str) -> str:
    configured = os.getenv("WEBHOOK_TYPE", "auto").strip().casefold()
    if configured in {"discord", "slack"}:
        return configured
    return "slack" if "hooks.slack.com" in urlparse(url).netloc.casefold() else "discord"


def send_alert(source: str, title: str, link: str, summary: str = "") -> bool:
    """Envoie une alerte; renvoie False en simulation et lève une erreur à l'échec."""
    webhook_url = os.getenv("WEBHOOK_URL", "").strip()
    description = summary[:3000] + ("…" if len(summary) > 3000 else "")
    if not webhook_url:
        LOGGER.info("[DRY-RUN] [%s] %s — %s", source, title, link)
        return False

    if webhook_kind(webhook_url) == "slack":
        message = f"*[{source}] <{link}|{title}>*"
        if description:
            message += f"\n{description}"
        payload = {"text": message}
    else:
        payload = {"embeds": [{
            "title": f"[{source}] {title}"[:256],
            "url": link,
            "description": description or "Aucun résumé fourni.",
            "color": 15158332,
        }]}

    response = requests.post(webhook_url, json=payload, timeout=HTTP_TIMEOUT)
    response.raise_for_status()
    return True


def published_at(entry: Any) -> datetime | None:
    """Retourne la date RSS en UTC, en utilisant les champs parsés par feedparser."""
    for field in ("published_parsed", "updated_parsed", "created_parsed"):
        value = entry.get(field)
        if value:
            try:
                return datetime(*value[:6], tzinfo=timezone.utc)
            except (TypeError, ValueError, OverflowError):
                continue
    return None


def entry_identifier(source: str, title: str, link: str, published: datetime | None) -> str:
    canonical = link.strip() or f"{title.strip()}|{published.isoformat() if published else ''}"
    return f"rss:{source}:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def matches_keywords(title: str, summary: str) -> bool:
    content = f"{title} {summary}".casefold()
    for keyword in KEYWORDS:
        if keyword in {"apt", "rce"}:
            if re.search(rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])", content):
                return True
        elif keyword in content:
            return True
    return False


def check_rss(seen: OrderedDict[str, None], cutoff: datetime) -> tuple[int, int]:
    alerts = 0
    errors = 0
    session = requests.Session()
    session.headers.update({"User-Agent": "veille-cyber-rss/1.0 (+GitHub Actions)"})
    for source, url in RSS_FEEDS.items():
        try:
            response = session.get(url, timeout=HTTP_TIMEOUT)
            response.raise_for_status()
            feed = feedparser.parse(response.content)
            if feed.bozo:
                LOGGER.warning("Flux %s signalé comme mal formé: %s", source, feed.bozo_exception)
            if not feed.entries:
                LOGGER.warning("Aucun article lu dans le flux %s (%s)", source, url)
            for entry in feed.entries:
                title = plain_text(entry.get("title", "")) or "Article sans titre"
                summary = plain_text(entry.get("summary", ""))
                link = str(entry.get("link", "")).strip()
                date = published_at(entry)
                if date is None or date < cutoff:
                    continue
                if not matches_keywords(title, summary):
                    continue
                identifier = entry_identifier(source, title, link, date)
                if identifier in seen:
                    continue
                if send_alert(source, title, link or url, summary):
                    remember(seen, identifier)
                    alerts += 1
        except (requests.RequestException, ValueError, TypeError) as exc:
            errors += 1
            LOGGER.error("Échec du flux %s (%s): %s", source, url, exc)
    return alerts, errors


def check_cisa_kev(seen: OrderedDict[str, None], cutoff: datetime) -> tuple[int, int]:
    """Traite les vulnérabilités ajoutées au KEV dans la fenêtre récente."""
    try:
        response = requests.get(CISA_KEV_URL, timeout=HTTP_TIMEOUT)
        response.raise_for_status()
        catalog = response.json()
        vulnerabilities = catalog.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise ValueError("format JSON KEV inattendu: champ vulnerabilities absent")
    except (requests.RequestException, ValueError, TypeError) as exc:
        LOGGER.error("Échec de récupération du catalogue CISA KEV: %s", exc)
        return 0, 1

    alerts = 0
    for vulnerability in vulnerabilities:
        cve_id = str(vulnerability.get("cveID", "")).strip()
        date_added = str(vulnerability.get("dateAdded", "")).strip()
        if not cve_id or not date_added:
            continue
        try:
            # CISA ne publie qu'une date (pas d'heure): inclure toute la date de cutoff
            # évite de manquer une entrée ajoutée aujourd'hui avant l'heure courante.
            added_date = datetime.combine(datetime.fromisoformat(date_added).date(), time.min, tzinfo=timezone.utc)
        except ValueError:
            LOGGER.warning("Date CISA invalide pour %s: %s", cve_id, date_added)
            continue
        if added_date.date() < cutoff.date():
            continue
        identifier = f"cisa-kev:{cve_id}"
        if identifier in seen:
            continue
        name = str(vulnerability.get("vulnerabilityName", "Vulnérabilité exploitée"))
        vendor = str(vulnerability.get("vendorProject", ""))
        product = str(vulnerability.get("product", ""))
        action = str(vulnerability.get("requiredAction", ""))
        description = " | ".join(part for part in (
            f"Produit : {vendor} {product}".strip() if vendor or product else "",
            f"Action recommandée : {action}" if action else "",
            f"Ajouté au catalogue le {date_added}",
        ) if part)
        if not matches_keywords(f"{cve_id} {name}", description):
            continue
        link = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        try:
            if send_alert("CISA KEV (exploité)", f"{cve_id} — {name}", link, description):
                remember(seen, identifier)
                alerts += 1
        except requests.RequestException as exc:
            LOGGER.error("Échec d'envoi de l'alerte %s: %s", cve_id, exc)
            return alerts, 1
    return alerts, 0


def main() -> int:
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(message)s",
    )
    if WINDOW_HOURS <= 0:
        LOGGER.error("WINDOW_HOURS doit être strictement positif")
        return 2
    try:
        seen = load_seen()
    except RuntimeError as exc:
        LOGGER.error("%s", exc)
        return 2

    cutoff = datetime.now(timezone.utc) - timedelta(hours=WINDOW_HOURS)
    LOGGER.info("Début de la veille: fenêtre de %d h depuis %s", WINDOW_HOURS, cutoff.isoformat())
    _, cisa_errors = check_cisa_kev(seen, cutoff)
    _, rss_errors = check_rss(seen, cutoff)
    try:
        save_seen(seen)
    except OSError as exc:
        LOGGER.error("Impossible de sauvegarder l'état: %s", exc)
        return 2
    error_count = cisa_errors + rss_errors
    LOGGER.info("Fin de la veille: %d identifiants mémorisés, %d source(s) en erreur", len(seen), error_count)
    return 1 if error_count else 0


if __name__ == "__main__":
    raise SystemExit(main())
