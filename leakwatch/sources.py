"""Turn each kind of source into a list of plain items.

Item keys: uid, title, text, victim, domain, url, published, records, data_types, tags, country
"""
import hashlib
import json
import warnings
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urljoin

from bs4 import BeautifulSoup, MarkupResemblesLocatorWarning
from defusedxml import ElementTree

warnings.filterwarnings("ignore", category=MarkupResemblesLocatorWarning)

ATOM = "{http://www.w3.org/2005/Atom}"


def parse_date(value):
    """Return an ISO date, or None when the text is not a recognisable date."""
    value = str(value or "").strip()
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = parsedate_to_datetime(value)
        except (ValueError, TypeError):
            return None
    if dt.tzinfo:
        dt = dt.astimezone(timezone.utc)
    return dt.date().isoformat()


def plain(html):
    html = str(html or "")
    if "<" not in html and "&" not in html:
        return html.strip()
    return BeautifulSoup(html, "html.parser").get_text(" ", strip=True)


def _uid(*parts):
    return hashlib.sha256("\0".join(str(p) for p in parts).encode()).hexdigest()[:32]


def _item(uid, title, **kw):
    base = dict(text="", victim="", domain="", url="", published=None, records=None, data_types=[], tags=[], country="")
    return {**base, **kw, "uid": uid, "title": title}


def _json_list(body):
    data = json.loads(body)
    if isinstance(data, dict):  # some feeds wrap the list in an object
        data = next((v for v in data.values() if isinstance(v, list)), None)
    if not isinstance(data, list):
        raise ValueError("feed did not contain a list")
    return [d for d in data if isinstance(d, dict)]


def hibp(body, source):
    out = []
    for b in _json_list(body):
        if b.get("IsFabricated") or b.get("IsRetired"):
            continue
        out.append(_item(
            b["Name"], b.get("Title") or b["Name"],
            text=plain(b.get("Description")), victim=b.get("Title") or "", domain=b.get("Domain") or "",
            url=f"https://haveibeenpwned.com/Breach/{b['Name']}", published=parse_date(b.get("AddedDate")),
            records=b.get("PwnCount"), data_types=b.get("DataClasses") or [],
            tags=[] if b.get("IsVerified") else ["unverified"],
        ))
    return out


def victims(body, source):
    out = []
    for v in _json_list(body):
        victim = plain(v.get("victim") or v.get("post_title") or v.get("name"))
        if not victim:
            continue
        group = str(v.get("group") or v.get("group_name") or "unknown group")
        found = v.get("discovered") or v.get("published") or v.get("attackdate")
        # The feed also carries the leak site's address; it is deliberately not kept.
        out.append(_item(
            _uid(victim, group, found), f"{victim} listed by {group}",
            text=plain(v.get("description")), victim=victim,
            domain=str(v.get("domain") or v.get("website") or ""), published=parse_date(found),
            tags=["ransomware"], country=str(v.get("country") or "").upper(),
        ))
    return out


def rss(body, source):
    root = ElementTree.fromstring(body)
    out = []
    for e in root.iter("item"):
        link = (e.findtext("link") or "").strip()
        title = plain(e.findtext("title"))
        out.append(_item(_uid(e.findtext("guid") or link or title), title, text=plain(e.findtext("description")),
                         url=link, published=parse_date(e.findtext("pubDate"))))
    for e in root.iter(f"{ATOM}entry"):
        link_el = e.find(f"{ATOM}link")
        link = link_el.get("href", "") if link_el is not None else ""
        title = plain(e.findtext(f"{ATOM}title"))
        out.append(_item(_uid(e.findtext(f"{ATOM}id") or link or title), title, text=plain(e.findtext(f"{ATOM}summary")),
                         url=link, published=parse_date(e.findtext(f"{ATOM}updated"))))
    return out


def html(body, source):
    soup = BeautifulSoup(body, "html.parser")
    out = []
    for el in soup.select(source["item"]):
        title_el = el.select_one(source["title"]) if source.get("title") else el
        title = title_el.get_text(" ", strip=True) if title_el else ""
        if not title:
            continue
        link = title_el if title_el.name == "a" else title_el.find("a")
        url = urljoin(source["url"], link["href"]) if link and link.get("href") else source["url"]
        date_el = el.select_one(source["date"]) if source.get("date") else None
        published = parse_date(date_el.get("datetime") or date_el.get_text(strip=True)) if date_el else None
        out.append(_item(_uid(title, url), title, text=el.get_text(" ", strip=True), url=url, published=published))
    if not out:
        raise ValueError("no posts matched the 'item' and 'title' selectors; the page layout may have changed")
    return out


PARSERS = {"hibp": hibp, "victims": victims, "rss": rss, "html": html}
