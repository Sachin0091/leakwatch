"""Draft a disclosure report from a stored finding. The researcher completes and sends it."""
from datetime import datetime, timezone
from pathlib import Path


def render(f):
    first_seen = datetime.fromtimestamp(f["first_seen"], timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    records = f"{f['records']:,} (claimed, not verified)" if f["records"] else "Not stated"
    return f"""# Possible data exposure: {f['title']}

> DRAFT. Replace every [bracketed] part and confirm the facts before sending.

**To:** [security or IT contact at the affected organisation]
**From:** [your name, contact details, independent researcher]
**Sharing:** TLP:AMBER, for the recipient and those who need it to respond

## Summary

A public source lists a possible data exposure affecting [organisation]. I have not accessed your systems, and I have not
downloaded, tested or shared any leaked data. I am reporting this so that you can check it.

## What was observed

| Item | Detail |
|---|---|
| Listing | {f['title'].replace('|', '/')} |
| Source | {f['source']} |
| Reference | {f['url'] or '[add the public reference]'} |
| Date recorded by source | {f['published'] or 'Not stated'} |
| First seen by me | {first_seen} |
| Records | {records} |
| Data types | {', '.join(f['data_types']) or 'Not stated'} |
| Why it was flagged | {', '.join(f['matched']) or 'Manual selection'} |

Source description (redacted): {f['summary'] or 'None'}

## Confidence

**[Low / Medium / High]** because [for example: only the attacker claims it / listed as verified by a second source].

This is [a claim by the attacker / a confirmed breach]. It may be old, recycled or false.

## Suggested next steps

1. Check whether the listing matches your data and preserve the relevant logs.
2. If confirmed, reset affected passwords and sessions, and require multi-factor authentication.
3. Find and close the way in before restoring service.
4. Get legal advice on informing affected people and the authorities.

## Timeline

| Date | Event |
|---|---|
| {first_seen[:10]} | Listing found |
| [date] | Organisation notified |
| [date] | Reply received |
| [date] | Police or national CERT notified |
| [date] | Public write-up, after the organisation has responded or had fair time to |
"""


def write_report(f, folder="reports"):
    path = Path(folder) / f"finding-{f['id']}.md"
    path.parent.mkdir(exist_ok=True)
    try:
        with path.open("x", encoding="utf-8") as out:  # never overwrite an edited draft
            out.write(render(f))
    except FileExistsError:
        return path, False
    return path, True
