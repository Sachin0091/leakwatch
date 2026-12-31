# Tor checklist for manual leak research

Goal: read and record what a public listing **claims**. Never collect the stolen data.

No checklist makes this completely safe or guarantees it is legal. It lowers the risk.

## 1. Once, before your first visit

- [ ] Ask the Nepal Police Cyber Bureau or a lawyer whether viewing leak-site listings for research is allowed. Keep the reply. Cyber Bureau: cyberbureau@nepalpolice.gov.np, 01-5319044
- [ ] Don't use an employer's or college's device or network without written permission.
- [ ] Install all macOS updates (System Settings > General > Software Update).
- [ ] Back up your Mac.
- [ ] Optional but safer: create a separate **standard** (non-admin) macOS user just for this work.

## 2. Every time, before opening Tor Browser

- [ ] Write down the one question you want to answer, for example "Does the listing name the organisation, and what does it claim?"
- [ ] Check Ransomware.live and RansomLook first. If they answer it, you don't need the gang's site.
- [ ] Close your normal browsers, email, chat apps and cloud drives.
- [ ] Copy `notes/TEMPLATE.md` to a new file for this session.
- [ ] Set a time limit, such as 30 minutes.

## 3. In Tor Browser, before any .onion site

- [ ] Let it install any update, then restart it.
- [ ] Click **Connect**.
- [ ] Shield icon > Settings > **Safest**. Restart if it asks.
- [ ] Open https://check.torproject.org. It must say you are using Tor. If not, **stop**.
- [ ] No extensions added, and no personal accounts signed in.
- [ ] Leave the window at its default size.

## 4. While you are on a listing

- [ ] Take the address from a tracker, never from a forum, advert or "Hidden Wiki". Compare two trackers if you can.
- [ ] Read only the victim list and the victim's post.
- [ ] Record the name, group, post date, claimed size, deadline and the time you looked (UTC).
- [ ] Take screenshots of the listing text only, with no personal data in view.

Never:

- Download anything, including samples, "proof" images, torrents or documents
- Open file listings or folders of stolen data
- Test a leaked password or visit a victim's internal systems
- Register, log in, pay, or message the group
- Turn on JavaScript or lower the security level to make a page work
- Paste text or links from the site into your normal browser

**Stop and close Tor Browser if** a download starts, a page asks for JavaScript, a login or a CAPTCHA, you see personal data, or anything looks illegal or disturbing. If you see child abuse material, leave at once, don't save or screenshot it, and report it to the police.

## 5. Afterwards

- [ ] Close Tor Browser completely (Cmd+Q).
- [ ] If something downloaded by accident, don't open it. Delete it and note what happened.
- [ ] Blur any personal data in screenshots, then remove their hidden details with the command below.
- [ ] Look for a second source that isn't repeating the same claim.
- [ ] Rate your confidence: Low, Medium or High, and say why.
- [ ] Report privately to the organisation first. Write "claimed" until it is confirmed.
- [ ] Don't publish the .onion address.

Remove hidden details from a screenshot (replace the file name):

```bash
exiftool -all= -overwrite_original screenshot.png
```

## Good to know

- Tor hides your address from the site. Your internet provider can still see that you use Tor.
- Tor Browser protects only what you do inside Tor Browser, not the rest of your Mac.
