#!/usr/bin/env python3
"""Upload the PQ Ready demo to the Dorien Vibecodes channel as Public, with thumbnail.

Reads TITLE and DESCRIPTION from ~/Desktop/PQReady_Video/YOUTUBE.txt. Uses the saved token
~/.secrets/youtube/token_dorienvibecodes.json and refuses to upload to any other channel.
Usage: python3 upload_youtube.py [--dry-run]
"""
import os, sys, json
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload

ROOT = os.path.expanduser("~/Desktop/PQReady_Video")
VIDEO = os.path.join(ROOT, "pq_ready_demo.mp4")
THUMB = os.path.join(ROOT, "thumbnail.png")
TOKEN = os.path.expanduser("~/.secrets/youtube/token_dorienvibecodes.json")
EXPECTED = "dorienvibecodes"

text = open(os.path.join(ROOT, "YOUTUBE.txt"), encoding="utf-8").read()
title = text.split("TITLE", 1)[1].split("DESCRIPTION", 1)[0].strip()
desc = text.split("DESCRIPTION", 1)[1].strip()
assert 0 < len(title) <= 100, f"title length {len(title)}"
assert len(desc) <= 5000 and "<" not in desc and ">" not in desc, "description too long or has angle brackets"

creds = Credentials.from_authorized_user_file(TOKEN)
if not creds.valid:
    creds.refresh(Request())
    with open(TOKEN, "w") as f:
        f.write(creds.to_json())
yt = build("youtube", "v3", credentials=creds)
ch = yt.channels().list(part="snippet", mine=True).execute()["items"][0]["snippet"]
name = (ch.get("customUrl", "") + " " + ch.get("title", "")).lower().replace(" ", "").replace("@", "")
print(f"Channel: {ch.get('title')} {ch.get('customUrl')}")
if EXPECTED not in name:
    sys.exit(f"[STOP] Token is for '{ch.get('title')}', not Dorien Vibecodes.")
print(f"Title ({len(title)}): {title}\nDescription: {len(desc)} chars\nVideo: {VIDEO}")
if "--dry-run" in sys.argv:
    sys.exit(0)

body = {"snippet": {"title": title, "description": desc, "categoryId": "28",
                    "tags": ["Codegeist", "Atlassian Forge", "post-quantum", "Jira", "Rovo", "MCP", "RSA"],
                    "defaultLanguage": "en", "defaultAudioLanguage": "en"},
        "status": {"privacyStatus": "public", "selfDeclaredMadeForKids": False, "embeddable": True}}
req = yt.videos().insert(part="snippet,status", body=body, notifySubscribers=True,
                         media_body=MediaFileUpload(VIDEO, chunksize=8 * 1024 * 1024, resumable=True))
resp = None
while resp is None:
    status, resp = req.next_chunk()
    if status:
        print(f"  {int(status.progress() * 100)}%", flush=True)
vid = resp["id"]
print(f"Uploaded: https://youtu.be/{vid}")
if os.path.exists(THUMB):
    yt.thumbnails().set(videoId=vid, media_body=MediaFileUpload(THUMB)).execute()
    print("Thumbnail set")
json.dump({"id": vid, "url": f"https://youtu.be/{vid}"}, open(os.path.join(ROOT, "youtube_result.json"), "w"))
