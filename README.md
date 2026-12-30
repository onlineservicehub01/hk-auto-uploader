# HK Auto Uploader
HK Auto Uploader. Admin Gmails: hammadkhalidjee988@gmail.com, hammadkhalidjee985@gmail.com.
Auto: Google Doc links -> download -> auto title/description/hashtags/thumbnail -> Facebook/YouTube upload on schedule. Report in app.
Offline: queue persists in SQLite, waiting-for-internet status, auto-resume with backoff, yt-dlp -c resume. Actual transfer needs internet.
Honest limit: real Facebook/YouTube upload needs one-time OAuth/token connect; without it jobs are prepared as ready, never faked live.
Run: PORT=8090 python3 server.py
Admin Board (admin Gmails only): all members/Gmails, Facebook accounts, Pages, YouTube channels, Google Docs (open link), schedules, jobs. Admin can open member workspace, approve/block/remove member Gmail, remove account/Page/channel/Doc, pause/resume uploading, give/revoke Page access, transfer Page/channel and reassign Docs to another account/Gmail. Member sees only own + granted. Gmail password is never shown or controlled — in-app access control only. Real Facebook/YouTube access transfer inside the platform needs platform OAuth/token.
Admin full control: edit member target name/kind/schedule/count/language/quality/thumbnail/comments/account, edit Docs/accounts, run member target now, remove/clear jobs — in-app only.
