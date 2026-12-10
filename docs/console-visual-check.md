# Rendering the console for a visual check

The page fetches its data in the browser, so a screenshot of the exported HTML alone shows an empty
page. Three routes were tried and two of them hang in this environment: playwright's driver never
starts, and headless chrome or wkhtmltoimage launched from a Python process that also runs a test
server in a thread blocks forever. Both work when started straight from the shell.

What works, in one shell call:

1. Start the console's static-export server as a shell background job, with `SAQR_CONSOLE_STORES` (a
   `:`-separated list of evidence stores) and `SAQR_RUNS_DB` set. `/tmp/console_serve.py` is the
   throwaway server used for this; it answers `/api/me` and `/api/console` from the real console
   builder and serves `apps/web/out`.
2. `google-chrome --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage
   --virtual-time-budget=9000 --window-size=1280,2000 --screenshot=/downloads/<name>.png
   http://127.0.0.1:8971/console`. The virtual time budget is what lets the page's own fetch land
   before the shot.
3. Kill the server in the same call; a background job does not survive the bash call.
4. Look at the PNG. Do not trust the exit code: chrome writes a file and exits 0 even when the page
   failed to load, so check the image itself.
