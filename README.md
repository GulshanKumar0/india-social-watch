# India Social Watch v1.1.0

A local public-source monitoring application for Windows, using the approved India Social Watch design.
Copyright © 2027 Gulshan Kumar. All rights reserved, except third-party components under their respective licenses.

## Windows download

**[Download the standalone Windows EXE](https://github.com/GulshanKumar0/india-social-watch/releases/latest/download/IndiaSocialWatch.exe)** · [Release notes and SHA-256 checksum](https://github.com/GulshanKumar0/india-social-watch/releases/latest) · [Project website](https://gulshankumar0.github.io/india-social-watch/)

The GitHub Actions workflow builds the standalone Windows x64 EXE, executes the automated test suite and performs a packaged-app smoke test before publishing a versioned release. Releases are unsigned. No Python installation or application login is required for the standalone release.

1. Download the executable from a completed release and check the SHA-256 checksum.
2. Double-click the executable on Windows 10/11 x64. The local dashboard opens in your default browser.
3. Run a demo scan first, then configure approved public institutional sources and your own API credentials.
4. To stop monitoring, use the dashboard Stop/Exit controls.

## Optional source build

The source app requires Python 3.10+ and no third-party packages. On Windows, run `Run_Local.bat` or `python __main__.py`. To build a standalone EXE locally, run `Build_Standalone_EXE.bat` (requires an internet connection for PyInstaller).

## Use API settings
Only use public institutional sources (e.g. police, government, public-safety notices, and authorized news organizations), with the platform's explicit API access and required permissions. The source-post mode does not search arbitrary personal profiles, private messages, or unrestricted accounts. It does not bypass authentication, anti-bot safeguards, rate limits or platform rules. Its content guard is a conservative heuristic, not a full content classifier.

- **Facebook**: Meta Graph API, an approved token and the numeric IDs of eligible public Pages. The prefilled Graph API version is v24.0; adjust it to your approved app's supported version. Permissions and review may be required. It reads up to 25 recent text posts per selected Page.
- **X**: X developer API bearer token with recent-search access. Add approved institutional account handles (up to 10). It retrieves up to 50 recent posts across those permitted sources and matches keywords locally. The recent-search API is limited to its permitted recent window and may have charges and rate limits.
- **Telegram**: Bot token from your own dedicated bot plus the numeric IDs of public channels where the bot has authorized access. The Bot API reads new channel updates, not entire historical channels. The bot must not have a webhook or another active polling client. This app records update offsets and excludes private chats, unauthorized channels and forwarded posts. A dedicated bot prevents interfering with another service using that bot's update queue.

In API settings, enter the token and approved sources, confirm the authorization checkbox and save. The UI never returns saved raw tokens to the browser. Choose Live API data, select relevant platforms and run a one-time scan to check actual source health. Monitor may incur platform charges depending on account/API access; no payments or accounts are created by the app.

## X public topic counts — no handles required

Select **X public topic counts**, save an authorized X bearer token, and enter 1–10 ordinary topic words or phrases across the four supported languages. The official recent-count endpoint returns seven-day aggregate totals (retweets excluded); this mode does not request post text, profile information, personal identifiers, or seller links. The most recent complete snapshot is stored locally and can be exported. Counts for different keywords can overlap. The endpoint must be supported by your API access level; quotas and charges may apply. The other two platforms do not offer unrestricted platform-wide post search in this app; select **Live source posts** for permitted Facebook Pages and Telegram channels or approved X organizational accounts.

## Results and monitoring
- Add or remove up to 30 custom English, Hindi, Bengali (বাংলা), and Assamese (অসমীয়া) terms for source-post monitoring. Matching uses case-insensitive Unicode normalization and removes invisible joiner controls. Enter terms in each desired language; this release does not automatically translate or identify languages.
- Set one-time or continuous monitoring at 15/30/60 minute intervals. Continuous scanning only runs while the local program stays open; it does not start automatically at Windows login.
- Platform calls are bounded; the program stops between requests and respects rate-limit errors. A current request can take up to around 12 seconds to finish before Stop completes.
- Live matches are retained only when a public-safety reporting context is detected; direct trading offers are excluded by heuristic, and links, contact details and handles are redacted before storage. No raw posts or personal profile identifiers are stored. There are no direct links to suspected sellers.
- This conservative public-safety scope can omit legitimate posts, and keyword matches can be false positives. Treat hits as research leads, not proof of wrongdoing; independently verify any lead from authorized sources before acting on it.
- Results use local SQLite storage. Duplicate identifiers are hashed; demo and live results remain separate. The dashboard loads up to the latest 1,000 retained results in the selected mode. CSV export includes only the currently filtered and loaded rows.
- Choose 7, 30 or 90 days of retention. Expired records are removed when the dashboard reads results.
- The app binds only to the IPv4 loopback interface (127.0.0.1). It rejects unexpected Host and Origin values and requires a random session token for API calls. It is intentionally not a multi-user, network-accessible service.
- Windows default data directory: %LOCALAPPDATA%\IndiaSocialWatch\. The database is socialwatch.sqlite3. On Windows, API tokens are stored encrypted for the current Windows user with DPAPI in api_tokens.dpapi. Other operating systems intentionally hold tokens only in memory. Windows DPAPI was implemented but has not been verified on a Windows host in this environment.
- No admin panel or centralized storage. Keep the local computer and Windows user profile secure.

## Test and development
Use `python -m unittest -v test_isw.py` in the source directory. Tests use synthetic data and mocked API responses; they do not make live requests or use actual API credentials. The app contains official API integrations, but successful live responses require your own correctly permissioned tokens, source identifiers and developer access. Actual live responses have not been tested.

The approved web preview was used as a design reference. The local HTTP workflow and security checks were tested in Linux. The release workflow additionally performs automated testing and a packaged Windows smoke test before publishing. Actual live API connections, including X counts, remain unverified without authorized credentials.

The dashboard HTML is generated into ui.py by running `python build_ui.py`.

Official docs:
- Facebook: https://developers.facebook.com/docs/graph-api/reference/page-post/
- X: https://docs.x.com/x-api/posts/search/introduction
- Telegram: https://core.telegram.org/bots/api#getupdates

The GitHub release is packaged with PyInstaller. Its own licensing terms and applicable Python runtime license apply to the bundled components.
