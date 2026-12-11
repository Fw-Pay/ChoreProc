# ChoreProc security tests: before (2026-12-10 19:51)

| # | Test | Threat | Expected | Actual | Result |
|---|---|---|---|---|---|
| 1 | No login token | T09 | 401 | 401 Unauthorized | PASS |
| 2 | Forged token (random text) | T09 | 401 | 401 Unauthorized | PASS |
| 3 | Tampered token (signature changed) | T09 | 401 | 401 Unauthorized | PASS |
| 4 | Spoofed X-User-Id header (Phase 1 trick) to read B's home | T09, T03 | 403 | 200 0 item(s) returned | FAIL |
| 5 | User A reads another household's chores | T08 | 403 | 200 0 item(s) returned | FAIL |
| 6 | User A reads another household's members | T08 | 403 | 200 1 item(s) returned | FAIL |
| 7 | User A adds a chore to another household | T08, T06 | 403 | 201 {"id": "0ad42f8f-f092-43ad-8d3a-b53fc66366fe"} | FAIL |
| 8 | Member B tries owner action: add a chore | T12 | 403 | 201 {"id": "9626ba7e-24e6-42b8-957e-1c9a346bedd4"} | FAIL |
| 9 | Member B tries owner action: add a member as owner | T12 | 403 | 400 Yussuf Yussuf is already in this household | FAIL |
| 10 | Member B marks the owner's chore done | T06 | 403 | 200 {"id": "e676235f-302c-496c-ac5c-baf731cd6201", "status": "do | FAIL |
| 11 | Member B marks own chore done (should work) | Usability | 200 | 200 {"id": "47b676d5-3945-48cb-9218-656262c16b69", "status": "do | PASS |
| 12 | Owner A adds a chore (should work) | Usability | 201 | 201 {"id": "d4981be0-96ab-46e8-874a-3f7c2d9fe175"} | PASS |
| 13 | Invalid household ID in URL | T05 | 400 | 200 0 item(s) returned | FAIL |
| 14 | Oversized chore title (81 characters) | T05 | 400 | 400 'title' must be 80 characters or fewer | PASS |
| 15 | Malformed JSON body gets a generic error | T13 | 400 | 400 Request body must be JSON | PASS |
| 16 | Script in chore title is stored as plain text | T04 | 201 | 201 {"id": "2435ef58-644c-4205-bdc6-7f637de5ae65"} (check it shows as text in the browser) | PASS |
| 17 | Burst of 60 requests is throttled | T11 | 429 | 429 2 of 60 got 429 | PASS |
| 18 | Plain HTTP to the site redirects to HTTPS | T07 | 301 | 301 &lt;html>
&lt;head>&lt;title>301 Moved Permanently&lt;/title>&lt;/head>
&lt; | PASS |
| 19 | Direct S3 file URL is blocked | T15 | 403 | 403 &lt;?xml version="1.0" encoding="UTF-8"?>
&lt;Error>&lt;Code>AccessDe | PASS |

**11 of 19 passed.**
