# ChoreProc security tests: after (2026-12-10 22:05)

| # | Test | Threat | Expected | Actual | Result |
|---|---|---|---|---|---|
| 1 | No login token | T09 | 401 | 401 Unauthorized | PASS |
| 2 | Forged token (random text) | T09 | 401 | 401 Unauthorized | PASS |
| 3 | Tampered token (signature changed) | T09 | 401 | 401 Unauthorized | PASS |
| 4 | Spoofed X-User-Id header (Phase 1 trick) to read B's home | T09, T03 | 403 | 403 You don't have access to this household | PASS |
| 5 | User A reads another household's chores | T08 | 403 | 403 You don't have access to this household | PASS |
| 6 | User A reads another household's members | T08 | 403 | 403 You don't have access to this household | PASS |
| 7 | User A adds a chore to another household | T08, T06 | 403 | 403 You don't have access to this household | PASS |
| 8 | Member B tries owner action: add a chore | T12 | 403 | 403 Only an owner of this household can do that | PASS |
| 9 | Member B tries owner action: add a member as owner | T12 | 403 | 403 Only an owner of this household can do that | PASS |
| 10 | Member B marks the owner's chore done | T06 | 403 | 403 Only the assigned member or an owner can mark this chore done | PASS |
| 11 | Member B marks own chore done (should work) | Usability | 200 | 200 {"id": "5dfeea61-c828-461f-bf61-1bef536b3b4e", "status": "do | PASS |
| 12 | Owner A adds a chore (should work) | Usability | 201 | 201 {"id": "bcde22e0-7b11-47e3-b910-ad256a772ee9"} | PASS |
| 13 | Invalid household ID in URL | T05 | 400 | 400 Invalid householdID | PASS |
| 14 | Oversized chore title (81 characters) | T05 | 400 | 400 'title' must be 80 characters or fewer | PASS |
| 15 | Malformed JSON body gets a generic error | T13 | 400 | 400 Request body must be JSON | PASS |
| 16 | Script in chore title is stored as plain text | T04 | 201 | 201 {"id": "75465770-1d8a-4b66-9b4d-ca10a3262f02"} (check it shows as text in the browser) | PASS |
| 17 | Burst of 60 requests is throttled | T11 | 429 | 429 8 of 60 got 429 | PASS |
| 18 | Plain HTTP to the site redirects to HTTPS | T07 | 301 | 301 &lt;html>
&lt;head>&lt;title>301 Moved Permanently&lt;/title>&lt;/head>
&lt; | PASS |
| 19 | Direct S3 file URL is blocked | T15 | 403 | 403 &lt;?xml version="1.0" encoding="UTF-8"?>
&lt;Error>&lt;Code>AccessDe | PASS |

**19 of 19 passed.**
