# ChoreProc security tests: before vs. after Phase 3

| # | Test | Threat | Expected | Before (Phase 2) | After (Phase 3) |
|---|---|---|---|---|---|
| 1 | No login token | T09 | 401 | PASS: 401 Unauthorized | PASS: 401 Unauthorized |
| 2 | Forged token (random text) | T09 | 401 | PASS: 401 Unauthorized | PASS: 401 Unauthorized |
| 3 | Tampered token (signature changed) | T09 | 401 | PASS: 401 Unauthorized | PASS: 401 Unauthorized |
| 4 | Spoofed X-User-Id header (Phase 1 trick) to read B's home | T09, T03 | 403 | FAIL: 200 0 item(s) returned | PASS: 403 You don't have access to this household |
| 5 | User A reads another household's chores | T08 | 403 | FAIL: 200 0 item(s) returned | PASS: 403 You don't have access to this household |
| 6 | User A reads another household's members | T08 | 403 | FAIL: 200 1 item(s) returned | PASS: 403 You don't have access to this household |
| 7 | User A adds a chore to another household | T08, T06 | 403 | FAIL: 201 {"id": "0ad42f8f-f092-43ad-8d3a-b53fc66366fe"} | PASS: 403 You don't have access to this household |
| 8 | Member B tries owner action: add a chore | T12 | 403 | FAIL: 201 {"id": "9626ba7e-24e6-42b8-957e-1c9a346bedd4"} | PASS: 403 Only an owner of this household can do that |
| 9 | Member B tries owner action: add a member as owner | T12 | 403 | FAIL: 400 Yussuf Yussuf is already in this household | PASS: 403 Only an owner of this household can do that |
| 10 | Member B marks the owner's chore done | T06 | 403 | FAIL: 200 {"id": "e676235f-302c-496c-ac5c-baf731cd6201", "status": "do | PASS: 403 Only the assigned member or an owner can mark this chore done |
| 11 | Member B marks own chore done (should work) | Usability | 200 | PASS: 200 {"id": "47b676d5-3945-48cb-9218-656262c16b69", "status": "do | PASS: 200 {"id": "5dfeea61-c828-461f-bf61-1bef536b3b4e", "status": "do |
| 12 | Owner A adds a chore (should work) | Usability | 201 | PASS: 201 {"id": "d4981be0-96ab-46e8-874a-3f7c2d9fe175"} | PASS: 201 {"id": "bcde22e0-7b11-47e3-b910-ad256a772ee9"} |
| 13 | Invalid household ID in URL | T05 | 400 | FAIL: 200 0 item(s) returned | PASS: 400 Invalid householdID |
| 14 | Oversized chore title (81 characters) | T05 | 400 | PASS: 400 'title' must be 80 characters or fewer | PASS: 400 'title' must be 80 characters or fewer |
| 15 | Malformed JSON body gets a generic error | T13 | 400 | PASS: 400 Request body must be JSON | PASS: 400 Request body must be JSON |
| 16 | Script in chore title is stored as plain text | T04 | 201 | PASS: 201 {"id": "2435ef58-644c-4205-bdc6-7f637de5ae65"} (check it shows as text in the browser) | PASS: 201 {"id": "75465770-1d8a-4b66-9b4d-ca10a3262f02"} (check it shows as text in the browser) |
| 17 | Burst of 60 requests is throttled | T11 | 429 | PASS: 429 2 of 60 got 429 | PASS: 429 8 of 60 got 429 |
| 18 | Plain HTTP to the site redirects to HTTPS | T07 | 301 | PASS: 301 &lt;html>
&lt;head>&lt;title>301 Moved Permanently&lt;/title>&lt;/head>
&lt; | PASS: 301 &lt;html>
&lt;head>&lt;title>301 Moved Permanently&lt;/title>&lt;/head>
&lt; |
| 19 | Direct S3 file URL is blocked | T15 | 403 | PASS: 403 &lt;?xml version="1.0" encoding="UTF-8"?>
&lt;Error>&lt;Code>AccessDe | PASS: 403 &lt;?xml version="1.0" encoding="UTF-8"?>
&lt;Error>&lt;Code>AccessDe |
