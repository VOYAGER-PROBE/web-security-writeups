# Broken Access Control — IDOR Lab Writeups

**Author:** Yagnesh Poojary  
**Course:** Nahamsec Hands-On Web Exploitation  
**Profile:** [TryHackMe](https://tryhackme.com/p/Ryuk77) | [GitHub](https://github.com/VOYAGER-PROBE/web-security-writeups) | [LinkedIn](https://www.linkedin.com/in/yagnesh-poojary-7b7a161a8)

> Personal lab writeups documenting hands-on Broken Access Control and IDOR testing. Each writeup covers the vulnerability concept, testing methodology, payloads used, and key takeaways for real-world assessments.

---

## Table of Contents

1. [What is Broken Access Control?](#what-is-broken-access-control)
2. [What is IDOR?](#what-is-idor)
3. [Lab 1 — Fuzzing for IDs & Parameter Manipulation](#lab-1--fuzzing-for-ids--parameter-manipulation)
4. [Lab 2 — IDOR via UUID Manipulation](#lab-2--idor-via-uuid-manipulation)
5. [IDOR Testing Checklist](#idor-testing-checklist)
6. [Key Takeaways](#key-takeaways)

---

## What is Broken Access Control?

Broken Access Control occurs when an application fails to properly enforce restrictions on what authenticated users are allowed to do or access. It is consistently ranked #1 in the OWASP Top 10.

**Two core concepts:**
- **Authentication** — confirms *who* you are (login)
- **Authorization** — confirms *what* you are allowed to access (permission check)

Broken Access Control is an **authorization** failure. The user is legitimately logged in, but the application fails to verify whether they have permission to access a specific resource.

**Common examples:**
- Accessing another user's account, files, or data by modifying an ID
- Performing admin actions as a regular user
- Bypassing access controls by manipulating URLs, API parameters, or request bodies

---

## What is IDOR?

**Insecure Direct Object Reference (IDOR)** is a specific type of Broken Access Control where an application exposes a direct reference to an internal object (database record, file, user ID) and fails to verify whether the requesting user is authorized to access it.

**Simple example:**
```
Logged in as user 105 → /invoice?id=105 returns my invoice
Change to /invoice?id=106 → returns another user's invoice
```
The server returned the resource based purely on the ID supplied — no ownership check was performed.

---

## Lab 1 — Fuzzing for IDs & Parameter Manipulation

**Vulnerability Type:** IDOR via parameter manipulation and hidden parameter discovery  
**Difficulty:** Practitioner

### Concept

When an endpoint returns or modifies user data, the visible parameters in the request are not always the only ones the server accepts. Hidden or alternate parameter names may exist and may lack proper authorization checks.

### Original Request

```http
POST /settings HTTP/1.1

{
    "request-id": "KW34BPD1GP6G8WJC7Z0J",
    "user_id": "2",
    "csrf": "...",
    "web_session": "..."
}
```

### Response

```json
{
  "username": "samanthaw5",
  "email": "samantha.walker31@fakemail.com",
  "tel": "555 444 1063"
}
```

`user_id: 2` is clearly controlling which user's data is returned — making it an immediate IDOR candidate.

---

### Step 1 — Manipulate Existing IDs

First test: simply change `user_id` to other values.

```json
"user_id": "1"   → admin account?
"user_id": "3"   → another user?
"user_id": "999" → does user exist?
```

**Possible outcomes and what they mean:**

| Response | Meaning |
|---|---|
| Returns another user's data | Direct IDOR confirmed |
| `{"error":"Unauthorized"}` | Authorization check exists |
| `{"error":"User does not exist"}` | Valid for user enumeration |

---

### Step 2 — Remove Parameters

Remove parameters one at a time to understand what the backend relies on:

```json
{ "request-id": "KW34BPD1GP6G8WJC7Z0J" }
```
or
```json
{ "csrf": "..." }
```

Sometimes the backend ignores certain fields and derives user identity from a single parameter. Removing others isolates which parameter is actually controlling access.

---

### Step 3 — Add Hidden Parameters

The key insight: backends often support parameter names not visible in the normal request flow.

Test by adding alternate identifiers:

```json
{ "user_id": "2", "id": "1" }
{ "user_id": "2", "uid": "1" }
{ "user_id": "2", "account_id": "1" }
{ "user_id": "2", "profile_id": "1" }
{ "user_id": "2", "email": "victim@example.com" }
```

### Why Error Messages Are Valuable

Adding an unknown field returned:
```json
{ "error": "Missing user id variable" }
```

This single error message reveals:
- The server explicitly checks for a `user id` parameter — leaking implementation details
- The backend relies heavily on user identifiers internally
- Hidden parameter names likely exist that match this pattern

---

### Step 4 — Fuzz Alternate Parameter Names

Common parameter names to test:

```
id, uid, userid, user_id, user, account, account_id,
member_id, customer_id, profile_id, owner_id
```

Test each one with value `1` (or another user's known ID) and observe response differences.

---

### Step 5 — HTTP Parameter Pollution

Supply multiple competing identifiers simultaneously:

```json
{
    "user_id": "2",
    "account_id": "1"
}
```

Key questions:
- Which ID does the backend trust?
- Does it prioritize `account_id` over `user_id`?
- Does it check authorization on one but not the other?

This technique often surfaces inconsistent authorization enforcement across different parameters.

---

### Step 6 — Examine JavaScript Files

Always inspect client-side JavaScript for hidden API endpoints:

```javascript
app.js / main.js / bundle.js / chunk.js
```

Search for:
```javascript
user_id / account_id / customer_id / profile_id / owner_id
```

These often reveal undocumented endpoints such as:
```
/api/user/1
/api/profile/1
/api/settings/1
```

Which can then be tested independently for IDOR.

---

### Indicators You Are Close to an IDOR

| Signal | What It Means |
|---|---|
| Different response lengths | Server is returning different data sets |
| Different error messages (`invalid id` vs `access denied`) | Distinguishes valid/invalid/unauthorized users |
| Different response times | Valid IDs trigger DB lookups; invalid IDs return immediately |
| Unexpected data in response | Another user's records being returned |

---

## Lab 2 — IDOR via UUID Manipulation

**Vulnerability Type:** IDOR via UUID leakage and reuse  
**Key Lesson:** UUIDs are not an authorization control

### Concept

Many developers assume that replacing sequential IDs (`/profile/1001`) with UUIDs (`/profile/f2c5eae7-...`) prevents IDOR. This is a dangerous misconception. UUIDs provide **unpredictability**, not **authorization**. Once a UUID is leaked anywhere in the application, it can be used to access the associated resource if authorization checks are missing.

---

### Application Flow

#### Step 1 — Report a User

Reporting a user generated this URL:
```http
https://target.ctfhub.io/report?user=eva
```

The `user` parameter controls which user's report data is returned.

#### Step 2 — Modify the User Parameter

Changing the username to another valid user returned:
```json
{
  "report_id": 123,
  "report_from_user": "f2c5eae7-c959-4940-ba5f-cb10a8760f92",
  "report_about_user": "d96b6d5c-89b2-41ef-a4bf-2e82f28b6a7b"
}
```

Two valid internal UUIDs were now exposed — leaked through an unrelated feature (the reporting system).

#### Step 3 — Discover Additional Endpoints

Further enumeration revealed:
```http
/settings/f2c5eae7-c959-4940-ba5f-cb10a8760f92
```

Accessing this with the attacker's own UUID returned profile data — confirming UUIDs control resource access on the settings endpoint.

#### Step 4 — Substitute the Leaked UUID

Replace the attacker's UUID with the victim's UUID obtained from the report endpoint:

```http
GET /settings/d96b6d5c-89b2-41ef-a4bf-2e82f28b6a7b
```

**Result:** Victim's full profile data returned — IDOR confirmed.

---

### Why This Is IDOR Despite Using UUIDs

```
Authentication ✔ — user is logged in
Authorization ✘ — server never checked ownership of the UUID
```

The server simply returned whatever record matched the supplied UUID. It never asked:
> "Does this logged-in user have permission to access this UUID?"

**Secure implementation:**
```python
if requested_uuid != logged_in_user.uuid:
    return 403 Forbidden
```

---

### Sequential ID vs UUID — The Real Difference

| Type | Example | Enumeration Risk | Authorization Risk |
|---|---|---|---|
| Sequential ID | `/profile/1001` | High — easy to guess | Present if no auth check |
| UUID | `/profile/f2c5eae7-...` | Low — hard to guess | **Still present** if leaked and no auth check |

The attack surface changes — guessing is harder — but the vulnerability class remains identical if authorization is missing.

---

### Where UUIDs Get Leaked

Always collect identifiers from every part of the application:

- API responses
- Report/notification features
- Chat or message systems
- Audit logs
- WebSocket messages
- JavaScript files
- GraphQL responses
- URL parameters in emails or shared links

In this lab, the UUID was leaked through the reporting feature — a completely separate function from the settings endpoint that was ultimately exploited.

---

### Extending the Attack — What Else to Test

Once a UUID-based IDOR is confirmed on one endpoint, test the same UUID across all HTTP methods and functions:

```http
GET    /profile/{uuid}      → Read another user's data
PUT    /settings/{uuid}     → Modify another user's settings
PATCH  /profile/{uuid}      → Partial update of another user's profile
DELETE /user/{uuid}         → Delete another user's account
POST   /user/{uuid}/makeAdmin → Privilege escalation
```

**Impact by data type:**

| Data Exposed | Severity |
|---|---|
| Username / Email / Phone | Privacy breach |
| Orders / Messages | Sensitive data disclosure |
| Financial records | High severity |
| Admin account access | Critical — privilege escalation |
| Account settings modification | Account takeover |

---

## IDOR Testing Checklist

When you find any request containing a user identifier:

**Modify:**
```
user_id=2 → user_id=1, user_id=3, user_id=0, user_id=admin
```

**Remove:**
```
Drop the parameter entirely — observe behavior change
```

**Duplicate / Pollute:**
```
user_id=2&user_id=1
{ "user_id": "2", "id": "1" }
```

**Alternate Names:**
```
id, uid, userid, user_id, account_id, profile_id, member_id, owner_id
```

**Change HTTP Method:**
```
GET → POST → PUT → PATCH → DELETE
```

**Observe:**
- Response body content
- HTTP status codes
- Response size differences
- Error message wording
- Response timing

---

## Key Takeaways

**IDOR Rule:** If changing any identifier (ID, UUID, username, email, order number, document reference) gives access to another user's resource — IDOR exists. The *type* of identifier is irrelevant. Missing authorization is the vulnerability.

**UUID misconception:** UUIDs prevent enumeration, not IDOR. Once leaked through any application feature, they can be replayed against any endpoint that lacks ownership verification.

**Hidden parameters:** The normal request is not the complete picture. Backends often accept undocumented parameters. Fuzzing parameter names and adding unexpected identifiers frequently surfaces authorization gaps invisible during normal application use.

**JavaScript is your friend:** Client-side code often reveals API endpoints, parameter names, and object references that never appear in the normal user flow — all potential IDOR targets.

---

*Writeups based on hands-on lab completion from Nahamsec's Hands-On Web Exploitation course*
