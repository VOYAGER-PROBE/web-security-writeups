# Web Security Writeups

Personal cybersecurity lab writeups and research notes covering web application penetration testing, vulnerability analysis, and exploitation techniques.

**Author:** Yagnesh Poojary  
**Certifications:** eJPT (INE Security) · Hacktify Certified Web Application Pentester  
**Profiles:** [TryHackMe](https://tryhackme.com/p/Ryuk77) · [LinkedIn](https://www.linkedin.com/in/yagnesh-poojary-7b7a161a8) · [Notion Portfolio](https://simple-lady-a88.notion.site/Pentesting-Knowledge-Base-07c1dbc5cf134b4f9eb6d025c109b166)

---

## About This Repository

This repository contains hands-on lab writeups built through completion of:

- **PortSwigger Web Security Academy** — all apprentice and practitioner level labs in SQL Injection and XSS
- **Nahamsec Hands-On Web Exploitation Course** — RCE, ATO, CSRF, JWT, IDOR, and more
- **TryHackMe** — web application attacks, network exploitation, and reconnaissance

Each writeup documents the vulnerability concept, testing methodology, payloads used, failed attempts and why they failed, and remediation recommendations.

---

## Writeups

| File | Topic | Labs Covered |
|---|---|---|
| [sql-injection-writeups.md](sql-injection-writeups.md) | SQL Injection | 15 labs — error-based, UNION, blind (boolean, time-based, OAST), filter bypass, second-order |
| [rce-command-injection-writeups.md](rce-command-injection-writeups.md) | RCE & Command Injection | 4 labs — ZIP filename injection, blind RCE, OAST exfiltration, command substitution |
| [broken-access-control-idor-writeups.md](broken-access-control-idor-writeups.md) | Broken Access Control / IDOR | 2 labs — parameter fuzzing, UUID manipulation |
| [account-takeover-writeups.md](account-takeover-writeups.md) | Account Takeover (ATO) | 8 labs — BOLA, method switching, cross-tenant IDOR, mass assignment, OAuth token leakage, XSS chaining |
| [csrf-writeups.md](csrf-writeups.md) | CSRF | 3 labs — GET-based CSRF, token bypass via parameter omission, Self XSS escalation |
| [jwt-writeups.md](jwt-writeups.md) | JWT Attacks | 2 labs — secret key cracking, token forging, Dev/Prod trust misconfiguration |

**Total: 34 documented labs**

---

## Vulnerability Categories Covered

- SQL Injection (Error-based, UNION, Blind, OAST, Filter bypass)
- Remote Code Execution & Command Injection
- Insecure Direct Object Reference (IDOR) / BOLA
- Account Takeover (IDOR, Mass Assignment, OAuth, XSS chaining)
- Cross-Site Request Forgery (CSRF) & Token Bypass techniques
- JSON Web Token (JWT) attacks
- Broken Access Control

---

## Tools & Technologies

| Category | Tools |
|---|---|
| Proxy & Interception | Burp Suite, Caido |
| Recon | Subfinder, Subzy, Subfinder, Nuclei |
| Platforms | PortSwigger Web Security Academy, TryHackMe |
| OS | Kali Linux |
| Languages | Python (exploit scripting) |

---

## Background

Transitioning from 4+ years in healthcare Revenue Cycle Management (RCM) into offensive security. My healthcare domain experience — handling PHI, claims data, and HIPAA-adjacent compliance workflows — gives me direct context for healthcare and compliance-focused security assessments.

Currently preparing for OSCP certification.

---

*All labs performed in legal, controlled environments. No unauthorized testing.*
