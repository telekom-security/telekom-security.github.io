---
title: 'XWiki HQL Injection (CVE-2026-61689): Unauthenticated Database Extraction'
header: 'XWiki HQL Injection (CVE-2026-61689): Unauthenticated Database Extraction'
og_description: 'An HQL injection in XWiki REST search could let unauthenticated users extract sensitive database values, including email addresses and password hashes (CVE-2026-61689).'
tags: ['advisories']
cwes: ['CWE-89 (SQL Injection)']
affected_product: 'XWiki'
vulnerability_release_date: '2026-12-08'
cve: ['CVE-2026-61689']
---

In a recent Red Team engagement, we had a foothold in the customer's network, but it wasn't enough to move laterally. We went back over the services we'd discovered, looking for a different route deeper into the network. <!--more-->

### A fresh lead in the lab

An exposed internal XWiki instance caught our attention. We identified the exact version it was running and set up a matching lab to hunt for zero-days before doing any further testing against the live instance.

We started with what a guest could do without signing in. Search looked ordinary enough: it should return only pages that match the query and that the guest is allowed to see. But as we read the source and tested our assumptions in the lab, we found that the application turned search input into HQL without validating it adequately. It felt like a throwback to classic SQL injection.

At first, we were looking for a direct path to code execution. Search didn't give us one. What it gave us instead was access to data a guest should never see: email addresses and password hashes. That wasn't the breakthrough we'd been looking for, but it gave us a new lead.

### From search to database exposure

XWiki supports HQL, its Hibernate Query Language, for searching and filtering content. The REST query feature takes a search expression and builds a database query from it. The vulnerable handling allowed user-controlled input to influence that query in ways the HQL validator did not adequately constrain.

That gap made it possible to infer database values through repeated queries. In our testing, we confirmed extraction of email addresses and password hashes. The same underlying issue could expose other database-backed values, including secrets stored in configuration properties. Queries could also be made expensive, creating a potential availability impact.
So we built a proof-of-concept to automate the extraction of sensitive information, confirming that the vulnerability could be exploited reliably and at scale.

![Proof-of-concept result from the version-matched XWiki lab](/assets/images/xwiki-CVE-2026-61689/xwiki-poc.png)

XWiki's password hashes were salted SHA-1, but salting doesn't prevent offline guessing against an individual hash, so a weak password could turn a database leak into an account takeover. In the engagement, that distinction mattered, since gaining remote code execution from an administrative account is straight forward if the password can be cracked.

### Back to the engagement

The lab showed us that the flaw worked.
Back in the engagement, the successful exploitation changed what we could reach.
We successfully extracted the password hash of two administrative accounts, then crafted a custom wordlist from the public-readable Xwiki site content and thereby cracked one of the passwords with hashcat in wordlist mode and a rule file.
The admin access allowed us to log in to the XWiki instance with full privileges, giving us control over the content and configuration of the wiki and running code within the context of the application.

### Making time to protect customers

We reported the discovered zero-day vulnerability to the XWiki maintainers and shared a proof of concept to help them reproduce and assess it. They confirmed the vulnerability and worked on a fix. The first remediation disabled HQL and WXQL queries through the REST API by default, closing the path that made this extraction possible.

Shipping a fix and getting it onto affected systems are two different jobs. Some XWiki customers couldn't readily upgrade to a newer release, so XWiki SAS worked with the project to get a backport to those customers. We agreed to extend the disclosure two times to give teams time to prepare, validate, and deploy the fix.

As that work progressed, the planned disclosure moved from September 29 to October 21, 2026, and then to November 1. The extra time let operators patch and verify more installations before technical details became public.

### Which versions are affected?

The following XWiki versions are affected:

- `>= 4.3-milestone-1` and `< 16.10.18`
- `>= 17.0.0-rc-1` and `< 17.10.5`
- `>= 18.0.0-rc-1` and `< 18.2.0`

The issue is fixed in XWiki `16.10.18`, `17.10.5`, and `18.2.0`. The fix disables HQL and WXQL queries in the REST API by default. Administrators should upgrade to a fixed release or an applicable distribution backport.

If an upgrade is not immediately possible, requests to the REST query endpoint can be blocked at the web server or reverse proxy. This may affect applications that rely on those queries, so validate the impact before applying the workaround.

### Technical details and proof-of-concept

The root cause is an HQL injection in the REST search path. The application checks access rights for search results, but that check does not protect database values reached through a manipulated query. The validator's restrictions on selected columns were not sufficient to prevent the query from being altered to infer other stored values.

This is why access control and query construction both matter: permission checks can correctly protect a page while a separate query interface still leaks information about the database behind it. The fix disables this query capability in the REST API unless an administrator explicitly enables it.

We shared the full proof of concept privately with the XWiki maintainers to help them verify and fix the issue. The screenshot above is from our version-matched lab, not from the engagement.
We do not share the full proof of concept publicly to prevent misuse of the vulnerability.


### Timeline {#timeline}

- **February 2026:** During a Red Team assessment, we identify and verify that a guest can extract database values through XWiki search.
- **February 2026:** We privately reported the issue to the XWiki maintainers and provide a proof-of-concept.
- **Following months:** The maintainers confirm the issue and prepare fixes for supported release branches.
- **Remediation period:** XWiki SAS and the maintainers coordinate a backport for customers who cannot readily upgrade. We extend the disclosure window to give those customers time to patch.
- **September 29, 2026:** Initial planned disclosure date.
- **October 21, 2026:** Revised planned disclosure date.
- **November 1, 2026:** Final planned disclosure date, allowing more time for operators to deploy and verify fixes.
- **November 2, 2026:** This advisory is published with the patched releases.

### Credits


Thank you to the XWiki maintainers for confirming the issue, preparing fixes across supported release branches, and coordinating the disclosure with affected organizations.

The vulnerability was discovered and reported by Deutsche Telekom's Red Team.
If you have questions regarding the vulnerability or are interested in our [security offerings](https://geschaeftskunden.telekom.de/business/loesungen/digitalisierung/cyber-security), including Red Team assessments, feel free to contact <span class="obf" data-obf="Y21Wa2RHVmhiVUIwWld4bGEyOXRMbVJs">[loading (JS)...]</span>.

### Advisories

- [CVE-2026-61689](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-61689)
- [GHSA-jmmc-wjpc-pg34](https://github.com/xwiki/xwiki-platform/security/advisories/GHSA-jmmc-wjpc-pg34)

