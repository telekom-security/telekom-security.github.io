---
title: 'Multiple vulnerabilities in dormakaba MATRIX'
header: 'Multiple vulnerabilities in dormakaba MATRIX'
og_description: 'Multiple vulnerabilities including unauthenticated EL Injection leading to remote code execution and HQL/SQL injections in dormakaba´s MATRIX products (CVEs pending)'
tags: ['advisories']
cwes: ['CWE-89 (SQL Injection)', 'CWE-917 (EL Injection)', 'CWE-470', 'CWE-94 (Code Injection)']
affected_product: 'MATRIX'
vulnerability_release_date: '2026-12-17'
cve: ['CVE-pending']
---

Several vulnerabilities were discovered during an engagement that included dormakaba's MATRIX ONE.<!--more-->

### Details

* **Product(s):** MATRIX series: MATRIX ONE, MATRIX Professional, MATRIX Cloud
* **Affected Versions:**  all versions up to and including 4.5.x/4.6.5/4.7.3
* **Vulnerability Types:** EL Injection, Code Injection, SQL/HQL Injection
* **Risk Level:** Critical
* **Vendor URL:** [DKSA-26-14-121](https://assets.ctfassets.net/y0dk4vkszqeh/6ctGhjQvEbeWS3cw5XH5bh/a1cc6f4c6f41f61b7af0a8466cf2844f/DKSA-26-14-121_MATRIX.pdf); <https://www.dormakabagroup.com/en/security-advisories>
* **Vendor acknowledged vulnerabilities:** Yes
* **Vendor Status:** Patch released
* **CVEs:** *pending*

### CVE-pending: SQL-Injection in Badge-Management

The badge management function does not sufficiently validate a user-supplied input
value before using it in a database query. The issue can be exploited by an
authenticated user with a low-privileged account that has access to badge
management.

### CVE-pending: EL-Injection in Image Rendering Component

A component of the MATRIX web application that is used for image rendering
processes a request parameter without sufficient validation and integrity protection. The affected function can be reached without prior authentication

An attacker (unauthenticated) could use this functionality to execute code remotely on the server and thereby gain control the system.

### CVE-pending: Unauthenticated Class Selection in Image Rendering Component

The image rendering component allows an externally supplied parameter to
influence which of the renderer functions provided by the application is used. Practical impact is limited to functions already part of the application.

### CVE-pending: Stored SQL Injection in User Management (Admin Context)

A function of the user management does not sufficiently validate a stored value
before using it in a database statement. An attacker requires administrative
privileges to exploit this vulnerability.

### CVE-pending: Missing Sandbox in the Time Management Script Editor

The script editor used for custom time-management calculation logic executes
stored scripts without a security sandbox. A user who can create and run a script
can therefore execute operating system commands on the application server.

### Timeline {#timeline}

- **May 11, 2026:** Initial contact to the vendor
- **May 11, 2026:** Vendor acknowledges responsible disclosure request
- **May 27, 2026:** Initial vulnerability report sent to vendor
- **June 15, 2026:** Vendor acknowledges the reported findings
- **October, 2026:** Advisory disclosure to customers in critical sectors
- **December 14, 2026:** Final planned disclosure date.
- **December 17, 2026:** This blog post is published.

### Advisories

- [DKSA-26-14-121](https://assets.ctfassets.net/y0dk4vkszqeh/6ctGhjQvEbeWS3cw5XH5bh/a1cc6f4c6f41f61b7af0a8466cf2844f/DKSA-26-14-121_MATRIX.pdf)

### Credits

* Leonard Lewedei (<leonard.lewedei@telekom.de>)
