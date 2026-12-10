# Security policy

## Reporting a vulnerability

Report security problems privately through this repository's **private vulnerability
reporting** (the "Report a vulnerability" button on the Security tab). Do not open a public
issue, pull request or discussion for a security problem.

This applies in particular to any way to make this package **write, force, download or change
a mode** on a device, or to bypass its read-only design. Such reports must never be filed as
public issues.

Please include:

- the connector and the package version;
- what you expected and what happened;
- the smallest synthetic example that shows it.

Do not send credentials, production host names, plant tag names or captures from a live site.

## Scope

In scope: the code in this repository. Out of scope: vulnerabilities in the optional protocol
libraries (report those to their own projects) and in the devices you connect to.

## What this package does not protect against

- Modbus TCP, EtherNet/IP and S7 are plaintext protocols with no authentication. Anyone on
  the network path can read or change the traffic, and many such devices accept writes from
  any client. Keep them on a segmented control network; an S7-1200/1500 with PUT/GET access
  enabled accepts writes from any client.
- For OPC UA and ABB RWS, use read-only, least-privilege accounts on the server.
- The read-only proxies inside this package make the code easy to review; they are not a
  security boundary against other code running in the same process.
- The poll floor and the per-target lock apply within one process only.

There is no service-level agreement for responses.
