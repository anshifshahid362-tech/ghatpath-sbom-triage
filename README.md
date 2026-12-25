# Task 4: SBOM Vulnerability Triage Tool

## Summary for management (plan date: 1 December 2026)

**What is the problem?**
Our software is built from many ready-made parts made by others. Some of these parts have known weaknesses. We checked our public booking website and booking service and found 41 warnings. The five most urgent are all in the booking website, which anyone on the internet can reach.

**Why does it matter?**
Three of these five weaknesses are already being used by attackers. If we do nothing, someone could misuse our booking website, which may harm our customers and stop bookings.

**What is late?**
Three of the five are already past their repair date. Two more must be repaired by 8 December.

**What I ask for**
1. Give the web team time this week to update the five parts in our table.
2. Ask the web team to test the website after each update, especially where the new version is a big change.
3. Check progress on 8 December.

**What we do not know yet**
We have not checked the second warning list, or the other four programs. There may be more problems than these.
## The first five fixes

| Program | Part | Now | Update to | Who | Priority | Until |
|---|---|---|---|---|---|---|
| booking-web | kav-parse | 2.4.0-rc.2 | 2.4.0 | Web team | P1 | 2026-11-09 |
| booking-web | pex-auth | 4.1.0 | 4.1.2 | Web team | P1 | 2026-12-08 |
| booking-web | bha-crypt | 0.3.6 | 1.0.0 | Web team | P1 | 2026-12-08 |
| booking-web | gol-queue | 2.4.0 | 2.4.1 | Web team | P2 | 2026-09-01 |
| booking-web | nar-auth | 0.6.0 | 1.2.2 | Web team | P2 | 2026-09-24 |

Six version tests: run python versions.py
