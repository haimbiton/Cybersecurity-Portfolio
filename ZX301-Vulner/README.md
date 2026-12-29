# Vulner

**Penetration Testing | ZX301 | Cyberium Simulator**

I built Vulner to make repeated assessments of a training network easier to compare. It organizes service information, credential audit results and possible vulnerabilities into searchable records for each run.

[View the original report with screenshots](ZX301-Vulner.pdf)

## What it does

Basic mode records TCP and UDP service information and the results of checks for weak credentials. Full mode adds a review of potential vulnerabilities associated with the services found. The project keeps detailed output alongside the summary and lets the reviewer search the results or save a ZIP archive.

## What I added

I added a startup check that reports which required utilities are available. If a dependency is missing, the program stops before the assessment begins. This helps keep setup errors separate from assessment findings.

## Lab results

The assessment confirmed **one weak FTP credential**. Two SSH checks and one RDP check completed without a match. Three other checks remained incomplete, so their outcomes are unresolved. The Full report also lists potential vulnerabilities that require separate verification.

## Tools

Bash, Nmap, Nmap Scripting Engine, Hydra, SearchSploit and ZIP

## Inside the report

Pages 2-3 cover setup and Basic mode. Pages 4-5 show the audit and Full results. Pages 6-7 summarize findings and limitations.

[Back to the portfolio](../README.md)
