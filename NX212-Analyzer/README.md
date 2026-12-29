# Analyzer

**Windows Forensics | NX212 | Cyberium Simulator**

I built Analyzer to collect evidence from disk images and Windows memory dumps. It brings recovered files, network traces and system records together in a report that an investigator can review alongside the original evidence.

[View the original report with screenshots](NX212-Analyzer.pdf)

## What it does

The script checks the input file and required tools, then follows a disk or memory workflow. For disk images, it recovers files and searches for readable strings. For memory dumps, it identifies the Windows profile and uses Volatility to examine processes, connections and registry hives. Both workflows look for packet captures and save the results with a report in a ZIP archive.

## What I added

I added an integrity check that calculates a SHA-256 hash before and after processing. The report records both values so the investigator can check whether the input changed during analysis.

## Lab results

The disk run recovered **11 files** from an NTFS image. The memory run identified the WinXPSP3x86 profile and reported **17 processes, 2 TCP connection records and 13 registry hives**. It also recovered a capture containing 133 packets. The before and after hashes matched for both inputs.

## Tools

Bash, Bulk Extractor, Foremost, Binwalk, Strings, Volatility 2.5 and sha256sum

## Inside the report

Pages 1-2 cover disk recovery. Pages 3-4 show the memory findings and integrity checks.

[Back to the portfolio](../README.md)
