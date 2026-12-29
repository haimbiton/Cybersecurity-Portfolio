# Haim Biton | Cybersecurity Portfolio

Four projects from my cybersecurity training, documented in **23 pages of original lab reports**. I used Bash to collect evidence, summarize results and check what each exercise demonstrated.

## Project reports

| Project | Focus | Original PDF |
| --- | --- | --- |
| [Analyzer](NX212-Analyzer/README.md) | Windows forensics | [NX212 / 4 pages](NX212-Analyzer/NX212-Analyzer.pdf) |
| [Checker](NX220-Checker/README.md) | SOC exercise logging | [NX220 / 5 pages](NX220-Checker/NX220-Checker.pdf) |
| [GhostLogin](NX201-GhostLogin/README.md) | SSH authentication review | [NX201 / 7 pages](NX201-GhostLogin/NX201-GhostLogin.pdf) |
| [Vulner](ZX301-Vulner/README.md) | Assessment reporting | [ZX301 / 7 pages](ZX301-Vulner/ZX301-Vulner.pdf) |

## Selected results

- **Analyzer** recovered 11 files from an NTFS image. The memory analysis identified 17 processes and 2 TCP connection records. Both inputs retained their original SHA-256 hashes.
- **Checker** grouped nine exercise records by type. Verifying which actions generated alerts would require a separate comparison with SIEM data.
- **GhostLogin** recorded 116 authentication attempts across three hosts and confirmed access on one.
- **Vulner** distinguished confirmed findings from checks that could not be completed.

All activity took place in a controlled training environment. This collection contains the original reports and screenshots. Source code is outside the scope of this repository.
