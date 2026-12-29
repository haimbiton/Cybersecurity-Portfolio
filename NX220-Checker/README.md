# Checker

**SOC Analyst | NX220 | Cyberium Simulator**

I built Checker to help a SOC lead run a controlled security exercise and review what happened afterward. It gives the team a record of the activity it should look for in monitoring tools.

[View the original report with screenshots](NX220-Checker.pdf)

## What it does

Checker lists the machines it finds in the lab and offers three types of exercise covering authentication activity, network discovery and traffic spikes. The operator can pick the exercise and host or let the program choose randomly. The menu rejects invalid selections and explains the error.

## What I added

Each log entry includes the time, exercise type and target address. I added a summary that groups entries by type so a reviewer can see the mix of exercises without reading the log line by line.

## Lab results

The log in Figure 2 contains **nine entries** across multiple runs. Seven came from Hydra, one from Hping3 and one from a randomly selected Nmap exercise. To measure detection coverage, a reviewer would still need to match those timestamps and targets against SOC alerts.

## Tools

Bash, Nmap, Hydra, Hping3 and AWK

## Inside the report

Pages 1-3 show the exercises. Pages 4-5 cover input errors and the activity log.

[Back to the portfolio](../README.md)
