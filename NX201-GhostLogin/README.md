# GhostLogin

**Network Research | NX201 | Cyberium Simulator**

I built GhostLogin to answer two questions about an authorized lab network. Which machines exposed SSH, and which of those machines accepted a test login? The report keeps those outcomes separate so a reviewer can distinguish an available service from confirmed access.

[View the original report with screenshots](NX201-GhostLogin.pdf)

## What it does

The Bash script validates the network input, identifies SSH services and records the outcome of the authorized authentication checks. It supports built-in test data and a separate user-supplied file. After a successful login, a non-interactive identity check verifies which account the remote system recognized.

## What I added

I added a counter for each host and a total for the entire run. These figures let a reviewer reconcile the host results with the overall volume of authentication activity.

## Lab results

All **three hosts** exposed SSH. The report recorded 48, 20 and 48 attempts respectively, for **116 attempts** in total. Only the second host returned a verified account identity. The other two accepted none of the credentials tested in that run.

## Tools

Bash, Nmap, OpenSSH and sshpass

## Inside the report

Pages 1-3 describe the lab. Pages 4-5 show the input modes. Pages 6-7 show the identity check and final counts.

[Back to the portfolio](../README.md)
