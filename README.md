# Enterprise SOC Analyst Lab

A beginner-friendly enterprise Security Operations Center (SOC) simulation built to develop practical skills in centralized logging, threat detection, and incident investigation.

## Project Overview

This home lab models a small enterprise environment where security telemetry is collected, searched, and investigated with Splunk. The project will grow incrementally and document both the infrastructure and the analyst workflow.

Planned technologies and learning areas include:

- Splunk Enterprise for centralized log collection, searching, dashboards, and alerts
- Ubuntu Server for the Splunk server
- Windows endpoints that generate security telemetry
- Splunk Processing Language (SPL) for searches and detections
- Sysmon for detailed Windows endpoint visibility
- PostgreSQL integration in a later phase
- Incident investigation and reporting
- Detection mapping to the MITRE ATT&CK framework

## Current Lab Status

The Splunk server foundation is complete:

- Ubuntu Server host named `SPLUNK-SRV`
- Static lab IP address: `192.168.200.10`
- SSH access is working
- Splunk Enterprise is installed
- Splunk Web is accessible on port `8000`
- Splunk is configured to start automatically at boot

## Planned Next Steps

- Build a Windows employee workstation virtual machine
- Configure networking between the Windows endpoint and `SPLUNK-SRV`
- Install the Splunk Universal Forwarder
- Collect Windows Event Logs
- Install and configure Sysmon
- Develop SPL searches and detection rules
- Simulate and investigate security incidents
- Map detections and findings to MITRE ATT&CK
- Add PostgreSQL telemetry in a later phase

## Repository Contents

As the lab develops, this repository will contain sanitized setup documentation, architecture notes, SPL queries, detection rules, Sysmon configuration, screenshots, and incident investigation reports.

## Security Notice

This repository intentionally excludes passwords, authentication tokens, private keys, raw virtual machine disks, and other sensitive or machine-specific data.
