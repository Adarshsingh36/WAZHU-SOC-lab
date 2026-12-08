# WAZHU-SOC-Lab

A Python-based Security Operations Center (SOC) Engine integrated with Wazuh SIEM and Sysmon for endpoint monitoring, security alert ingestion, incident management, investigation workflows, and simulated response automation.

## Overview

The project extends Wazuh with a Python-powered SOC analyst workflow designed to manage security alerts from detection through investigation and response approval.

## Key Features

- Wazuh SIEM integration for security alert ingestion
- Sysmon telemetry collection from Windows endpoints
- Automated alert normalization and risk scoring
- Incident creation and duplicate alert prevention
- Analyst assignment and assignment history
- Main, Investigation, Response Approval, and Closed Alert channels
- Investigation notes and evidence tracking
- MITRE ATT&CK technique context
- Response approval and rejection workflow
- Simulation-only response execution

## Technology Stack

- Python
- FastAPI
- SQLAlchemy
- PostgreSQL / SQLite development storage
- Wazuh SIEM
- Sysmon
- Docker
- HTML, CSS and JavaScript

## Architecture

Wazuh and Sysmon provide security telemetry. The Python SOC Engine ingests and normalizes alerts, evaluates detection context, creates incidents, and provides an interface for analyst investigation and response approval.

## Response Safety

Response actions are simulation-only. The project does not execute endpoint isolation, process termination, firewall blocking, or other real endpoint modifications.

## Project Status

Core alert ingestion, incident management, analyst assignment, channel transitions, and simulated response approval workflows have been implemented and tested.

## Screenshots

Screenshots of the dashboard and SOC workflows will be added here.

## Disclaimer

This project is developed for educational and cybersecurity research purposes in a controlled lab environment.
