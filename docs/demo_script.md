# SLAID Demo Script

## Pre-Demo

1. Start MongoDB and the central server on PC-1.
2. Start the admin and security dashboards on PC-1.
3. Start the Dockerized agents on PC-2 and PC-3.
4. Start the local executor service on PC-2 and PC-3.
5. Verify both agents are online and the dashboard is clear.

## Minute 0-2

Show the clean dashboard, online agents, and empty threat feed.

## Minute 2-4

Run `python3 scripts/attack_simulator.py 1` from PC-4. Explain that the ML path is flagging unusual reconnaissance behavior as Suspicious.

## Minute 4-7

Run `python3 scripts/attack_simulator.py 2`. Show SQL injection, XSS, traversal, and hostile user-agent alerts firing in real time. Push a block command.

## Minute 7-9

Run `python3 scripts/attack_simulator.py 3`. Demonstrate SSH brute-force detection and rate limiting.

## Minute 9-11

Run `python3 scripts/attack_simulator.py 4`. Demonstrate privilege escalation detection and host isolation.

## Minute 11-15

Switch to the security user dashboard, then return to the admin dashboard for audit trail and post-attack analysis.
