#!/usr/bin/env python3
"""
Demo log smoke test: verify that the demo logs contain detectable attacks.
"""

import sys
from agent.log_parsers.auth_parser import parse_auth_line
from agent.log_parsers.syslog_parser import parse_syslog_line
from agent.log_parsers.web_parser import parse_web_line
from central.workers.rule_engine import RuleEngine


def load_and_test_logs():
    engine = RuleEngine()
    
    print("=" * 80)
    print("DETECTION SMOKE TEST: Demo Logs")
    print("=" * 80)
    
    # Test 1: Auth log - SSH brute force
    print("\n[1] Auth Log - SSH Brute Force Detection")
    print("-" * 80)
    auth_lines = [
        "Mar 29 23:40:07 lab-host sshd[1418]: Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
        "Mar 29 23:40:08 lab-host sshd[1418]: Failed password for invalid user admin from 203.0.113.44 port 22 ssh2",
        "Apr 28 12:15:13 lab-host sshd[2201]: Failed password for invalid user root from 198.51.100.8 port 22 ssh2",
        "Apr 28 12:15:15 lab-host sshd[2201]: Failed password for invalid user root from 198.51.100.8 port 22 ssh2",
        "Apr 28 12:15:17 lab-host sshd[2201]: Failed password for invalid user root from 198.51.100.8 port 22 ssh2",
        "Apr 28 12:15:19 lab-host sshd[2201]: Failed password for invalid user root from 198.51.100.8 port 22 ssh2",
        "Apr 28 12:15:21 lab-host sshd[2201]: Failed password for invalid user root from 198.51.100.8 port 22 ssh2",
    ]
    
    brute_force_detected = False
    for line in auth_lines:
        event = parse_auth_line(line)
        if event:
            result = engine.evaluate(event)
            print(f"  Line: {line[:70]}...")
            for match in result["rule_matches"]:
                if match.get("rule_name") != "benign_event":
                    print(f"    ✓ DETECTED: {match['rule_name']} (severity: {match['severity']})")
                    brute_force_detected = True
                    print(f"      Description: {match['description']}")
    
    if brute_force_detected:
        print("✓ SSH Brute Force Detection: PASS")
    else:
        print("✗ SSH Brute Force Detection: FAIL - no attacks detected")
        return False
    
    # Test 2: Web log - SQL injection
    print("\n[2] Web Log - SQL Injection Detection")
    print("-" * 80)
    web_line = '203.0.113.44 - - [29/Mar/2026:23:40:13 +0300] "GET /index.php?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 512 "-" "curl/8.0"'
    
    sql_detected = False
    event = parse_web_line(web_line)
    if event:
        result = engine.evaluate(event)
        print(f"  Line: {web_line[:70]}...")
        for match in result["rule_matches"]:
            if match.get("rule_name") == "sql_injection":
                print(f"    ✓ DETECTED: {match['rule_name']} (severity: {match['severity']})")
                print(f"      Description: {match['description']}")
                sql_detected = True
                break
    
    if sql_detected:
        print("✓ SQL Injection Detection: PASS")
    else:
        print("✗ SQL Injection Detection: FAIL - SQL injection not detected")
        return False
    
    # Test 3: Syslog - Resource exhaustion
    print("\n[3] Syslog - Resource Exhaustion Detection")
    print("-" * 80)
    syslog_lines = [
        "Mar 29 23:40:22 lab-host kernel: possible overload detected, too many open files for nginx worker",
        "Mar 29 23:40:24 lab-host systemd[1]: nginx.service entered failed state",
        "Apr 01 16:28:49 lab-host kernel: possible overload detected, out of memory while processing worker queue",
    ]
    
    resource_detected = False
    for line in syslog_lines:
        event = parse_syslog_line(line)
        if event:
            result = engine.evaluate(event)
            print(f"  Line: {line[:70]}...")
            for match in result["rule_matches"]:
                if match.get("rule_name") in ("resource_exhaustion", "service_failure"):
                    print(f"    ✓ DETECTED: {match['rule_name']} (severity: {match['severity']})")
                    print(f"      Description: {match['description']}")
                    resource_detected = True
    
    if resource_detected:
        print("✓ Resource Exhaustion Detection: PASS")
    else:
        print("✗ Resource Exhaustion Detection: FAIL - no resource alerts detected")
        return False
    
    print("\n" + "=" * 80)
    print("ALL DETECTION TESTS PASSED ✓")
    print("=" * 80)
    return True


if __name__ == "__main__":
    success = load_and_test_logs()
    sys.exit(0 if success else 1)
