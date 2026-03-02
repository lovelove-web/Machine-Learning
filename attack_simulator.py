#!/usr/bin/env python3
"""
Improved Attack Testing Tool
This version generates traffic that WILL be detected by your IDS
"""

import socket
import time
import random
import threading
import subprocess
import sys

class ImprovedAttackTester:
    def __init__(self):
        """Initialize attack tester"""
        print("\n" + "="*70)
        print("🧪 IDS Attack Detection Tester")
        print("="*70)
        print("\n⚠️  This tool tests if your IDS can detect attacks")
        print("⚠️  Only use on your own computer!\n")
    
    def test_1_rapid_connections(self, target="google.com", port=80, count=50):
        """Test 1: Rapid connection attempts (easily detected)"""
        print("\n" + "="*70)
        print("TEST 1: Rapid Connection Spam")
        print("="*70)
        print(f"[*] Making {count} rapid connections to {target}:{port}")
        print("[*] This simulates connection flooding")
        print("[*] YOUR IDS SHOULD DETECT THIS!\n")
        
        print("👀 WATCH YOUR IDS NOW - You should see alerts!\n")
        time.sleep(2)
        
        detected = 0
        for i in range(count):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                sock.connect((target, port))
                sock.close()
                detected += 1
                
                if (i + 1) % 10 == 0:
                    print(f"  ✓ Sent {i + 1}/{count} connections", end='\r')
                
                time.sleep(0.05)  # Fast but visible
                
            except KeyboardInterrupt:
                print("\n[!] Test interrupted")
                break
            except Exception as e:
                pass
        
        print(f"\n\n✅ Test 1 Complete: {detected} connections made")
        print("📊 Check IDS output for ALERT or FP entries\n")
        time.sleep(3)
    
    def test_2_port_sweep(self, target="127.0.0.1", start=20, end=100):
        """Test 2: Port scanning pattern"""
        print("\n" + "="*70)
        print("TEST 2: Port Scanning Pattern")
        print("="*70)
        print(f"[*] Scanning ports {start}-{end} on {target}")
        print("[*] This simulates reconnaissance activity")
        print("[*] YOUR IDS SHOULD DETECT THIS!\n")
        
        print("👀 WATCH YOUR IDS NOW - Multiple ports = suspicious!\n")
        time.sleep(2)
        
        scanned = 0
        open_ports = []
        
        for port in range(start, end + 1):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)
                result = sock.connect_ex((target, port))
                
                if result == 0:
                    open_ports.append(port)
                    print(f"  🔓 Port {port} is OPEN")
                
                sock.close()
                scanned += 1
                
                if scanned % 10 == 0:
                    print(f"  ⚡ Scanned {scanned} ports...", end='\r')
                
                time.sleep(0.02)
                
            except KeyboardInterrupt:
                print("\n[!] Test interrupted")
                break
            except:
                pass
        
        print(f"\n\n✅ Test 2 Complete: Scanned {scanned} ports")
        print(f"   Found {len(open_ports)} open ports: {open_ports[:5]}")
        print("📊 Check IDS for multiple connection attempts\n")
        time.sleep(3)
    
    def test_3_unusual_timing(self, target="google.com", port=443):
        """Test 3: Unusual connection timing pattern"""
        print("\n" + "="*70)
        print("TEST 3: Unusual Timing Pattern")
        print("="*70)
        print(f"[*] Creating suspicious connection pattern to {target}")
        print("[*] Burst → Pause → Burst pattern")
        print("[*] YOUR IDS MAY DETECT THIS!\n")
        
        print("👀 WATCH YOUR IDS NOW - Unusual patterns!\n")
        time.sleep(2)
        
        total = 0
        for burst in range(3):
            print(f"\n  💥 Burst {burst + 1}/3: Rapid connections...")
            for i in range(15):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(0.5)
                    sock.connect((target, port))
                    sock.close()
                    total += 1
                    time.sleep(0.02)
                except:
                    pass
            
            print(f"  ⏸️  Pausing 2 seconds...")
            time.sleep(2)
        
        print(f"\n✅ Test 3 Complete: {total} connections in bursts")
        print("📊 Check IDS for burst patterns\n")
        time.sleep(3)
    
    def test_4_multiple_destinations(self):
        """Test 4: Connecting to multiple destinations rapidly"""
        print("\n" + "="*70)
        print("TEST 4: Multiple Target Scanning")
        print("="*70)
        print("[*] Connecting to multiple different servers")
        print("[*] This simulates network reconnaissance")
        print("[*] YOUR IDS MAY DETECT THIS!\n")
        
        targets = [
            ("google.com", 443),
            ("github.com", 443),
            ("microsoft.com", 443),
            ("amazon.com", 443),
            ("cloudflare.com", 443),
        ]
        
        print("👀 WATCH YOUR IDS NOW - Multiple destinations!\n")
        time.sleep(2)
        
        successful = 0
        for target, port in targets:
            try:
                print(f"  🎯 Connecting to {target}:{port}...")
                for i in range(5):
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(1)
                    sock.connect((target, port))
                    sock.close()
                    successful += 1
                    time.sleep(0.1)
            except Exception as e:
                print(f"  ⚠️  Failed to connect to {target}")
        
        print(f"\n✅ Test 4 Complete: {successful} connections to {len(targets)} targets")
        print("📊 Check IDS for multiple destination pattern\n")
        time.sleep(3)
    
    def test_5_icmp_flood(self, target="8.8.8.8", count=30):
        """Test 5: ICMP (ping) flood"""
        print("\n" + "="*70)
        print("TEST 5: ICMP Ping Flood")
        print("="*70)
        print(f"[*] Sending {count} rapid ping requests to {target}")
        print("[*] This simulates DoS reconnaissance")
        print("[*] YOUR IDS MAY DETECT THIS!\n")
        
        print("👀 WATCH YOUR IDS NOW - ICMP flood!\n")
        time.sleep(2)
        
        import platform
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        
        sent = 0
        for i in range(count):
            try:
                subprocess.run(
                    ['ping', param, '1', target],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=1
                )
                sent += 1
                
                if (i + 1) % 5 == 0:
                    print(f"  📡 Sent {i + 1}/{count} pings", end='\r')
                
                time.sleep(0.05)
            except KeyboardInterrupt:
                print("\n[!] Test interrupted")
                break
            except:
                pass
        
        print(f"\n\n✅ Test 5 Complete: {sent} ICMP packets sent")
        print("📊 Check IDS for ICMP flood detection\n")
        time.sleep(3)
    
    def run_all_tests(self):
        """Run comprehensive test suite"""
        print("\n" + "="*70)
        print("🚀 RUNNING COMPLETE IDS TEST SUITE")
        print("="*70)
        
        print("\n📋 Instructions:")
        print("1. Make sure your IDS (smart_ids_monitor.py) is running")
        print("2. Watch the IDS terminal for alerts")
        print("3. Press Enter to start testing...")
        
        try:
            input()
        except KeyboardInterrupt:
            print("\n[!] Testing cancelled")
            return
        
        tests = [
            ("Rapid Connections", lambda: self.test_1_rapid_connections("google.com", 443, 50)),
            ("Port Scanning", lambda: self.test_2_port_sweep("127.0.0.1", 20, 80)),
            ("Unusual Timing", lambda: self.test_3_unusual_timing("google.com", 443)),
            ("Multiple Targets", lambda: self.test_4_multiple_destinations()),
            ("ICMP Flood", lambda: self.test_5_icmp_flood("8.8.8.8", 30)),
        ]
        
        for i, (name, test_func) in enumerate(tests, 1):
            print(f"\n{'='*70}")
            print(f"▶️  Running Test {i}/{len(tests)}: {name}")
            print(f"{'='*70}")
            
            try:
                test_func()
            except KeyboardInterrupt:
                print(f"\n[!] Test suite interrupted")
                break
            except Exception as e:
                print(f"[!] Test failed: {e}")
            
            if i < len(tests):
                print("⏳ Waiting 5 seconds before next test...")
                time.sleep(5)
        
        print("\n" + "="*70)
        print("✅ ALL TESTS COMPLETE!")
        print("="*70)
        
        print("\n📊 EXPECTED RESULTS IN YOUR IDS:")
        print("  Test 1 (Rapid Connections): Should see 50+ alerts or FP entries")
        print("  Test 2 (Port Scanning): Should see many connection attempts")
        print("  Test 3 (Unusual Timing): May see burst patterns")
        print("  Test 4 (Multiple Targets): Should see various destinations")
        print("  Test 5 (ICMP Flood): Should see ICMP packets")
        
        print("\n💡 INTERPRETATION:")
        print("  • SAFE (Blue) = IDS whitelisted it")
        print("  • FP (Yellow) = Detected but filtered as false positive")
        print("  • ALERT (Red) = Real suspicious activity detected")
        
        print("\n🔍 If you see NO activity in IDS:")
        print("  1. Check IDS is running")
        print("  2. Make sure on same network interface")
        print("  3. Try running IDS as administrator/sudo")
        
        print("\n")

def main():
    print("\n" + "="*70)
    print("🛡️  IDS DETECTION TESTING TOOL")
    print("="*70)
    
    print("\n⚙️  SETUP INSTRUCTIONS:")
    print("\n1️⃣  TERMINAL 1 - Start your IDS:")
    print("   cd C:\\Users\\Fearn\\ML")
    print("   python smart_ids_monitor.py")
    
    print("\n2️⃣  TERMINAL 2 - Run this test tool:")
    print("   cd C:\\Users\\Fearn\\ML")
    print("   python attack_tester.py")
    
    print("\n3️⃣  Watch TERMINAL 1 for alerts while tests run")
    
    print("\n" + "="*70)
    
    import argparse
    parser = argparse.ArgumentParser(description='IDS Attack Detection Tester')
    parser.add_argument('--test', type=int, choices=[1,2,3,4,5],
                       help='Run specific test (1-5)')
    parser.add_argument('--all', action='store_true',
                       help='Run all tests (default)')
    
    args = parser.parse_args()
    
    tester = ImprovedAttackTester()
    
    if args.test:
        tests = {
            1: tester.test_1_rapid_connections,
            2: lambda: tester.test_2_port_sweep(),
            3: tester.test_3_unusual_timing,
            4: tester.test_4_multiple_destinations,
            5: tester.test_5_icmp_flood,
        }
        print(f"\n▶️  Running Test {args.test} only...\n")
        tests[args.test]()
    else:
        tester.run_all_tests()

if __name__ == "__main__":
    main()