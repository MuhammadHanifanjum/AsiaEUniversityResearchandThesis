#!/usr/bin/env python3

import subprocess
import time
import sys
import os

def run_simulation(num_hosts):
    """Run simulation with specified number of hosts"""
    print(f"Starting simulation with {num_hosts} hosts...")
    
    # Start Ryu controller
    ryu_process = subprocess.Popen([
        'ryu-manager', 'ddos_detector.py', '--verbose'
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    time.sleep(3)  # Wait for controller to start
    
    try:
        # Run Mininet with specified number of hosts
        mininet_cmd = f"python3 ddos_topology.py {num_hosts}"
        mininet_process = subprocess.Popen(mininet_cmd.split(), 
                                         stdout=subprocess.PIPE, 
                                         stderr=subprocess.PIPE)
        
        # Wait for simulation to complete
        mininet_process.wait(timeout=60)
        
    except subprocess.TimeoutExpired:
        print("Simulation timed out")
    finally:
        # Clean up
        ryu_process.terminate()
        mininet_process.terminate()
        
        print(f"Simulation with {num_hosts} hosts completed")

def main():
    host_counts = [1, 50, 100, 200, 500, 1000, 2000, 5000, 10000]
    
    for count in host_counts:
        start_time = time.time()
        run_simulation(count)
        end_time = time.time()
        
        print(f"Time for {count} hosts: {end_time - start_time:.2f} seconds")
        print("=" * 50)

if __name__ == "__main__":
    main()