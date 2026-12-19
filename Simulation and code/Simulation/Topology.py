#!/usr/bin/env python3

from mininet.net import Mininet
from mininet.node import Controller, RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink
import time
import os

def create_ddos_network():
    """Create Mininet network for DDoS simulation"""
    
    net = Mininet(controller=None, link=TCLink)
    
    # Add Ryu controller
    info('*** Adding controller\n')
    c0 = net.addController('c0', controller=RemoteController, 
                          ip='127.0.0.1', port=6633)
    
    # Create switch
    info('*** Adding switch\n')
    s1 = net.addSwitch('s1')
    
    # Create victim server
    info('*** Adding victim server\n')
    server = net.addHost('server', ip='10.0.0.100/24')
    
    # Create malicious hosts
    info('*** Creating malicious hosts\n')
    hosts = []
    
    # For large scale simulations, we'll create hosts dynamically
    num_hosts = 50  # Default number of hosts
    
    for i in range(1, num_hosts + 1):
        host = net.addHost(f'h{i}', ip=f'10.0.0.{i}/24')
        hosts.append(host)
        net.addLink(host, s1)
    
    # Connect server to switch
    net.addLink(server, s1)
    
    info('*** Starting network\n')
    net.start()
    
    # Start simple HTTP server on victim
    info('*** Starting HTTP server on victim\n')
    server.cmd('python3 -m http.server 80 &')
    
    info('*** Running simulation\n')
    
    # For single host simulation
    if num_hosts == 1:
        info('*** Starting single host attack\n')
        hosts[0].cmd('python3 ddos_simulator.py 1 &')
    
    # For multiple hosts
    else:
        info('*** Starting multi-host attack\n')
        for i, host in enumerate(hosts, 1):
            host.cmd(f'python3 ddos_simulator.py {i} &')
            time.sleep(0.1)
    
    info('*** Network setup complete. Running for 30 seconds...\n')
    time.sleep(30)
    
    info('*** Stopping network\n')
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    create_ddos_network()