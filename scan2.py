# IP Scanner
import socket
import os
import platform
import subprocess
import ipaddress

def get_local_ip():
    hostname = os.popen('hostname').read().strip()
    local_ip = socket.gethostbyname(hostname)
    return local_ip

def scan_network(ip_range):
    print(f"Scanning IP range: {ip_range}")
    for ip in ipaddress.IPv4Network(ip_range):
        response = subprocess.call(['ping', '-c', '1', str(ip)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if response == 0:
            print(f"Active IP: {ip}")

if __name__ == "__main__":
    local_ip = get_local_ip()
    network = '.'.join(local_ip.split('.')[:-1]) + '.0/24'
    scan_network(network)
