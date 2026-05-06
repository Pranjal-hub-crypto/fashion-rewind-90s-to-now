import socket
import os
import sys
from scapy import ARP, Ether, srp 

# Function to get the local IP address
def get_local_ip():
    hostname = socket.gethostname()
    local_ip = socket.gethostbyname(hostname)
    return local_ip

# Function to get the network range from the local IP
def get_network_range(local_ip):
    # Extract the first three octets of the IP for the network address
    network = '.'.join(local_ip.split('.')[:3]) + '.0/24'
    return network

# Function to scan network for connected devices
def scan_network(target_ip):
    print(f"Scanning the network: {target_ip}...")
    
    # Creating an ARP request to get the MAC address of the devices
    arp_request = ARP(pdst=target_ip)
    broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
    
    # Combine the broadcast frame and ARP request
    packet = broadcast/arp_request
    
    # Send the packet and receive the response
    result = srp(packet, timeout=3, verbose=False)[0]
    
    # Parse the response and collect devices' IP and MAC addresses
    devices = []
    for sent, received in result:
        devices.append({'ip': received.psrc, 'mac': received.hwsrc})
    
    return devices

# Function to scan for open ports
def scan_ports(ip, ports):
    open_ports = []
    
    for port in ports:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        
        result = sock.connect_ex((ip, port))
        
        if result == 0:
            open_ports.append(port)
        
        sock.close()
    
    return open_ports

# Display the results
def display_open_ports(devices, ports):
    print("Scanning for open ports on network devices...")
    print("-------------------------------------------")
    print("IP Address\t\tOpen Ports")
    print("-------------------------------------------")
    
    for device in devices:
        open_ports = scan_ports(device['ip'], ports)
        if open_ports:
            print(f"{device['ip']}\t\t{', '.join(map(str, open_ports))}")
    
    print("-------------------------------------------")

if __name__ == "__main__":
    # Get the local IP and network range
    local_ip = get_local_ip()
    print(f"Local IP: {local_ip}")
    
    network_range = get_network_range(local_ip)
    print(f"Scanning network range: {network_range}")
    
    # Scan the network for connected devices
    devices = scan_network(network_range)
    
    # Define the ports to check (can be customized)
    ports_to_check = [22, 80, 443, 8080, 21]  # SSH, HTTP, HTTPS, HTTP Alternative, FTP
    
    # Display the results of open ports
    display_open_ports(devices, ports_to_check)
