import pyshark

print("[+] Detecting interfaces...")

interfaces = pyshark.LiveCapture().interfaces
print("Available interfaces:", interfaces)
