import pyshark
import time
import asyncio  

# INTERFACE = r"\Device\NPF_{6185A873-91AC-4C89-B1B1-38D4C3C7FB7B}"  # Wi-Fi
INTERFACE = r"\Device\NPF_Loopback"
def capture_packets(packet_queue, duration=5):
   
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

   
    # capture = pyshark.LiveCapture(interface=INTERFACE)
    capture = pyshark.LiveCapture(
    interface=INTERFACE,
    display_filter="tcp.port == 1883"
)

   ##### # while testing this to segrigate the only iomt device traffic use this filter so that laptop traffic will not get merge here
    # IOMT_IPS = [
#     "192.168.1.20",
#     "192.168.1.21",
#     "192.168.1.22"
# ]

# display_filter = " or ".join([f"ip.addr == {ip}" for ip in IOMT_IPS])

# capture = pyshark.LiveCapture(
#     interface=INTERFACE,
#     display_filter=display_filter
# )

    start_time = time.time()
    try:
        for packet in capture.sniff_continuously():
            packet_queue.append(packet)
            if time.time() - start_time > duration:
                break
    except Exception:
        pass    # timeout or empty capture — move on
    finally:
        capture.close()
