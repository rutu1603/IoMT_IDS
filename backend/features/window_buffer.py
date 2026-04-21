import time
class PacketWindow:
    def __init__(self, window_size=5):
        self.window_size = window_size
        self.packets =[]
        self.start_time =time.time()

    def add_packet(self, packet):
        self.packets.append(packet)

    def is_window_complete(self):
        return (time.time() - self.start_time) >= self.window_size
    
    def flush(self):
        packets = self.packets
        self.packets = []
        self.start_time = time.time()
        return packets
print("PacketWindow loaded:", PacketWindow)
