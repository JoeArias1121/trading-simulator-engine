from scapy.utils import RawPcapReader
import struct

file_path = r'C:\Users\Infor\OneDrive\Desktop\0.webDev\00.RoadMap\00.resume_projects\trading_simulator\data\20260501_hist_data.pcap'

def parse_iextp_header(payload):
    # IEXTP Header is 40 bytes. 
    # Format string explanation:
    # B = 1 byte, H = 2 bytes (unsigned short), I = 4 bytes (unsigned int), Q = 8 bytes (unsigned long long)
    # < = Little Endian (Standard for IEX)
    header_format = "<BBHHIIHHQQQ"
    
    if len(payload) < 40:
        return None

    unpacked = struct.unpack(header_format, payload[:40])
    
    return {
        "version": unpacked[0],
        "protocol_id": unpacked[2],
        "payload_length": unpacked[5],
        "message_count": unpacked[6],
        "sequence_number": unpacked[8],
        "send_time": unpacked[10]
    }

def stream_pcap(file):
    count = 0
    for packet_data, _ in RawPcapReader(file):
        count += 1
        
        # Skip Network Headers (42 bytes)
        payload = packet_data[42:] 
        
        header = parse_iextp_header(payload)
        
        if header:
            print(f"Packet {count} | Seq: {header['sequence_number']} | Messages: {header['message_count']} | Time: {header['send_time']}")

        if count >= 10:
            break


class main:
    def __init__(self):
        pass
    
    def run(self):
        stream_pcap(file_path)

if __name__ == "__main__":
    main().run()